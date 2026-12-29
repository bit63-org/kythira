# Implementation Plan

Depends on `.kiro/specs/iam-compatible-auth/` (SigV4, authorizer),
`.kiro/specs/service-colocation/` (module interface),
`.kiro/specs/kms-compatible-api/`'s shared `kms_key_provider` (for SSE-KMS;
`aws` and `local` providers suffice to start), and the shared core pieces
of `.kiro/specs/kinesis-independent-layers/` (a task that needs one first
builds it to that design). Each task is one PR unless noted.

### Phase 0: evidence

- [x] 1. Module skeleton and evidence
  - `S3` Kconfig option (default off), `services/s3/`, boundary list,
    path-filtered `s3-module.yml`; module number 8
  - Pinned botocore `s3` model, generated operation list, coverage test
  - Recording stub and checked-in wire evidence for the CLI, boto3, the
    Java, Go and JS SDKs, rclone and Mountpoint (addressing, payload
    signing modes, checksums, 100-continue)
  - _Requirements: 1.1-1.5, 2.1-2.3_
  - Done: `CONFIG_S3`, `services/s3/` with `kythira_s3` and the
    `s3_gateway_node` placeholder (`--self-test`), an empty boundary
    list, `module_numbers::s3 = 8` in core, `ci_full` and its verbatim
    copies turning it on, `ci_no_s3_defconfig`, and `s3-module.yml`
    (boundary check, module-on build and tests, module-off assertion).
    botocore 1.43.126's `s3` model (116 operations) pinned in `model/`;
    `tools/gen_operations.py` generates
    `include/kythira/s3/model/operations.hpp` (method, request URI,
    status, streaming and checksum flags), checked by
    `s3_operations_up_to_date`; `s3_model_coverage` places every
    operation: 75 planned in tasks 6-15, 41 out of scope or open
    questions (annotations, bucket ABAC, `UpdateObjectEncryption`).
    `tests/evidence/`: an HTTPS recording stub and checked-in evidence
    from the AWS CLI v2, boto3, the Java, Go and JS SDKs, rclone and
    Mountpoint, checked by `s3_wire_evidence`. Findings for later tasks
    are in its README (every upload but the JS SDK's is `aws-chunked`
    with an unsigned checksum trailer; five checksum algorithms; boto3's
    default presigned URLs are SigV2; `x-id` and `?uploads=` query
    forms). The container job joins with the first daemon that serves
    requests.

### Phase 1: core pieces

- [x] 2. Chunk store in core
  - Move `cache_chunk_store` to `include/raft/chunk_store.hpp`, build cache
    unchanged; add chunk read/write over the internal transport
  - _Requirements: 10.5_
  - Done: the store is `kythira::chunk_store` in core, its test
    `tests/chunk_store_test.cpp`; `<kythira/redis/cache_chunk_store.hpp>`
    keeps the build cache's names as aliases and its fault points keep
    their names, so the cache is unchanged. New
    `chunk_store::ensure_durable`: a `put` that finds the chunk already
    held does not mean it is on disk (another writer's deferred put), and
    a remote write is acknowledged as durable. `include/raft/chunk_service.hpp`:
    the `chunk_access` concept with `local_chunk_access` (function calls)
    and `remote_chunk_access` (one mTLS request through
    `mtls_https_client.hpp`), and `chunk_service`, the
    `/_kythira/chunks/v1/<sha>` PUT and GET routes for the internal
    listener. Both ends hash-check (400 on a body that does not match,
    500 for a corrupt copy here, which the client also reports for bytes
    damaged on the way); 413 over the largest chunk; 503 on I/O failure.
    Callers need a cluster certificate (`require_verified_client`) until
    layer identity adds role checks. `tests/chunk_service_test.cpp` runs
    the remote access against a real listener.

- [x] 3. REST-XML codec
  - `aws_rest_xml_protocol.hpp`: request routing by method, path, query
    and headers; XML bodies and errors; virtual-hosted and path style
  - _Requirements: 4.1, 4.4, 4.5_
  - Done: core `include/raft/aws_rest_xml_protocol.hpp`: `parse_query`
    (`?uploads` and `?uploads=` alike), `parse_resource` (virtual-hosted
    under configured domains, path style otherwise; S3's bucket-name rules
    and 1024-byte keys), a `router` over a service's route table (method,
    path kind, literal query keys, required query parameters and headers;
    most specific wins, deprecated twins lose, `x-id` ignored, an unused
    sub-resource is MethodNotAllowed), a strict XML reader (no DTDs, only
    predefined entities and character references, depth and element
    bounds, UTF-8), S3's error document, namespaced response documents,
    both timestamp formats and `encoding-type=url` keys. The generator now
    emits each operation's required query parameters and headers, and
    `services/s3/include/kythira/s3/s3_routes.hpp` turns the model table
    into routes. `s3_routing_test` routes all 172 recorded client requests
    to the recorded operation and addressing style. `Expect: 100-continue`
    and the size limits stay with `https::server` (`limits` names S3's).

### Phase 2: the object store

- [x] 4. Object index state machine
  - Buckets, versions, manifests, delete markers, uploads, refcounts with
    grace, conditions in apply; property tests for replicas and snapshots
  - _Requirements: 6.3, 7.2, 7.3, 8.1, 10.2, 10.3_
  - Done: `s3_index_records.hpp` (key layout, records, binary codec) and
    `s3_index_state_machine.hpp`, a `persistent_state_machine` over the
    node's `kv_engine`. Keys carry an `s3/` prefix in front of the
    design's `o/`, `u/`, `c/` so modules sharing an engine cannot collide
    (HSM already uses `c/`), plus `s3/z/`, a zero-count index ordered by
    time so collection never scans every count. Entries carry the
    proposer's clock and the bucket's id, versioning state and object lock
    flag, so applying needs no catalog read. Version and upload ids are
    the log index raised past the key's newest stamp. A failed condition
    or an entry writing outside the group's range changes nothing but the
    applied index. Until task 18 spreads key spaces over groups, the
    catalog, objects, uploads and counts share one group, and
    `delete_bucket` checks emptiness only in its own range. Tests: S3's
    behaviour for each versioning state, conditions, copy-source rules,
    multipart (order, ETags, minimum size, S3's multipart ETag), listings
    with prefixes and markers, collection after the grace period; and
    randomized runs (20 seeds of 300 entries reaching every entry kind)
    in which two replicas agree, a checkpoint restores the same state and
    continues identically, and every count equals a recount of the
    manifests.

- [x] 5. Write and read path
  - Chunking, SHA-256, write quorum, manifest commit, chunk verification
    and repair on read; co-located placement
  - _Requirements: 7.1, 10.1, 10.2, 10.5, 15.1_
  - Done: `s3_placement.hpp` (one `placement_map` with an epoch for both
    rules: co-located copies are the owning group's replicas with a
    majority quorum; rendezvous is weighted rendezvous hashing over blob
    nodes, one copy per placement group first, so task 18 only has to
    replicate and move between maps) and `s3_data_path.hpp`. A body is cut
    into 8 MiB chunks as it streams, each hashed and written to all of its
    placement's copies in parallel; a chunk counts at a write quorum of
    durable answers, and `put_object` calls the commit only after every
    chunk has its quorum. A missed quorum is `503 SlowDown` and commits
    nothing; a refused chunk is `500` (configuration, not load). The body's
    MD5 is the single-part ETag. Reads fetch only the chunks a range
    overlaps, take the first copy whose bytes hash to the name, rewrite
    the missing or corrupt copies read before it and report each; no good
    copy is `500 InternalError` and nothing bad is served. A node drops a
    corrupt copy of its own as it reads it (`local_chunk_access`), so the
    repair write stores the good bytes instead of being answered
    `present`. The write waits for every copy, not just the quorum, since
    the bytes are the caller's; acknowledging at quorum is left for
    measurement. Wiring into handlers is task 7.

- [x] 6. Gateway, authentication and authorization
  - SigV4 in headers, query and streaming chunks with trailers, POST
    policy uploads, `s3` action table, bucket policies, Object Ownership
    and ACLs, Block Public Access, static keys
  - _Requirements: 4.2, 4.3, 5.1-5.6_
  - Done: `s3_auth.hpp` authenticates header and presigned SigV4 with
    S3's rules and every payload mode, refusing SigV2 and SigV4a with
    S3's `InvalidRequest`; its `payload_reader` checks a hashed body or
    decodes `aws-chunked` (signed chunks verified, trailers kept for
    task 8). Core `aws_claim_resolver` lets a front end resolve a
    claim's signing key (static keys, IAM, and the static-or-IAM
    switch all implement it), which signed streaming and POST uploads
    need. `s3_actions.hpp` is generated from the pinned Service
    Authorization Reference; `s3_authz.hpp` turns a request into the
    checks it needs (primary action, version twins, ACL/tagging/lock
    extras, the copy source). `s3_access.hpp` decides: authorizer with
    the bucket policy, then ACLs only when Object Ownership allows,
    Block Public Access (account OR bucket, on by default) and
    anonymous access through IAM's new `authorize_anonymous` or an
    AllUsers grant. `s3_post_policy.hpp` parses POST forms as they
    stream, checks the policy and verifies its signature through the
    same key resolution. Canonical ids are account ids; email grants
    are refused as in post-2019 regions. Wiring into the listener comes
    with the handlers in task 7.

- [x] 7. Buckets and objects API
  - Bucket operations and sub-resources; object put/get/head/delete,
    multi-delete, copy, attributes, listings; ranges; conditional reads
    and writes; metadata and ETags; the compatibility profile and its
    per-bucket tags
  - _Requirements: 3.1-3.3, 6.1, 6.2, 7.1-7.4_
  - Done: `s3_service.hpp` is the pipeline (route, SigV4, payload
    check, bucket lookup, access check per `s3_authz`/`s3_access`,
    handler); `s3_buckets.hpp`, `s3_objects.hpp` and `s3_listings.hpp`
    are the handlers for 37 operations (the access sub-resources task 6
    planned, plus this task's), moved to `implemented-operations.txt`.
    The front end reaches metadata through the `metadata_access`
    concept (`s3_metadata.hpp`; `local_metadata` in process until task
    16). The index gained `set_object_metadata` (object tags and ACLs in
    place), a create-time config map (new buckets never exist without
    their ownership and Block Public Access), and copy overrides (a
    copy's ACL is never the source's; tagging REPLACE). Compatibility
    profile in `s3_compat.hpp` with `kythira:compat:*` bucket tags;
    per-account bucket namespaces as an option. Checksums stay with
    task 8 (DeleteObjects accepts a checksum header in place of
    Content-MD5 but verifies only MD5), SSE-KMS/SSE-C requests answer
    `NotImplemented` until task 11.

- [x] 8. Checksums
  - CRC32, CRC32C, CRC64NVME, SHA-1, SHA-256, full-object and composite,
    trailing checksums
  - _Requirements: 7.4_
  - Done: `s3_checksums.hpp` has the five algorithms (CRCs from
    Boost.CRC, SHAs from OpenSSL EVP), streaming, base64 wire values,
    CRC combination (zlib's GF(2) method) so task 9 can derive a
    multipart upload's full-object CRC from its parts, and composite
    `<b64>-N` checksums. `requested()` reads what a request asks for
    (one `x-amz-checksum-*` header, or `x-amz-trailer` with
    `x-amz-sdk-checksum-algorithm`; CRC64NVME when nothing is named)
    and `verify()` checks the computed value against the header or the
    aws-chunked trailer (`BadDigest`, or `InvalidRequest` for a missing
    trailer). PutObject stores and returns the checksum; GET/HEAD return
    it under `x-amz-checksum-mode: ENABLED` on whole-object reads only;
    GetObjectAttributes reports it; CopyObject keeps it (also under
    `REPLACE`); DeleteObjects accepts a checksum header in place of
    `Content-MD5`. Tests: `s3_checksums_test` (published check values,
    combination, composites, header parsing) and
    `checksums_are_verified_stored_and_returned` in `s3_service_test`
    (header, trailer, mismatch, checksum mode, range, copy, attributes,
    DeleteObjects).

- [x] 9. Multipart upload
  - All operations, part copy, complete with checksums and conditions,
    abort and stale-upload sweep
  - _Requirements: 9.1-9.3_
  - Done: `s3_multipart.hpp` serves CreateMultipartUpload, UploadPart,
    UploadPartCopy, ListParts, ListMultipartUploads (delimiter, markers,
    `encoding-type`), CompleteMultipartUpload and AbortMultipartUpload.
    Parts are stored as chunks as they arrive and Complete commits one
    manifest naming them (no bytes copied); UploadPartCopy streams the
    source range into a new part (content addressing dedupes whole
    chunks). Checksums follow S3 since 2025: CRC64NVME full-object by
    default, a named algorithm COMPOSITE unless CRC64NVME; Complete
    derives the object's value (CRC combination or `-N` composite),
    checks a value the request names (`BadDigest`) and the parts'
    checksums in its body (`InvalidPart`, and `InvalidRequest` when a
    named algorithm's part checksum is missing), plus
    `x-amz-mp-object-size` and `If-Match`/`If-None-Match`. The bucket's
    profile sets part count, minimum part size (the index command now
    carries both), part and object size. `sweep_stale_uploads` aborts
    uploads past an age (9.3); lifecycle's abort rule is task 13 and
    will call the same abort. The index's complete merges the front
    end's checksum into the object (an empty value erases the upload's
    open-state keys). Tests: two cases in `s3_service_test` and new
    index assertions.

- [x] 10. Versioning and object lock
  - _Requirements: 8.1, 8.2_
  - Done: `s3_versioning.hpp` serves Get/PutBucketVersioning,
    ListObjectVersions, Get/PutObjectLockConfiguration,
    Get/PutObjectRetention and Get/PutObjectLegalHold over the index's
    versioning states (task 4). The index enforces the lock: a version's
    retention and legal hold are stored headers, every removal passes
    `lock_refuses` (legal hold, COMPLIANCE, or GOVERNANCE without
    `x-amz-bypass-governance-retention`), and the new `set_object_lock`
    command never weakens COMPLIANCE and weakens GOVERNANCE only with
    the bypass. `s3_object_lock.hpp` gives a new version its lock from
    the request's headers or the bucket's default retention (PUT, copy,
    browser POST, multipart: explicit at create, default at complete); a
    copy never inherits its source's lock. MFA delete is refused with
    `NotImplemented`. Lifecycle (task 13) will remove versions through
    the same index path, so it can never expire a locked one. Tests:
    `object_lock_protects_versions` and the extended versioning case in
    `s3_service_test`, `object_lock_is_enforced_on_every_removal` in
    the index test.

- [x] 11. Encryption
  - SSE-S3 default, SSE-KMS with bucket keys, SSE-C; chunk sealing in the
    front end
  - _Requirements: 11.1-11.3_
  - Done: every new object gets its own data key, from its SSE headers,
    the bucket's default encryption (Get/Put/DeleteBucketEncryption) or
    SSE-S3, and the data path seals each chunk with AES-256-GCM under it
    before hashing (`s3_chunk_cipher.hpp`); manifests keep plaintext
    sizes. Nonces are HMAC-derived from the chunk, so deduplication works
    within a key and only there. Data keys are stored wrapped
    (`s3_encryption.hpp`): SSE-S3 by the endpoint's S3-managed provider,
    SSE-KMS by `GenerateDataKey` as the caller (reads `Decrypt` as the
    reader, so `kms:Decrypt` is enforced), bucket keys cached per node and
    wrapping each object's key locally, SSE-C as a salted HMAC only. The
    `kms_key_provider` library has not moved out of Kinesis yet
    (kms-compatible-api task 16), so S3 has its own provider concept of the
    same shape: `local_key_provider` and `kms_api_provider` (Kythira or
    AWS KMS over the JSON API; the daemon hands it a transport in task 16).
    Copies share chunks only between SSE-S3 objects and re-encrypt through
    the front end otherwise (new index field `new_bytes`); multipart
    uploads keep their key with the upload. DSSE-KMS answers
    `NotImplemented`. Tests: `s3_encryption_test`, five encryption cases
    in `s3_service_test`, `a_re_encrypted_copy_takes_its_own_chunks_and_keys`
    in the index test.

- [x] 12. Orphan sweep, placement repair and request rates
  - Sweep of uncommitted chunks; repair to the copy count; per-prefix
    rate buckets with `SlowDown`; hot-prefix splits
  - _Requirements: 10.4, 10.6, 13.1, 13.2_
  - Done: `chunk_service` lists a node's chunks in hash order a page at a
    time and deletes one (`GET /_kythira/chunks/v1/?after=&limit=`,
    `DELETE .../<sha>`). `chunk_sweeper` (`s3_sweeps.hpp`) merges every
    node's listing, deletes chunks whose count has been zero a grace
    period, claims and deletes chunks with no index record that it saw a
    grace period earlier (uncommitted writes), and copies live chunks to
    reachable placement nodes that lack them. Deleting safely needed new
    index states: collected and claimed chunks stay *collecting* until
    every node has answered the delete, then keep a *deleted* tombstone
    for a grace period, and a reference to either from a write that began
    before the deletion (plus a 5 s clock allowance, `written_ms` on the
    entry) is refused with `SlowDown`; the front end refuses writes that
    take longer than `max_write_ms`, and the sweeper checks the grace
    period exceeds it. Per-prefix token buckets (`s3_rates.hpp`) answer
    `SlowDown` past the profile's `put-rate` / `get-rate` (bucket tags; 0
    turns them off). Hot prefixes are reported once per window through
    `on_hot_prefix` and counted; splitting a range has nothing to act on
    while one metadata group holds a bucket (task 17 makes it real, with
    prefix-affinity routing, so until then the limit is per front end).
    The sweeper's daemon wiring is task 16's. Tests: `s3_sweeps_test`,
    four collection cases in the index test, the listing and delete cases
    in `chunk_service_test`, rate and slow-write cases in
    `s3_service_test`.

- [x] 13. Lifecycle and storage classes
  - Rules, the worker, transitions to cloud tiers, restore
  - _Requirements: 7.5, 12.1_
  - Done: lifecycle configurations (`s3_lifecycle_rules.hpp`; Put, Get
    and Delete, old and new forms, S3's checks, the 128 KiB transition
    minimum header) and the worker (`lifecycle_worker`: expiration with
    markers in versioned buckets, noncurrent expiration with
    `NewerNoncurrentVersions`, lone delete markers, aborted uploads,
    transitions to the coldest due class, ended restores; every change
    pinned to the judged version's stamp). Archive classes answer GET and
    copies with `InvalidObjectState` until `RestoreObject`; a copy may
    change only the storage class; GET, HEAD and PUT carry
    `x-amz-expiration`. `s3_tiers.hpp` maps GLACIER and DEEP_ARCHIVE (only
    those, since the rest must stay readable) to a `cloud_tier` over any
    core `key_object_store`; `tier_worker` copies their chunks there, as
    stored, under per-version keys and drops the version's references on
    the blob stores. A restore of a tiered version is pending (`s3/r/`,
    `ongoing-request="true"`, a repeat answers
    `RestoreAlreadyInProgress`) until the worker brings the chunks back,
    verified, and the version takes references again until the restore
    ends. Removing a tiered version leaves an `s3/g/` entry, and the
    worker deletes its cloud copies. Per-version keys keep reference
    counts out of the tier at the cost of no dedup there; a copy orphaned
    by a version removed mid-upload waits for a tier listing sweep that
    is not built. Daemon wiring (leader only) is task 16's. Tests:
    `s3_lifecycle_test`, the lifecycle, archive and tier cases in
    `s3_service_test`, the tier reference case in the index test.

- [x] 14. Change log, notifications and replication
  - Change log per group; notifications to SQS, SNS and Kinesis; bucket
    replication to Kythira and to real S3
  - _Requirements: 12.2, 12.3_
  - Done: the change log (`s3_change_log.hpp`): the index state machine
    appends one record per object change to a core `segment_store` in
    apply (barrier before the engine write, truncated to the engine on
    open, active segment carried in checkpoints like DynamoDB's change
    log), only for buckets with a notification or replication
    configuration. Consumers keep cursors in the index
    (`advance_change_log`), and the log is trimmed below the lowest.
    Notifications (`s3_notifications.hpp`): the current and deprecated
    configuration forms with S3's checks (events, filters, overlapping
    rules, unique ids, destination TestEvents unless
    `x-amz-skip-destination-validation`), queue, topic and Kythira's
    `KinesisStreamConfiguration`; Lambda is refused (`InvalidArgument`)
    and EventBridge answers 501. The worker sends S3's event JSON (2.1,
    or 2.3 for the newer event types) in log order, at least once,
    holding back on a transient failure and dropping a delivery the
    destination refuses for good or after `max_attempts`.
    `s3_event_sinks.hpp` builds SQS, SNS and Kinesis API requests over a
    transport function, so a co-located module and AWS look alike.
    `sourceIPAddress` is empty (the index does not keep it). Replication
    (`s3_replication_rules.hpp`, `s3_replication.hpp`): both schemas with
    S3's checks, versioning required on source and local destination and
    kept on while configured, `PENDING` set at write time (copies decide
    afresh), and a worker that PUTs each new version (bytes, metadata,
    tags, lock, storage class) with `x-amz-replication-status: REPLICA`,
    sends client delete markers where the rule says, and sets `COMPLETED`
    or `FAILED`. Replica writes need `s3:ReplicateObject` /
    `s3:ReplicateDelete` and are never replicated on. Not built:
    `ExistingObjectReplication` (501), replicating SSE-C objects (as on
    S3) and later tag or ACL changes, and keeping the source's version
    ids at a destination (only S3's internal path can). Daemon wiring
    (leader only, transports) is task 16's. Tests:
    `s3_notifications_test`, the change log cases in the index test, the
    notification and replication cases in `s3_service_test`.

- [x] 15. CORS and website hosting
  - _Requirements: 12.4_
  - Done: CORS (`s3_cors_rules.hpp`, `s3_cors.hpp`): Put/Get/Delete
    BucketCors with S3's checks (1-100 rules, an origin and a method per
    rule, only GET/PUT/POST/DELETE/HEAD, one wildcard per origin or
    allowed header, none in exposed headers, Content-MD5 required).
    Preflights (`OPTIONS`) are never authenticated and answer from the
    catalog entry alone: the first rule whose origin (case-sensitive),
    method and every requested header (case-insensitive) match, with S3's
    `BadRequest` and `AccessForbidden` "CORSResponse" errors otherwise.
    Every other answer from a bucket with CORS, errors and browser POST
    uploads included, carries the matching rule's headers and `Vary`.
    Website (`s3_website_rules.hpp`, `s3_website.hpp`): Put/Get/Delete
    BucketWebsite with S3's checks (index suffix without `/`,
    `RedirectAllRequestsTo` alone, up to 50 routing rules, 3XX redirect
    codes, 4XX/5XX conditions, one key replacement). The website endpoint
    is `<bucket>.<domain>` for `service_options::website_domains` (no
    path style, as on S3): GET and HEAD only, every read checked as the
    anonymous principal, redirect-all, routing rules before the read and
    after an error, index documents, `302` from `k` to `k/` when
    `k/<suffix>` exists, `x-amz-website-redirect-location`, `404` or
    `403` for a missing key by whether anyone may list, then the error
    document (served whole, with the error's status) or S3's HTML error
    page. CORS preflights work there too. Website redirects use the
    listener's scheme (`secure_transport`); the daemon's website listener
    and domain flags are task 16's. Tests: `s3_website_rules_test`, the
    CORS and website cases in `s3_service_test`.

### Phase 3: independent layers

- [x] 16. Roles and metadata access
  - `KYTHIRA_S3_ROLES`; local, remote and hybrid metadata access; workers
    on metadata nodes only
  - _Requirements: 14.1, 14.2, 14.6, 14.7_
  - Done: `s3_roles.hpp` parses `KYTHIRA_S3_ROLES` (`gateway`,
    `front_end`, `metadata`, `blobs`; all four by default) onto the shared
    layer roles, so certificates carry `data` for metadata and `segments`
    for blobs, and refuses at start, naming what is missing, a role set
    that cannot serve yet: a front end without metadata endpoints, the
    gateway without the front end (task 17), and metadata or blobs alone
    (a blob pool, task 18). `internal_route_rules()` opens the metadata
    routes to front ends and metadata nodes and the chunk routes to those
    and blob nodes; the gateway calls neither. `s3_remote_metadata.hpp`:
    every `metadata_access` call (and the workers' calls) as
    `POST /_kythira/s3/metadata/v1/<call>` in the index's own record
    encoding, `metadata_server` over the local group (503 when it may not
    answer), `remote_metadata`, an `endpoint_transport` that fails over on
    no answer or 503, and `hybrid_metadata`, which asks a `metadata_choice`
    about each call. A remote layer that does not answer throws
    `metadata_unavailable`, which the pipeline answers `503
    ServiceUnavailable`. `s3_workers.hpp`'s `worker_runner` runs the
    workers on a schedule only on nodes with the metadata role and only
    while `is_leader`, counting and logging failures without stopping
    other jobs. Daemon wiring (the leftovers of tasks 11-15):
    `s3_gateway_node` reads `KYTHIRA_S3_*` (`s3_node_config.hpp`, `--help`)
    and runs the API listener, the website listener (plain HTTP, as S3's,
    for `KYTHIRA_S3_WEBSITE_DOMAINS`), the internal listener (mutual TLS,
    route guard on layer identities), the chunk store, the lifecycle, tier,
    notification and replication workers and the chunk sweeper, and SigV4
    transports to KMS (forwarding the caller to a Kythira KMS), SQS, SNS,
    Kinesis and S3 (`s3_outbound.hpp`). The core HTTPS server now keeps a
    HEAD answer's Content-Length. Without peers a metadata node holds
    its group in process and in memory; the index on Raft, with several
    metadata endpoints and restarts, is task 16a. Also not here: IAM
    authentication in the daemon (static keys; anonymous access through
    AllUsers grants only), cloud tiers in the daemon (the tier worker runs
    with none), streaming bodies (whole bodies up to
    `KYTHIRA_S3_MAX_REQUEST_BYTES` until task 17), and the container job,
    which joins with task 20's docker-chaos scenario. Tests:
    `s3_layers_test`, `s3_gateway_node_test` (co-located with a website;
    split over mutual TLS with layer identity certificates, a wrong-role
    caller refused, 503 once the metadata node is gone).

- [x] 16a. Object index on Raft
  - `raft_metadata`: the index state machine as `multi_raft` groups on the
    node's persistent `kv_engine` (RocksDB), a `metadata_access` that
    proposes on the owning group's leader and hops to the leader a
    not-leader answer names (as DynamoDB's `raft_backend`), reads on the
    leader, and the change log in the group's record segment store, so the
    index and the workers' cursors survive a restart
  - Metadata nodes find each other from `KYTHIRA_S3_METADATA_PEERS` and
    bootstrap one group over the whole `s3/` range (splits stay with task
    18); a node joining or leaving changes membership through Raft
  - `worker_runner`'s `is_leader` and `metadata_server`'s `ready` follow
    the group's leadership, so workers run on the leader only and a
    follower's internal route answers 503 and the front end fails over
  - `s3_gateway_node` lifts the task 16 limits: several metadata
    endpoints, a hybrid node (local when it leads, remote otherwise), and
    the index kept across a restart; the in-memory group stays for
    `--self-test` and unit tests
  - S3 registers with `module_registry` so `kythira_node` can host it
    beside the other modules, as the stand-alone daemon does
  - Tests: three metadata nodes in process (`network_simulator`) with a
    leader killed during PUTs, multipart and listings, no acknowledged
    write lost (Requirement 10.1) and every reference count equal to a
    recount; workers moving with leadership without double delivery past
    at least once; a restart keeping objects, versions, uploads and change
    log positions; and the node test's split layout with three metadata
    nodes, one stopped mid-run
  - _Requirements: 10.1-10.3, 14.2, 14.6, 14.7_
  - Done: `s3_raft_metadata.hpp`. `raft_metadata<Host>` runs the index
    state machine as one group over the whole engine on a `multi_raft`
    host (a module has an engine of its own, so the group's range is all
    of it). Writes propose on this member and, on a not-leader answer,
    forward the entry to the named leader over the member-to-member
    routes (`/_kythira/s3/group/v1/`, data roles only); every read first
    takes a read barrier (a read-index round on the leader, or the
    leader's commit index fetched and applied up to), so every member
    reads linearizably, and a member that cannot reach a leader answers
    `metadata_unavailable` (503 on the metadata routes) instead of a
    stale read. Each member keeps its own change log segment store; a
    member installing a snapshot fetches the active segment from a peer.
    The daemon runs it when `KYTHIRA_S3_RAFT_PEERS` names the members
    (id=host:port, the Raft listener, `KYTHIRA_S3_RAFT_LISTEN`), on
    RocksDB under `KYTHIRA_S3_DATA_DIR`, over the Beast Raft transport
    with the internal listener's mutual TLS material; a build without
    RocksDB refuses the setting. `KYTHIRA_S3_METADATA_ENDPOINTS` may name
    several members, and must name every member when this node is one;
    a member serves its index itself whether or not it leads (the hop is
    inside `raft_metadata`), so "hybrid" is a member with gateway roles.
    Workers and change log cursors follow the group's leadership. The
    module (`cmd/s3_gateway_node/s3_module.hpp`) is the same code for
    the stand-alone daemon and `kythira_node` (`KYTHIRA_SERVICES=s3`,
    registered through `KYTHIRA_NODE_MODULES`). Membership is the static
    peer list: a member joining or leaving through a Raft configuration
    change moves to task 19 (with `evacuate`), and splits stay with task
    18. Tests: `s3_raft_metadata_test`
    (three members in process: every member reads every acknowledged
    write, multipart and listings through followers, a leader lost during
    PUTs losing no acknowledged write with reference counts equal to a
    recount, a cut-off member answering unavailable, workers and cursors
    moving with leadership, restarts, and a snapshot-installed member
    fetching its change log), `s3_layers_test` (the peer settings) and
    `s3_gateway_node_test` (three RocksDB members and a front end: a
    member SIGKILLed mid-run, the front end failing over, the member
    restarted and catching up, then every member restarted with the
    index and bytes intact). The S3 module workflow builds with
    `configs/ci_dynamodb_defconfig` (RocksDB) so the node test runs the
    Raft layout.

- [x] 17. Gateway and front end apart
  - Authenticated call with body streaming; prefix-affinity routing; role
    checks on internal routes
  - _Requirements: 13.2, 14.3-14.5_
  - Done: `s3_authenticated_call.hpp` and `s3_gateway.hpp`. A gateway
    routes the request, verifies SigV4 (header or presigned) and the body
    through `payload_reader` (chunk signatures as it reads, the payload
    hash at the end), and hands the front end an `authenticated_call`: the
    request as sent, the principal, the verified body and its trailers. A
    body that fails is answered at the gateway, so no front end sees any of
    it and nothing can be committed from it. The front end
    (`s3_service::execute`) runs the pipeline from the bucket on (rate
    bucket, access check, handler); `serve` stays the co-located path with
    no hop (Requirement 14.7). Preflights, website requests and browser
    POST uploads travel as `unauthenticated` calls the front end serves as
    a co-located node does (a POST's signature is a form field in the
    body). The call is one route, `POST /_kythira/s3/fe/v1/call`, which the
    route guard opens to the `gateway` role only; its body is the call then
    the body as data frames and an end frame carrying the trailers, so a
    cut body is `IncompleteBody`, never a short object. Prefix affinity:
    rendezvous hashing of the bucket and rate prefix with a hash that is
    the same on every node, so every gateway sends a prefix to the same
    front end and its rate bucket is whole (Requirement 13.2); adding a
    front end moves only the prefixes it takes. `front_end_link` moves a
    call on only while it cannot have run (not reached, or a 503 `not
    executed`), answers `500 InternalError` for a call sent and unanswered
    (it may have run), and `503 ServiceUnavailable` when no front end takes
    it. Daemon: a node with the gateway and no front end needs
    `KYTHIRA_S3_FRONT_END_ENDPOINTS`; a gateway with a front end and the
    setting hands its own prefixes to its front end in process; a front end
    without the gateway serves only gateways' calls, on the internal
    listener; front ends take the gateways' `KYTHIRA_S3_DOMAINS` and
    `KYTHIRA_S3_WEBSITE_DOMAINS`, since they route each call again.
    Streaming came in task 17b; until then both listeners and the internal
    hop carried whole bodies. A browser POST upload goes to the front end its bucket maps
    to (its key is inside the form), so its write counts there rather than
    on its key prefix's front end. An error the gateway answers (a bad signature) carries no CORS
    headers, since the gateway does not read the bucket. Tests:
    `s3_gateway_test` (the call's round trip and refusals, the route rule,
    round trips through a gateway, bad payload hashes and chunk signatures
    stopped at the gateway, trailers checked at the front end,
    unauthenticated calls, a rate bucket shared by two gateways, affinity
    stability, fail-over rules, the in-process local front end, the body
    limit), `s3_layers_test` (the settings) and `s3_gateway_node_test` (a
    gateway before two front ends over a metadata node: objects and a
    website through the gateway, the route refused to a non-gateway
    identity, a front end stopped with every prefix moving to the other,
    503 with none left).

- [x] 17b. Streaming bodies
  - The API listener hands the pipeline a request body as it arrives and
    sends object reads as they are produced, instead of whole bodies
  - The gateway forwards verified data frames to the front end as they are
    released and the front end streams the answer back, so object bodies
    are never buffered whole on any layer (Requirement 14.4); a call is
    given to another front end only before any of its body was sent
  - Tests: a body larger than the listeners' memory bound through a
    co-located node and through a gateway apart, a bad chunk signature
    midway committing nothing, and a front end lost mid-body
  - _Requirements: 14.4_
  - Done: core `https::server` gained a streaming entry point,
    `set_body_handler`: a `body_exchange` reads an HTTP/1.1 request's body
    a bounded piece at a time as it arrives (`Expect: 100-continue`
    answered on the first read, so a request refused before its body is
    never asked for it) and writes the answer with a Content-Length or
    chunked as it is produced; a short unread rest is drained so an early
    error keeps the connection. `mtls::client::open` is the client side: a
    chunked request written in pieces, its answer read in pieces, each step
    under the timeout, and with `Expect: 100-continue` a final answer
    before the body reported as `early_status`. The S3 API and website
    listeners serve every HTTP/1.1 request through the body handler
    (`streamed_s3`), so the pipeline pulls the body and object reads go
    out as the data path produces them; HTTP/2 keeps whole bodies. The
    gateway streams the verified body on (`front_end_link` over a
    `call_channel`) and passes the answer's body through as a producer;
    the answer wire (format 2) says how many body bytes follow, so one cut
    short is a failed read the gateway passes on by cutting the client's
    connection. A chunk signature, payload hash or size limit failing
    midway is answered at the gateway with its own error and the call cut
    before its end frame, so the front end commits nothing; a declared
    length over the limit is refused before any front end is contacted.
    Fail-over: the gateway opens the call with `Expect: 100-continue` and
    writes it only on the interim 100, so a front end that runs no front
    end (503 `not executed`) or refuses the caller answers before any of
    the body went and the next front end may take it; once the body
    started the call is not given to another. `KYTHIRA_S3_MAX_REQUEST_BYTES`
    now bounds a request (default 5 GiB, S3's single-PUT limit), not what
    a node holds. Tests: `beast_https_server_test` (a 1 MiB body read in
    16-byte pieces past a 100-byte whole-body limit, chunked request
    bodies, refusal before the body with no interim 100, drain or close of
    an unread rest, an answer cut short of its length, the streamed body
    limit, HEAD lengths, the mutual-TLS client's streamed request with and
    without Expect), `s3_gateway_test` (front ends on threads fed through a
    pipe: a bad payload hash and a bad second chunk committing nothing
    after part of the body reached the front end, 24 MiB moving on piece by
    piece before the next is pulled, an answer streamed back in pieces, a
    front end lost mid-body and mid-answer, the declared and undeclared
    size limit) and `s3_gateway_node_test` (160 MiB up and down through a
    co-located node and through a gateway apart with each process's peak
    memory growing by under 96 MiB, 17 MiB at most in the run that added
    it; a signed aws-chunked body whose second chunk fails committing
    nothing; a front end killed 8 MiB into a body answered with 500 and
    nothing stored).

- [x] 18. Blob nodes and placement changes
  - `blobs` role; placement map with epoch; rendezvous placement with copy
    count and write quorum; background moves with read fallback
  - _Requirements: 15.2-15.5_
  - Done: the index keeps a `placement_state` under `\0meta/s3/placement`
    (the current map with its epoch and, while a move is under way, the
    map it replaced), set by `set_placement` compared against the epoch
    and ended by `finish_placement_move`; every metadata access answers
    `placement()` (local, Raft, remote over a new `placement` call,
    hybrid). `s3_placement_mover.hpp` adds `placement_view`, each
    process's cached copy (5 s refresh) that the data path writes by and
    reads by (new map first, then the old one, `read_nodes`; a copy a new
    node lacks is repaired from the old one on read), and
    `placement_mover`, the leader's worker: it proposes the configured
    layout, runs a sweeper pass pinned to the map it read, and ends the
    move after a pass that found every live chunk placed. The sweeper's
    new release step deletes copies outside a chunk's placement only once
    every placement node holds a copy confirmed by a verified read (a
    corrupt one is rewritten first), and only after every view has seen
    the move; the move ends only once writes begun under the old map are
    over (`max_write_ms`). Daemon: `KYTHIRA_S3_PLACEMENT=pool|co_located`,
    `KYTHIRA_S3_BLOB_POOL` (`id@group[:weight]`), `KYTHIRA_S3_BLOB_COPIES`
    (3), `KYTHIRA_S3_BLOB_WRITE_QUORUM` (2), `KYTHIRA_S3_BLOB_ENDPOINTS`;
    metadata-only and blobs-only nodes run under pool placement. Tests:
    `s3_placement_move_test` (catalog compare-and-set, codec, view, a move
    to the pool and back, read fallback, a blob node down holding the old
    copies and the move, a corrupt new copy, the write quorum), settings
    cases in `s3_layers_test`, and a daemon run of a metadata node over
    three blob nodes with one stopped. Erasure coding (15.5) stays a
    possible third rule; nothing assumes copies are whole chunks beyond
    `place()` and the sweeper's copy step.

- [x] 19. Migration operations
  - `evacuate` for metadata; placement switch co-located to pool and back
  - Index group membership changes through Raft (a metadata node joining
    or leaving the `KYTHIRA_S3_RAFT_PEERS` group), moved here from task 16a
  - _Requirements: 16.1-16.3_
  - Done: admin calls on a metadata node's internal listener under
    `/_kythira/s3/admin/v1/` (`s3_migration.hpp`; metadata identities
    only): `GET`/`POST placement` switches the chunk layout (pool to
    co-located and back, or a different pool) by setting a new map against
    the epoch, which the leader's placement mover then carries out; a map
    naming a blob node this node cannot reach is refused. `KYTHIRA_S3_
    PLACEMENT` became a new cluster's first layout only (proposed while
    the catalog is at epoch 0), so settings never undo an operator's
    switch. `POST evacuate` (with `GET` status and `evacuate/cancel`) runs
    core `replica_evacuator` on the index group: learner, promote,
    leadership transfer, remove; the member that takes the call passes it
    to the others, every member runs the job, the leader acts. A target's
    Raft address and internal listener make it reachable without
    restarting the members. A joining node starts once with
    `KYTHIRA_S3_RAFT_JOIN=1`: no group of its own, its replica created when
    the leader first contacts it as a learner. Co-located placement now
    follows the group's live voters, and chunk access for a learned member
    is added at run time (`copy_set`), so the sweeper copies each chunk to
    the new member and releases the evacuee's copies. Stateless roles move
    with a drain and a restart (16.1). Tests: `s3_migration_test`
    (requests, the placement switch against the epoch, evacuation only on
    Raft, route rules), the placement move test's "and back" now through
    the switch, and in `s3_gateway_node_test` a pool switch with reads and
    writes going on and a fourth member joining while the third is
    evacuated (the group then keeps its majority without the evacuee).
    After an evacuation, the members' `KYTHIRA_S3_RAFT_PEERS` and
    `KYTHIRA_S3_METADATA_ENDPOINTS` (and front ends' endpoints) should be
    updated for their next restart.

- [x] 20. Migration path tests
  - One test per path in both directions under PUT, GET, multipart and
    list load: gateway role, front-end role, metadata role, blobs to the
    pool and back, and the whole co-located to four-way path and back
    with a stop and reversal midway; each checks Requirement 16.4
  - docker-chaos scenario of the full path killing one node per layer,
    Docker and rootless Podman
  - _Requirements: 16.4, 17.4_
  - Progress: the per-path tests are in (`tests/s3_migration_path_test.py`,
    one CTest per path: `s3_migration_path_gateway`, `_front_end`,
    `_metadata`, `_blobs`, `_whole`). Each starts from three co-located
    Raft members, moves the layer out and back with drain-and-restart,
    evacuation or placement switches, and runs a PUT, GET, overwrite,
    multipart and list workload through whichever nodes serve clients,
    checking 16.4 (acknowledged writes read back and are listed, read and
    list after write, an upload started before every step completes after
    it, presigned GET and PUT issued before a step work after it). The
    whole path goes halfway, stops, turns back, then goes all the way to
    the four-way split and back. Its first run found that back-to-back
    evacuations could remove the last old co-located replica before repair
    copied its chunks; task 19's evacuation now waits for them.
  - The docker-chaos scenario is in too (`services/s3/tests/docker/`,
    `s3_path_scenario_test`; s3-module.yml's container job runs it under
    rootful Docker and rootless Podman). Three co-located containers move
    the blobs to a three-node pool, the gateways and front ends out, and
    the index group onto three metadata nodes, then everything back onto
    three new co-located nodes in reverse, every node addressed by service
    name. A gateway, a front end, a blob node (during the move to the pool)
    and a new metadata member are killed with SIGKILL on the way out, and a
    new co-located member on the way back. `s3_path_load.py` runs the
    in-process test's workload against whichever nodes serve clients and
    holds an upload and presigned URLs across every step, so 16.4 is
    checked the same way in both. Two things the containers showed that
    fixed endpoint lists must respect, which the in-process test's
    restarts hid: a front end apart from the metadata nodes takes its
    metadata endpoints as co-located placement's replicas (so the split's
    front ends serve only while the chunks are on the pool), and a Raft
    member's sweeper lists the chunks of every member it names, which a
    metadata node without the blobs role cannot answer (so the new
    co-located members are restarted naming only each other before the
    chunks move back).

### Phase 4: conformance and interoperability

- [x] 21. Conformance suites and clients in CI
  - Ceph `s3-tests` and MinIO `mint` on co-located and split layouts with
    a shrinking expected-failure list; CLI, SDK, rclone, Mountpoint and
    Kythira's own S3 client suites
  - _Requirements: 17.1-17.3_
  - Progress: Ceph `s3-tests` is in (`services/s3/tests/conformance/`,
    s3-module.yml's conformance job), pinned to one commit and run with
    the markers for features outside the spec left out (IAM, STS, SNS,
    S3 Select, bucket logging, append, cloud transition and restore,
    lifecycle timing, SigV2). Both layouts run 614 tests and 362 pass in
    each. The 252 that fail are listed with the reason in
    `s3-tests-expected-failures.txt`,
    and the check fails on a new failure and on a listed test that
    passes. About 150 failures are AWS defaults Kythira keeps and Ceph
    does not: ACLs disabled and Block Public Access on new buckets. Most
    of the rest are SSE-KMS without a KMS endpoint in the layouts, POST
    Object, conditional writes and checksum details. The first runs
    found two bugs, both fixed. DeleteBucket refused a bucket that had
    uploads in progress, which S3 allows for general purpose buckets, and
    Nagle's algorithm was left on for the internal hops. That made every
    call in the split layout about 100 ms slower: each small write after
    the first waited for the peer's delayed ACK at each hop.
  - MinIO `mint` is in too (`run_mint.sh`, the same job): the image pinned
    by digest, every suite but MinIO's health check and S3 Select, run in
    a container that reaches the layout through the runtime's
    host-gateway address. 168 checks pass in both layouts and the 22 that
    fail are listed in `mint-expected-failures.txt`: public policies,
    ACL headers, SigV2 presigning, MinIO extensions, and four marked to
    look at. Most suites stop at their first failure, so a fix can uncover
    the next. Its first split run found that a front end which answered a
    call before reading its body (refusing an upload on its headers)
    closed while the gateway was still sending the body. The client got
    the gateway's 500 instead of the refusal, and minio-js retried it for
    20 minutes. The front end now reads the rest of the body before it
    answers, which also fixed s3-tests' one split-only failure.
  - The clients run too (`run_clients.sh`, s3-module.yml's clients job).
    The AWS CLI v2, boto3, aws-sdk-java-v2, aws-sdk-go-v2,
    aws-sdk-js-v3, rclone and Mountpoint each run their wire-evidence
    scenario (task 1) against both layouts and all pass. A scenario makes
    a bucket, uploads small and multipart objects, reads them back
    byte-compared, lists, copies, presigns and deletes. boto3's default
    presigned URL is SigV2, which Kythira refuses as S3 does for buckets
    made since 2020, so under the conformance run its scenario checks the
    400 instead. Kythira's own `aws_s3_client.hpp` runs the
    object-persistence suite real S3 gets, pointed at each layout through
    `KYTHIRA_AWS_S3_ENDPOINT` (`run_kythira_client.sh`, in the build job,
    which has the AWS SDK).

- [ ] 22. Interoperability with real Amazon S3
  - CI (no spend): recorded S3 responses replayed as differential fixtures
    (built: `services/s3/tests/differential/`, doc/differential.md; the
    replay self-checks both layouts until the first recordings, which
    need Clark's go, are checked in)
  - Real-cloud bundle (dispatch-only, repo-variable switch): `s3-tests`
    against S3 and Kythira compared; `aws s3 sync` both ways with
    checksums and metadata checked; replication to a real S3 bucket;
    SSE-KMS with real AWS KMS keys; notifications to a real SQS queue
    (built: `services/s3/aws-interop/`, `.github/workflows/s3-aws-interop.yml`,
    role in `scripts/ci-cloud-credentials/aws/s3-interop/`; it also
    records the differential's seeds; first run waits for Clark's go and
    the role's setup)
  - Each run needs Clark's go, reports cost, deletes buckets, queues and
    schedules key deletion
  - Spend planned (Clark, December 1, 2026): a cheap run, mostly API
    calls, expected once the rest of this spec is done. Each run still
    needs Clark's go
  - _Requirements: 17.5_

- [x] 23. Measurement and documentation
  - Throughput and latency by object size, co-located and split; docs and
    runbook
  - Built: `services/s3/tools/measure/` (`s3_measure.py`,
    `measure_layouts.sh`), the row in `services/s3/doc/layers.md`, and
    `services/s3/doc/` configuration, layers and sizing, durability and
    placement, encryption, compatibility profile and migration runbook
    (unsupported.md was already there). The row names two gains left:
    reusing internal mTLS connections (a split request pays a handshake per
    hop) and acknowledging chunk writes at the quorum. The second is done
    (2026-12-14): copies past the quorum finish in the background over
    bytes they own, bounded at 256 MiB, drained on stop, and repaired by
    the sweeper if they fail; `KYTHIRA_S3_WAIT_ALL_COPIES` turns it off
  - _Requirements: 17.6, 18.1_

## Blob node placements (amendment, 2026-12-08)

- [ ] 24. Blob nodes on metal hosts and in service VMs
  - Blob node reports its metal `host_id`; placement groups from metal's
    host, rack and power-domain records; one blob node per host
  - Join on `in_service` + enrolled, no new chunks while `cordoned`,
    drain by background move (with metal-host-lifecycle tasks 11, 19)
  - Migration tests bare metal ↔ service VM (with metal-host-lifecycle
    task 20)
  - _Requirements: 19.1-19.5_
  - [x] 24a. The placement and the link, in the library. Blob nodes in the
    map carry `host_id`, `domain` (metal's power domain) and `cordoned`;
    `validate` refuses two nodes on one host; copies spread across
    domains before groups; a cordoned node takes no new chunks (writes,
    read repairs and sweeper repairs go to the next node in the ranking)
    and keeps and serves what it holds (`chunk_placement::keep`, never
    released), unless that would leave fewer accepting nodes than the
    write quorum. `cordon_blob_node` (index command 21) cordons in place,
    during a move too; lifting a cordon is a new map. The map codec writes
    format 2 only when a node has the new fields. `POST placement` keeps
    them for nodes the current map has. `s3_host_link.hpp` is S3's half
    of metal's link (join on a reported host, in service as a new map,
    cordon, drain by the move, refused below the copy count, forced
    drains, `lost`/`retired`, absence), on the metadata leader;
    `s3_host_link_test` covers it on real chunk stores, including a host
    moved to a service VM and back with every object readable.
  - [x] 24b. Serving it. A blob node answers `GET
    /_kythira/s3/blob/v1/host` on its internal listener (metadata nodes
    only) with its node id and `KYTHIRA_S3_HOST_ID` (default
    `KYTHIRA_METAL_HOST_ID`, which metal's image init sets);
    `blob_report_cache` asks every blob endpoint at most every 5 s. A
    metadata node with `KYTHIRA_S3_METAL_LISTEN` serves metal's
    `POST /kythira-metal/v1/host` over mutual TLS (metal's certificates
    checked against `KYTHIRA_S3_METAL_TLS_CA`) through
    `cmd/s3_gateway_node/metal_link.hpp`, the module-adapter that maps
    metal's states onto `host_link`; built only with the metal module,
    which `--help` reports. `s3_gateway_node_test.py`'s metal case runs
    real daemons: four blob nodes on hosts 11-14, joins, in service with
    racks and power domains, a cordon, an absence check and a drain
    through the link while a writer keeps writing, every acknowledged
    object read back, and a drain below the copy count refused.
  - [ ] 24c. Left for metal-host-lifecycle task 20b: the same moves with
    metal_node driving the link (its service agent), under load in Docker
    and rootless Podman, bare metal to service VM and back

### Phase 5: operations added to S3 after the spec

Clark decided the three open questions task 1 left on December 1, 2026.
Object annotations (`Put/Get/Delete/ListObjectAnnotations`) stay
unsupported and out of scope: they would add up to 1,000 payloads of up to
1 MiB beside every object or version, a second per-object storage surface,
for a feature with little client use so far. `doc/unsupported.md` says so.

- [x] 25. `UpdateObjectEncryption`
  - Change an existing object's encryption in place: SSE-S3 to SSE-KMS,
    a different KMS key, or on to a bucket key. Rewrap the object's data
    key under the new provider or key; the sealed chunks are not rewritten,
    since each object's chunks are already sealed under their own data key
    (task 11). SSE-C objects and objects without encryption are refused as
    S3 refuses them; a version-specific call changes that version only
  - Tests: every allowed and refused transition; a read after the change
    with the old key revoked; concurrent reads during the change
  - Built: `s3_object_encryption.hpp` (handler), `sse_keys::rewrap` and
    the providers' `encrypt_data_key` (KMS `Encrypt`) in
    `s3_encryption.hpp` and `s3_kms_provider.hpp`; the swap is one
    `set_object_state` entry pinned to the version's stamp. The pinned
    service reference maps no action to the operation, so
    `gen_s3_actions.py` maps it to its same-named action
  - _Requirements: 2.1, 11.1-11.3_

- [x] 26. Bucket ABAC
  - `PutBucketAbac` / `GetBucketAbac`; with ABAC on, bucket tags feed the
    authorizer's `aws:ResourceTag/*` conditions, and tagging moves to
    `TagResource` / `UntagResource` / `ListTagsForResource` as S3 does
    (`PutBucketTagging` / `DeleteBucketTagging` refused). Those three are
    S3 Control operations, outside the pinned `s3` model, so this task
    also places them on the S3 Control surface it adds
  - Tests: policy conditions on bucket tags allowing and denying each
    action; tag changes taking effect on the next request; the refused
    legacy tagging calls
  - Built: `s3_abac.hpp` (the `abac` sub-resource, S3 Control routing by
    `/v20180820/` plus `x-amz-account-id`, the three tagging calls for
    bucket ARNs), `aws:ResourceTag/*` through the checks' `resource_tags`
    and `s3:BucketTag/*` only with ABAC on, `aws:RequestTag/*` and
    `aws:TagKeys` for CreateBucket's tags (now stored) and S3 Control's
    tagging, and conditional `put_bucket_config` so a tag merge never
    undoes a concurrent one. The gateway routes S3 Control calls too
  - _Requirements: 2.1, 5_
