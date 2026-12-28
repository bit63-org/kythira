# Configuring an S3 node

`.kiro/specs/s3-compatible-storage/` Requirement 18.1. Every S3 node is the
same binary, `s3_gateway_node`, configured only by `KYTHIRA_S3_*`
environment variables. `s3_gateway_node --help` prints the full list with
defaults (`node_env_help` in `include/kythira/s3/s3_node_config.hpp`); this
page groups them by what they decide. A node that cannot serve with what it
was given refuses to start and says what is missing (`check_layout`,
`s3_roles.hpp`).

## Identity and roles

| Variable | What | Default |
|---|---|---|
| `KYTHIRA_S3_ROLES` | the layers this node runs: any of `gateway`, `front_end`, `metadata`, `blobs` ([layers.md](layers.md)) | all four (co-located) |
| `KYTHIRA_S3_NODE_ID` | this node's id, unique in the cluster | `1` |
| `KYTHIRA_S3_CLUSTER` | the cluster name in layer identities | `default` |
| `KYTHIRA_S3_REGION`, `KYTHIRA_S3_PARTITION` | the region and ARN partition answered to clients | `us-east-1`, `aws` |

## The client API

| Variable | What | Default |
|---|---|---|
| `KYTHIRA_S3_LISTEN` | the API listener | `0.0.0.0:9000` |
| `KYTHIRA_S3_TLS_CERT`, `KYTHIRA_S3_TLS_KEY` | the API's certificate chain (leaf first) and key; without them the node refuses to serve unless `KYTHIRA_S3_INSECURE_PLAINTEXT=1` (tests only; SSE-C then always fails, as on S3) | none |
| `KYTHIRA_S3_DOMAINS` | the domains of virtual-hosted addressing (`<bucket>.<domain>`); front ends need the same list as their gateways | none (path-style only) |
| `KYTHIRA_S3_WEBSITE_LISTEN`, `KYTHIRA_S3_WEBSITE_DOMAINS` | the static website endpoint | off |
| `KYTHIRA_S3_MAX_REQUEST_BYTES` | the largest request body accepted; bodies stream, so this is never held in memory | 5 GiB (S3's single PUT limit) |
| `KYTHIRA_S3_STATIC_KEYS_FILE` | access keys, one per line: `access-key-id secret account name role` | none |
| `KYTHIRA_S3_ACCOUNT_NAMESPACES` | `1` gives each account its own bucket name space instead of S3's global one | off |

The limits S3 places on objects, parts and request rates are the `aws`
compatibility profile; [compatibility.md](compatibility.md) has them and
how a bucket relaxes them.

## Between the layers

Nodes reach each other only over the internal listener, with mutual TLS.
Each node's certificate carries its layer identity,
`kythira://s3/<cluster>/<id>?roles=...`, and each internal route says which
roles may call it, so a gateway cannot call the metadata routes and an
operator calls the admin routes with a metadata node's identity.

| Variable | What |
|---|---|
| `KYTHIRA_S3_INTERNAL_LISTEN` | the internal listener, `host:port` |
| `KYTHIRA_S3_INTERNAL_TLS_CERT`, `_KEY`, `_CA` | this node's certificate with its layer identity, its key, the cluster CA |
| `KYTHIRA_S3_FRONT_END_ENDPOINTS` | `id=https://host:port,...`: the front ends a gateway hands calls to, by key prefix |
| `KYTHIRA_S3_METADATA_ENDPOINTS` | the metadata nodes' internal listeners; on a Raft member, every member including itself |
| `KYTHIRA_S3_BLOB_ENDPOINTS` | the blob nodes' internal listeners |

Addresses are names, not IPs, wherever a container or VM may move
(CLAUDE.md, "Container runtime compatibility").

## Metal hosts

A blob node on a metal host (a bare-metal `s3_storage` host or an S3
service VM) reports the host it runs on, and a metadata node answers
metal's host link, which adds the node to the pool, cordons it and drains
it as metal's registry says ([durability.md](durability.md#blob-nodes-on-metal-hosts)).
Metal's image init sets the node id and the host id for the node.

| Variable | What | Default |
|---|---|---|
| `KYTHIRA_S3_HOST_ID` | the metal host this node runs on; a blob node answers it on its internal listener (`GET /_kythira/s3/blob/v1/host`, metadata nodes only) | `KYTHIRA_METAL_HOST_ID`, else 0 (not on metal) |
| `KYTHIRA_S3_METAL_LISTEN` | on a metadata node, metal's host link (`POST /kythira-metal/v1/host`), `host:port`, mutual TLS with the internal listener's certificate; metal_node's `KYTHIRA_METAL_SERVICE_ENDPOINTS` names it as `s3_storage=https://host:port` | none |
| `KYTHIRA_S3_METAL_TLS_CA` | the CA metal's node certificates chain to | required with the listener |

The listener needs a build with the metal module; `--help` says whether
this one has it.

## The index

| Variable | What | Default |
|---|---|---|
| `KYTHIRA_S3_RAFT_PEERS` | `id=host:port,...` of every metadata node's Raft listener, this one included: the index runs on Raft in RocksDB | none: in process and in memory, one metadata node (tests) |
| `KYTHIRA_S3_RAFT_LISTEN` | this node's Raft listener | `0.0.0.0` at its port in the peers list |
| `KYTHIRA_S3_RAFT_JOIN` | `1`: wait to be added to a running group (an evacuation naming this node) instead of starting one | off |
| `KYTHIRA_S3_DATA_DIR` | chunks, and on a Raft member the index, its Raft log and its change log | `s3-data` |

A node joining a running group must list every current member in
`KYTHIRA_S3_RAFT_PEERS`, itself included, or the members cannot answer it
([migration-runbook.md](migration-runbook.md)).

## Chunk placement

| Variable | What | Default |
|---|---|---|
| `KYTHIRA_S3_PLACEMENT` | `co_located` or `pool`: the layout a **new** cluster starts with; later changes go through the placement admin call | `co_located` |
| `KYTHIRA_S3_BLOB_POOL` | `id@group[:weight],...` of the pool's blob nodes | none |
| `KYTHIRA_S3_BLOB_COPIES`, `KYTHIRA_S3_BLOB_WRITE_QUORUM` | copies per chunk, copies a write waits for | `3`, `2` |
| `KYTHIRA_S3_WAIT_ALL_COPIES` | `1`: a PUT also waits for the copies past the write quorum instead of letting them finish in the background (in either placement) | off |

[durability.md](durability.md) explains both placements.

## Encryption and other services

| Variable | What |
|---|---|
| `KYTHIRA_S3_SSE_PASSPHRASE_FILE` | the passphrase SSE-S3's key-encryption key is derived from; without it SSE-S3 objects are stored unencrypted and no SSE header is returned for them ([encryption.md](encryption.md)) |
| `KYTHIRA_S3_SERVICE_ENDPOINTS` | `service=url,...` for `kms`, `sqs`, `sns`, `kinesis` and `s3`; a service not named is AWS's regional endpoint |
| `KYTHIRA_S3_OUTBOUND_ACCESS_KEY_ID`, `_SECRET_ACCESS_KEY`, `_SESSION_TOKEN` | what calls to those services are signed as; without them SSE-KMS is refused and notifications and replication are off |
| `KYTHIRA_S3_OUTBOUND_CA` | the CA bundle for outbound HTTPS (`/etc/ssl/certs/ca-certificates.crt`) |

## Workers and timing

| Variable | What | Default |
|---|---|---|
| `KYTHIRA_S3_WORKER_INTERVAL_SECONDS` | how often the leader-side workers run (sweeps, lifecycle, notifications, replication, placement moves) | 60 |
| `KYTHIRA_S3_SWEEP_GRACE_SECONDS` | how long a chunk no commit names stays before the sweeper deletes it | 3600 |
