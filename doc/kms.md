# KMS: operator guide

Kythira's KMS speaks AWS KMS's API (JSON 1.1, `TrentService`), so the AWS
CLI, the SDKs and the AWS Encryption SDK work against it unchanged. It keeps
key metadata (keys, aliases, policies, grants, tags) in a Raft group, and
every key's material is a non-extractable object on a PKCS#11 token: the
virtual HSM (`doc/hsm.md`) or a real HSM. Kinesis and DynamoDB encrypt
through it.

Check what that buys before you rely on it:

| Protects against | Does not protect against |
|---|---|
| A stolen disk, backup or data directory of a KMS member: the catalog holds no key material (its codec has no byte fields), and the HSM's own store is sealed under its master key | Root on a host where the virtual HSM is unsealed: key material is in that process's memory while in use (`doc/hsm.md`). Use a real HSM for keys out of root's reach |
| A caller reading a key: keys never leave the token, only what they encrypt, decrypt or sign | A compromised service in the same `kythira_node` process as the HSM and the KMS |
| A caller using a key it should not: with IAM, every request is judged against the key's policy, grants and the caller's identity policies, as AWS judges it | With static keys, key policies and grants: the static roles decide alone (below) |
| A ciphertext moved to another key, another context or edited: AES-256-GCM binds the key ARN, the backing version and the encryption context | Traffic analysis: request sizes and timing |

A consumer's data is only as private as the consumer keeps it. Kinesis
seals records before they reach its Raft log; DynamoDB seals item values
when it applies a write, so its Raft log holds each write in the clear
until the log is compacted, unless the node seals its Raft logs at rest
(`KYTHIRA_RAFT_LOG_KMS`, [Raft logs at rest](#raft-logs-at-rest)). Item
keys stay in the clear always (see [What reaches disk](#what-reaches-disk)).

The module's design is in `services/kms/README.md` and
`.kiro/specs/kms-compatible-api/`.

## Layouts

The KMS is module 7 of `kythira_node` (`KYTHIRA_SERVICES` naming `kms`).
Run three or five members; every member must reach the same token, because
every member answers cryptographic requests itself.

### Independent layers (`KYTHIRA_KMS_ROLES`)

Every node runs all three of the KMS's layers unless `KYTHIRA_KMS_ROLES`
says otherwise (`.kiro/specs/kms-independent-layers/`):

| Role | What the node does | Holds |
|---|---|---|
| `gateway` | the AWS API on `KYTHIRA_KMS_API_LISTEN` | nothing secret |
| `front_end` | the handlers, `kms.client` for co-located Kinesis and DynamoDB, the key jobs while it holds the job lease | the HSM client and `KYTHIRA_KMS_PIN_FILE` |
| `data` | a catalog replica and vote, the members' forwarding routes, the catalog API for front ends without a replica | the catalog (key metadata, no key material) |

- `KYTHIRA_KMS_API_URLS` lists the catalog members, the data nodes, and a
  node is listed exactly when it runs `data`. A data node may also list
  nodes that will take a catalog seat later (see "Moving between
  layouts"), with `KYTHIRA_KMS_VOTERS` set, since the founding voters
  default to every listed node. It forwards reads and writes to the
  catalog's leader by these URLs, so it serves nothing while an unlisted
  node leads, and logs `is not in KYTHIRA_KMS_API_URLS` when that
  happens. A front end without `data` reads and proposes through those
  URLs, failing over between them, and opens no Raft group.
- A data node admits the front ends whose certificate identities are in
  `KYTHIRA_KMS_PEER_IDENTITIES`, alongside the members.
- A node without `front_end` refuses a PIN file and never loads a PKCS#11
  module, so data nodes cannot reach the HSM.
- A gateway without `front_end` (`KYTHIRA_KMS_ROLES=gateway`) verifies
  SigV4 and hands each call to a front end in `KYTHIRA_KMS_FRONT_END_URLS`
  over `POST /v1/kms/front-end/call`, trying another only when the call
  cannot have run.
- Every request reads key metadata at a read-index point of the catalog,
  as co-located members do. `KYTHIRA_KMS_BOUNDED_STALENESS_MS` on a front
  end lets a point that recent serve instead (AWS documents KMS as
  eventually consistent); a write through the front end forces a fresh
  point, and a catalog it cannot reach fails requests once the bound has
  passed.

A data node's ready line says `roles=data members=N`; a front end without
`data` says `data_nodes=N`. `services/kms/doc/independent-layers.md` has
the secrets each layer holds, sizing for each layer and the migration
runbook.

### Moving between layouts

Every layout change works in both directions on a running KMS.

- **Gateway and front end** hold nothing that must move: drain the node
  (SIGTERM), change `KYTHIRA_KMS_ROLES`, start it again. A front end that
  holds the job lease releases it as it stops, and another front end takes
  it at its next pass. List new front ends in `KYTHIRA_KMS_FRONT_END_URLS`
  on the gateways.
- **Data** is the catalog's Raft group, so its seats move one at a time:
  1. Start the new data node with `KYTHIRA_KMS_ROLES` including `data`,
     listed in every data node's `KYTHIRA_KMS_API_URLS`, and not in
     `KYTHIRA_KMS_VOTERS` (the founding voters, every listed data node by
     default). It creates no group and waits to be added.
  2. Ask any data node to move the seat: `POST /v1/kms/membership/evacuate`
     with `{"node":"1","targets":["4"],"replicas":3}`, presenting a
     certificate in `KYTHIRA_KMS_PEER_IDENTITIES`. The call reaches every
     data node, and the catalog's leader adds the target as a learner,
     promotes it once it has caught up, hands leadership off if it was the
     evacuee, and removes the evacuee.
     `GET /v1/kms/membership/evacuate` on the leader says `"done":true`
     once the evacuee holds no seat; `POST /v1/kms/membership/cancel`
     drops the job.
  3. Release the evacuee (`POST /v1/kms/membership/release` on it) and
     restart it with its new roles straight away: its replica is never
     told it left, so a front end on it cannot serve until then. At that
     start it discards the old replica and remembers it has left
     (`catalog-left` in its data directory), so it only ever rejoins as in
     step 1, even if it is a founding voter.

  A node still holding a replica refuses to start without `data`, since
  its stale configuration could come back and vote; set
  `KYTHIRA_KMS_DISCARD_CATALOG=true` only for a node known to be out of the
  group. Each data node's `/metrics` reports `kythira_kms_catalog_voters`
  and `kythira_kms_catalog_learners` as its replica sees them.

A front end that leaves the HSM's nodes reaches the HSM through
`libkythira_pkcs11.so` instead (`KYTHIRA_KMS_PKCS11` naming its path and
`KYTHIRA_PKCS11_CONF` its configuration, with a certificate the token
binds); it sees the same backing keys as the co-located front ends when
it acts as the same identity. `services/hsm/tests/docker/hsm_chaos_test`'s
KMS-layers case moves a container cluster this way and back under node
kills and a partition.

### With the virtual HSM in the same process

The simplest layout: each node runs the HSM and the KMS, and the KMS uses
the co-located HSM in process (`KYTHIRA_KMS_PKCS11=hsm`, the default).

    KYTHIRA_SERVICES=hsm,kms            # add iam, dynamodb, kinesis as needed
    KYTHIRA_KMS_API_LISTEN=0.0.0.0:8443
    KYTHIRA_KMS_API_URLS=1=https://kms-1.example:8443,2=https://kms-2.example:8443,3=https://kms-3.example:8443
    KYTHIRA_KMS_PEER_IDENTITIES=spiffe://example/node-1,spiffe://example/node-2,spiffe://example/node-3
    KYTHIRA_KMS_PKCS11=hsm
    KYTHIRA_KMS_PKCS11_IDENTITY=kms     # who the KMS is on the HSM (default kms)
    KYTHIRA_KMS_TOKEN_LABEL=kms         # the token holding backing keys (default kms)
    KYTHIRA_KMS_PIN_FILE=/run/secrets/kms-pin
    KYTHIRA_KMS_AUTH=iam                # needs iam in KYTHIRA_SERVICES

Once the HSM is initialized and unsealed (`doc/hsm.md`), the operator makes
the token and binds the KMS's identity to it, then sets the token's PINs
once from any client bound to it (the KMS in process has no certificate, so
a short-lived operator client does it):

    curl --cert operator.pem --key operator.key --cacert ca.pem \
      -X POST https://hsm-1.example:9443/v1/tokens -d '{"id": 7, "label": "kms"}'
    curl --cert operator.pem --key operator.key --cacert ca.pem \
      -X PUT https://hsm-1.example:9443/v1/tokens/7/bindings/kms
    curl --cert operator.pem --key operator.key --cacert ca.pem \
      -X PUT https://hsm-1.example:9443/v1/tokens/7/bindings/spiffe%3A%2F%2Fexample%2Fkms-setup
    # as spiffe://example/kms-setup, through libkythira_pkcs11.so:
    pkcs11-tool --module /usr/lib/libkythira_pkcs11.so --slot 7 \
      --init-token --label kms --so-pin "$SO_PIN"
    pkcs11-tool --module /usr/lib/libkythira_pkcs11.so --slot 7 \
      --login --login-type so --so-pin "$SO_PIN" --init-pin --pin "$(cat kms-pin)"
    curl --cert operator.pem --key operator.key --cacert ca.pem \
      -X DELETE https://hsm-1.example:9443/v1/tokens/7/bindings/spiffe%3A%2F%2Fexample%2Fkms-setup

The KMS waits for the token: until it exists, is unsealed and takes the
PIN, requests that need key material answer `KMSInternalException` ("The
HSM is sealed or unreachable") and the rest work. A member restarted later
serves again as soon as its HSM is unsealed.

### Stand-alone, with any PKCS#11 module

`kms_node` (or `kythira_node` without `hsm`) loads a PKCS#11 library
instead: `KYTHIRA_KMS_PKCS11=/usr/lib/libkythira_pkcs11.so` for a virtual
HSM cluster elsewhere (its configuration file names the nodes and the
client certificate), or a YubiHSM 2, AWS CloudHSM or SoftHSM2 library. The
token is found by `KYTHIRA_KMS_TOKEN_LABEL` and opened with the PIN in
`KYTHIRA_KMS_PIN_FILE`. Every member must reach the same token.

SoftHSM2 shares a token between processes only through its token
directory, and its file store is not safe when several processes create
objects in it at once: a key one node generates can be missing, or saved
half built, on the next. Nodes sharing a SoftHSM2 token directory on one
host set `KYTHIRA_KMS_PKCS11_LOCK` to the same file (for example next to
the token directory), and each PKCS#11 call then holds an exclusive lock on
it. A network HSM's client library needs no lock.

`kms_node` can also run the HSM and an IAM replica in its own process
(`KYTHIRA_SERVICES` picks among `kms`, `hsm` and `iam`).
`kms_node --help` lists every setting; the important ones:

| Setting | What |
|---|---|
| `KYTHIRA_KMS_API_LISTEN` | the KMS API (default `0.0.0.0:8443`), TLS with the node's certificate unless `KYTHIRA_KMS_TLS_CERT` and `_KEY` say otherwise |
| `KYTHIRA_KMS_API_URLS` | every member's API URL by node id: the catalog's voters, and where a member forwards writes to the leader |
| `KYTHIRA_KMS_PEER_IDENTITIES` | the members' certificate identities: only they may forward |
| `KYTHIRA_KMS_AUTH` | `iam` (default), `static` or `both` |
| `KYTHIRA_KMS_STATIC_KEYS_FILE` | `access-key-id secret account name role` per line, for `static` and `both` |
| `KYTHIRA_KMS_TRUSTED_SERVICES` | user or role ARNs of consumers on other clusters that may forward the caller they serve |
| `KYTHIRA_KMS_REGION`, `_PARTITION` | the region and partition in key ARNs and SigV4 (`us-east-1`, `aws`) |
| `KYTHIRA_KMS_AUDIT` | `stderr` (default), `off` or `file:<path>` |
| `KYTHIRA_KMS_THROTTLING`, `_QUOTAS`, `_ACCOUNT_QUOTAS` | AWS's per-account request quotas |
| `KYTHIRA_KMS_ACCOUNT_LIMITS` | an account's key and alias counts |

## A walkthrough with the AWS CLI

Point the CLI at any member. Writes go to the catalog's leader on their
own; reads and cryptographic calls are answered where they land.

    export AWS_ACCESS_KEY_ID=... AWS_SECRET_ACCESS_KEY=... AWS_DEFAULT_REGION=us-east-1
    export AWS_CA_BUNDLE=/etc/kythira/ca.pem
    kms() { aws --endpoint-url https://kms-1.example:8443 kms "$@"; }

    KEY=$(kms create-key --description demo --query KeyMetadata.KeyId --output text)
    kms create-alias --alias-name alias/demo --target-key-id "$KEY"

    # Encrypt and decrypt with an encryption context: the context must match.
    kms encrypt --key-id alias/demo --plaintext fileb://secret.txt \
      --encryption-context app=demo --query CiphertextBlob --output text | base64 -d > secret.enc
    kms decrypt --ciphertext-blob fileb://secret.enc --encryption-context app=demo \
      --query Plaintext --output text | base64 -d

    # Envelope encryption: a data key in the clear and wrapped.
    kms generate-data-key --key-id alias/demo --key-spec AES_256

    # Signing.
    SIGN=$(kms create-key --key-usage SIGN_VERIFY --key-spec ECC_NIST_P256 \
      --query KeyMetadata.KeyId --output text)
    kms sign --key-id "$SIGN" --message fileb://doc.txt --signing-algorithm ECDSA_SHA_256 \
      --query Signature --output text | base64 -d > doc.sig
    kms verify --key-id "$SIGN" --message fileb://doc.txt --signature fileb://doc.sig \
      --signing-algorithm ECDSA_SHA_256

    # Rotation, a grant, and deletion with a waiting period.
    kms enable-key-rotation --key-id "$KEY"
    kms create-grant --key-id "$KEY" --operations Decrypt \
      --grantee-principal arn:aws:iam::111122223333:role/app
    kms schedule-key-deletion --key-id "$KEY" --pending-window-in-days 7
    kms cancel-key-deletion --key-id "$KEY"

The AWS Encryption SDK works the same way with a boto3 session whose KMS
client has `endpoint_url` set. `services/kms/tests/clients/kms_clients.py`
runs all three (CLI, boto3, Encryption SDK) against a cluster in CI; read
it for a complete, working example of each operation.

The operations Kythira does not implement (custom key stores, imported key
material, multi-Region keys and a few recent additions) answer
`UnsupportedOperationException`; `services/kms/doc/unsupported.md` lists
them and the behaviour that differs inside implemented ones.

## Authorization

### With IAM (`KYTHIRA_KMS_AUTH=iam`)

Every request is authorized by Kythira IAM (`services/iam/`, co-located in
the same `kythira_node`) as AWS authorizes it: the key's policy, the
caller's identity policies, grants, and the condition keys AWS documents
(`kms:ViaService`, `kms:CallerAccount`, `kms:EncryptionContext:*`,
`kms:GrantOperations` and the rest). A key made without a policy gets AWS's
default key policy, which lets the account's IAM policies decide; the
lockout safety check refuses a policy that would lock out the caller. Other
accounts use a key when its policy names them and their own IAM allows it.

### With static keys (`KYTHIRA_KMS_AUTH=static`)

Without IAM the static key file decides alone, by role:

- `read-only`: describe and list, including `GetKeyPolicy`;
- `read-write`: also every cryptographic operation;
- `admin`: everything.

Key policies are stored, returned and checked for form, but not evaluated,
so a policy that would deny the admin does not. Grants are stored and
listed but allow nothing. Turn IAM on before relying on either.

One exception: a co-located consumer's own call as an account's root (no
access key, `kms:ViaService` set, a key in that same account) is allowed.
DynamoDB makes such calls to open a table's key on each replica and after
restarts, long after the request that chose the key; no static key names
the root, so without the exception an encrypted table could not be read
anywhere but the node that created it. The request that chose the key was
judged by the static roles when it was made
(`front_end_config::admit_consumer_root`).

`both` sends requests signed with a key from the file to the static roles
and every other request to IAM; an access key id both know is refused.

## Kinesis and DynamoDB

Both share core's key providers (`include/raft/kms_key_provider*.hpp`). In
a `kythira_node` that runs the KMS module, both use it by default
(`KINESIS_KMS=kythira`, `KYTHIRA_DYNAMODB_KMS=kythira`); from another
cluster they reach it over HTTPS with `KINESIS_KMS_ENDPOINT` or
`KYTHIRA_DYNAMODB_KMS_ENDPOINT`, signing as a principal the KMS lists in
`KYTHIRA_KMS_TRUSTED_SERVICES`.

Only a node whose KMS runs the `front_end` role offers `kms.client`. A
consumer beside a KMS without one (a gateway or data node alone) must name
an endpoint, or it refuses to start and says so.

- Every call is made for the consumer's own caller, with `kms:ViaService`
  `kinesis.<region>.amazonaws.com` or `dynamodb.<region>.amazonaws.com`. A
  key policy that denies a role denies it through Kinesis and DynamoDB too.
- `alias/aws/kinesis` and `alias/aws/dynamodb` are the account's AWS
  managed keys, made on first use with AWS's managed key policy.
- A DynamoDB table that names no key uses DynamoDB's owned key
  (`alias/aws/dynamodb/owned`), which only DynamoDB can name and nobody can
  list, as AWS's owned keys are invisible to the account.
- Producers need `kms:GenerateDataKey` and consumers `kms:Decrypt` on a
  stream's key. Whoever creates or re-keys a table under a named key must
  be allowed to use that key; reading and writing items needs nothing on
  it, because DynamoDB holds the table key, as on AWS.

The consumers' own documents say how they use the keys:
`services/kinesis/doc/encryption.md` and `services/dynamodb/README.md`
("Tables are encrypted at rest").

## What reaches disk

| Where | What is there |
|---|---|
| KMS catalog (`kms/` in the data directory) | key metadata, aliases, policies, grants, tags; no key material, no plaintext, no ciphertext |
| The HSM's store | backing keys sealed under the HSM's master key (`doc/hsm.md`) |
| KMS audit log | one CloudTrail-shaped line per request: caller, key ARN, encryption context keys (never values), outcome; no data |
| Kinesis | records sealed before the gateway proposes them: the Raft log, segments and tiered objects hold ciphertext only |
| DynamoDB engine | item values, LSI and GSI entries sealed; partition, sort and index key values in the clear |
| DynamoDB Raft log, transaction intents | each write in the clear until the log is compacted and the transaction settles; with `KYTHIRA_RAFT_LOG_KMS` set, the Raft log (every module's) is sealed at rest |
| DynamoDB backups, archives, change records | sealed under the table's key |
| DynamoDB exports | sealed under the KMS key `S3SseKmsKeyId` names when `S3SseAlgorithm=KMS`; otherwise as the bucket stores them (a Kythira bucket directory: in the clear) |

The container scenario that checks this
(`services/hsm/tests/docker/hsm_chaos_test.cpp`,
`encrypted_services_in_kythira_node`, run by `hsm-module.yml` under Docker
and rootless Podman) writes to an encrypted table and stream and asks the
KMS for data keys while one member is killed and another cut off, then
searches every member's data directory: no data key or plaintext the KMS
handled may appear anywhere, and no item or record value in any file,
Raft logs included (the layout sets `KYTHIRA_RAFT_LOG_KMS=local`).

### Raft logs at rest

Every module's Raft log segments and snapshot files can be sealed with
AES-256-GCM under a per-node key ring (`.kiro/specs/raft-log-encryption/`,
`include/raft/raft_log_kms.hpp`). Each data directory holds a
`raft-log-keys` file with the data keys wrapped by the chosen provider;
each is unwrapped once at start.

| Variable | Meaning |
|---|---|
| `KYTHIRA_RAFT_LOG_KMS` | `off` (default), `local`, `aws`, or `kythira` (a KMS on another cluster only: a KMS cannot seal its own log) |
| `KYTHIRA_RAFT_LOG_KMS_KEY_ID` | the KMS key that wraps the data keys (`aws`, `kythira`) |
| `KYTHIRA_RAFT_LOG_PASSPHRASE` | `local`: every node's passphrase |
| `KYTHIRA_RAFT_LOG_KMS_ENDPOINT`, `_REGION`, `_CA` | where the KMS is |
| `KYTHIRA_RAFT_LOG_ENCRYPTION` | `seal` (default) or `decrypt_only` |

Turning sealing on is a rolling restart: new records are sealed, old
ones stay readable and age out with compaction. Turning it off is a
restart with `KYTHIRA_RAFT_LOG_ENCRYPTION=decrypt_only` until compaction
(or the engine's `rewrite_records()`) has removed the sealed records, then
a restart with `KYTHIRA_RAFT_LOG_KMS=off`; a node refuses to load a log
holding sealed records without its key ring. Nodes that seal and nodes
that do not replicate with each other: sealing never changes the wire.
Every module that keeps a Raft log on disk reads these settings:
DynamoDB, Kinesis, the KMS, the HSM, the ledger, IAM (including the IAM
replica a Redis gateway embeds, and `iam_node --convert-data-dir`, which
writes the converted log sealed) and Redis's disk and RocksDB layouts. A
Redis cache keeps its Raft state in memory and has nothing to seal; its
chunk store is outside the Raft log and these settings.

## Operating

- **Audit and metrics.** Each request is one JSON line on
  `KYTHIRA_KMS_AUDIT` and is counted in `kms_api_requests` and
  `kms_api_latency_seconds_*`; `kms_audit_dropped` counts lines the bounded
  queue dropped.
- **Quotas.** AWS's per-account quotas, counted on each member at the
  account's rate divided by the members, so a client bursting to every
  member at once can briefly exceed a quota by up to the member count.
- **Rotation and deletion.** One member, the holder of the job lease (a
  catalog record), runs the jobs every `KYTHIRA_KMS_JOB_INTERVAL_MS`:
  scheduled rotation, deletion at the end of the waiting period
  (destroying every backing key), settling keys a failed creation left
  `Creating`, and sweeping backing keys no key accounts for after
  `KYTHIRA_KMS_GRACE_MS`. Only a member that reaches its HSM token takes
  the lease; each pass renews it, and it lasts `KYTHIRA_KMS_JOB_LEASE_MS`
  (default 30 s, or three job intervals if longer), which is how long the
  jobs pause when the holder dies. A member that stops releases it, so
  another takes over at its next pass. Every job write carries the lease's
  fencing token, so a holder that stalled past its lease cannot commit a
  step after another took over. `kythira_kms_job_lease_holder` is 1 on the holder.
  Only front ends take the lease; data nodes report no job metrics, and
  front ends without `data` no `kythira_kms_leader`.
- **Losing members.** The catalog needs a majority to change keys.
  Cryptographic calls write nothing, but each first passes a read barrier
  through the catalog's leader (so a disabled key is never used from a
  stale replica), so they too need a leader, and a member whose HSM is
  unsealed. A member cut off from the leader answers
  `DependencyTimeoutException` until it rejoins.

## Not yet checked against AWS

Request validation and error messages follow AWS's documentation and the
botocore model. A differential run against real AWS KMS, recorded as
fixtures CI replays, is written but not yet recorded: it costs a little
money and waits for the maintainer's approval.
