# The Redis-compatible KV gateway

`redis_gateway_node` is a replicated, sharded key/value store that speaks
enough of the Redis protocol to be sccache's `redis` cache backend. It is the
daemon built by `CONFIG_REDIS_GATEWAY` (`services/redis/cmd/redis_gateway_node`), a RESP2/RESP3
front end (`services/redis/include/kythira/redis/redis_gateway.hpp`) over the `multi_raft` sharding
layer, with a state machine that splits with its shard
(`services/redis/include/kythira/redis/redis_kv_state_machine.hpp`) and an ACL with PBKDF2-hashed
secrets (`services/redis/include/kythira/redis/redis_acl.hpp`).

It began as just enough of Redis for sccache: the closure sccache puts on
the wire through OpenDAL and redis-rs (`GET SET SETEX DEL EXISTS STRLEN
GETRANGE PING AUTH HELLO SELECT CLIENT SETINFO QUIT RESET`) and the
diagnostics an operator reaches for (`COMMAND`, `INFO`, `DBSIZE`, `TTL`,
`ECHO`). The general data types work (`.kiro/specs/redis-general-data-types/`)
grows it towards Redis 7.4. Phase 1 adds strings, hashes, sets, lists,
keyspace iteration, the admin tools and transactions: *Command tables*
below lists them all, and *Differences from Redis* lists where they
answer otherwise than Redis does. These answer once the cluster has
passed the format gate (*Format level and the rolling upgrade*). A build
with the transaction adapter adds the cross-shard forms of
*Transactions* below, off unless asked for. Phase 2 adds the features below, each behind its own build
option, all on by default. A command the build does not carry is
refused with Redis's own `unknown command` error.

| Phase 2 feature | Build option | Turned on by | Chapter |
|---|---|---|---|
| Blocking list commands | `CONFIG_REDIS_GATEWAY_BLOCKING` | Always on in the build | *Blocking list commands* |
| Lua scripts and functions | `CONFIG_REDIS_GATEWAY_SCRIPTING` | Format level 5 for scripts that write; level 4 for function libraries | *Scripts*, *Functions* |
| Pub/sub, sharded channels, keyspace notifications | `CONFIG_REDIS_GATEWAY_PUBSUB` | Always on in the build; notifications by `CONFIG SET notify-keyspace-events` | *Pub/sub* |
| Replicated ACL | `CONFIG_REDIS_GATEWAY_REPLICATED_ACL` | `KYTHIRA_REDIS_ACL_MODE=catalog` (level 4) | *The replicated ACL* |
| Cluster protocol, slot keyspace, keyspace migration | `CONFIG_REDIS_GATEWAY_CLUSTER` | `KYTHIRA_REDIS_CLUSTER_MODE=on`, `KYTHIRA_REDIS_KEYSPACE=slot`, `KYTHIRA.KEYSPACE MIGRATE` | *Cluster mode* |

Which layer runs each part of these features is in
[redis-layers.md](redis-layers.md), *Phase 2 features across the layers*.
The original design, its requirements and its acceptance tests are in
`.kiro/specs/redis-compatible-kv/`.

## Where the code lives

Everything that only the gateway uses is in the `services/redis/` module
(`.kiro/specs/redis-gateway-module/`), behind `CONFIG_REDIS_GATEWAY` in
`services/redis/Kconfig`, on by default.

| Path | What |
|---|---|
| `services/redis/include/kythira/redis/` | the gateway, the KV state machines (memory, multi-version, disk-backed cache), the cache's HTTP front end, the ACL and the auth limiter, included as `<kythira/redis/…>` |
| `services/redis/cmd/redis_gateway_node/` | the daemon and its configuration |
| `services/redis/tests/` | unit and in-process integration tests, golden bytes |
| `services/redis/tests/docker/` | the sccache, cache-cluster, rolling-upgrade and transaction chaos scenarios |
| `services/redis/docker/` | the images and compose files those scenarios use |
| `services/redis/README.md` | the module's layout, CI, what it uses from core, the authentication seam, and what a split into its own repository would still need |

Core pieces it builds on stay in `include/raft/`: the
multi-Raft host, the transaction wrapper, the listeners, and
`credential_verifier.hpp`, the seam a non-password `AUTH` (IAM tokens)
plugs into. Specs written before the move name the old paths
(`include/raft/redis_*.hpp`, `cmd/redis_gateway_node/`, `docker/cache-cluster/`);
the files kept their basenames, so `git log --follow` reaches their history.
`.github/workflows/redis-module.yml` runs the module's tests and container
scenarios on the pull requests that touch it.

### Build options

The module's Kconfig symbols (`services/redis/Kconfig`; pick them with a
defconfig under `configs/`):

| Symbol | Default | What |
|---|---|---|
| `CONFIG_REDIS_GATEWAY` | `y` | The module and `redis_gateway_node`. Off (`configs/ci_no_redis_defconfig`), nothing under `services/redis/` is built |
| `CONFIG_REDIS_GATEWAY_DATA_TYPES` | `y` | The phase 1 commands of `.kiro/specs/redis-general-data-types/` (the commands marked † in *Command tables*). Off, they answer `unknown command` as they did before the spec, `COMMAND` leaves them out, and the node reports format level 2, so `KYTHIRA.FORMAT UPGRADE 3` refuses while such a node holds a replica |
| `CONFIG_REDIS_GATEWAY_TRANSACTIONS` | `n` | Cross-shard transactions (*Transactions*) |
| `CONFIG_REDIS_GATEWAY_SNAPSHOT_ISOLATION` | `n` | Snapshot isolation on top of transactions (*Snapshot isolation*) |
| `CONFIG_REDIS_GATEWAY_IAM` | `y` | `AUTH` with IAM tokens (*IAM authentication*); needs `CONFIG_IAM` |
| `CONFIG_REDIS_GATEWAY_ENGINE` | `n` | `KYTHIRA_CACHE_PERSISTENCE=engine` on RocksDB (*Engine storage*) |
| `CONFIG_REDIS_CLUSTER_MEMBER` | `y` | Joining a self-managed Redis or Valkey Cluster as members (`KYTHIRA.CLUSTER`; [redis-cluster-membership.md](redis-cluster-membership.md)). A gateway runs none until `KYTHIRA_REDIS_CLUSTER_BUS_PORT` is set |

The layer roles (*Layers*) are not a build option: every build has all
three, and a node that sets none runs them all, as it always has.

## Running a cluster

Every voter runs one daemon. A daemon is configured entirely through the
environment; the only arguments are `--help` and the `--hash-secret`
subcommand.

```sh
export KYTHIRA_NODE_ID=1
export KYTHIRA_PEERS="1=http://kv1:7000,2=http://kv2:7000,3=http://kv3:7000"
export KYTHIRA_SHARD_CUTS="sccache/8"
export KYTHIRA_REDIS_ACL_FILE=/etc/kythira/acl.txt
export KYTHIRA_REDIS_INTERNAL_SECRET="$(cat /run/secrets/kythira-internal)"
export KYTHIRA_REDIS_TLS_LISTEN=0.0.0.0:6380
export KYTHIRA_REDIS_TLS_CERT=/etc/kythira/kv.crt   # names this node's host
export KYTHIRA_REDIS_TLS_KEY=/etc/kythira/kv.key
export KYTHIRA_REDIS_TLS_CA=/etc/kythira/ca.crt     # the CA the peers chain to
redis_gateway_node
```

With a TLS listener, forwarding goes to each peer's TLS listener (`kv2:6380`
here, derived from `KYTHIRA_PEERS` and the TLS listen port; set
`KYTHIRA_REDIS_PEER_GATEWAYS` when the peers listen elsewhere). See
*Forwarding security* below.

`services/redis/docker/sccache-e2e-compose.yml` is a complete three-node example, and
`services/redis/docker/redis_gateway_node/Dockerfile` packages the host-built binary the same
way the other daemons in `docker/` are packaged (`make docker-redis-gateway-image`).

### Environment variables

Raft and sharding:

| Variable | Default | Meaning |
|---|---|---|
| `KYTHIRA_NODE_ID` | required | This node's id: a positive integer, or in a `KYTHIRA_NODE_ID_KIND=text` build also canonical composite text or `metadata:<provider>` (see `README.md`, "Node ids in the host binaries") |
| `KYTHIRA_PEERS` | required | `id=http://host:port,...` for every voter, this node included; each id in the form `KYTHIRA_NODE_ID` takes, never `metadata:` |
| `KYTHIRA_RAFT_BIND` | `0.0.0.0` | Bind address for Raft RPCs |
| `KYTHIRA_ALLOW_PLAINTEXT_RAFT` | `false` | Raft RPC has no TLS. The daemon refuses to start on a non-loopback `KYTHIRA_RAFT_BIND` unless this is `true`, and warns at every start when it is |
| `KYTHIRA_RAFT_PORT` | `7000` | Raft RPC port |
| `KYTHIRA_WIRE_SERIALIZER` | `cbor` | `cbor` or `json` for Raft RPCs; see *Serializer* below |
| `KYTHIRA_SHARD_CUTS` | none | Comma-separated initial shard boundaries; empty means one shard |
| `KYTHIRA_TICK_INTERVAL_MS` | `2` | Raft tick |
| `KYTHIRA_ELECTION_TIMEOUT_MIN_MS` / `_MAX_MS` | `150` / `300` | Election timeout range |
| `KYTHIRA_HEARTBEAT_INTERVAL_MS` | `50` | Leader heartbeat |
| `KYTHIRA_RPC_TIMEOUT_MS` | `1000` | Per-RPC timeout |
| `KYTHIRA_POLICY_INTERVAL_MS` | `10000` | How often the host's placement policy (splits, eviction, expiry sweeps) runs |
| `KYTHIRA_EXECUTOR_STRIPES` | `4` | multi_raft executor stripes |
| `KYTHIRA_LOG_LEVEL` | `info` | `trace`, `debug`, `info`, `warning`, `error` or `critical`, applied to the daemon and every per-shard logger |

The Redis front end:

| Variable | Default | Meaning |
|---|---|---|
| `KYTHIRA_REDIS_ROLES` | `gateway,front_end,data` | The layers this node runs (`.kiro/specs/redis-general-data-types/` Requirement 16), reported as `INFO`'s `kythira_roles:` and kythira_node's `kythira_redis_role{role=...}`. Any non-empty subset serves, and `migration` alone runs only migration workers ([Migration nodes](#migration-nodes)): without `data` a `front_end` or `migration` node needs `KYTHIRA_REDIS_DATA_NODES`, a `gateway` without `front_end` needs `KYTHIRA_REDIS_FRONT_ENDS`, and a node without `gateway` serves only other nodes. A set that is not all three needs layer identities over TLS, or `KYTHIRA_NODE_INSECURE_PLAINTEXT=1`. See [redis-layers.md](redis-layers.md). In kythira_node it is the Redis module's own, never another module's |
| `KYTHIRA_REDIS_DATA_NODES` | none | For a node without `data`: the data nodes' gateway addresses, comma-separated `host:port` (names or literals, resolved when used). Required on such a node, ignored on any other |
| `KYTHIRA_REDIS_FRONT_ENDS` | none | For a `gateway` without `front_end`: the front ends' listener addresses (their TLS listeners under layer TLS), comma-separated `host:port` or `id=host:port`, resolved when used. Such a node needs this, `KYTHIRA_REDIS_FRONT_ENDS_DNS` or `KYTHIRA_REDIS_MEMBERSHIP`; ignored on any other |
| `KYTHIRA_REDIS_FRONT_ENDS_DNS` | none | One `name:port`: every address the name resolves to is a front end, re-resolved every `KYTHIRA_REDIS_DISCOVERY_INTERVAL_MS` (`5000`). See [redis-layers.md](redis-layers.md#layer-membership) |
| `KYTHIRA_REDIS_MEMBERSHIP` | none | Node ids (from `KYTHIRA_PEERS`) of the layer membership group's voters, 1, 3 or 5. Listed nodes hold the group; every gateway and front end announces itself, reports its load every `KYTHIRA_REDIS_MEMBERSHIP_INTERVAL_MS` (`1000`) and follows its drain state |
| `KYTHIRA_REDIS_ADVERTISE` | the listener's address, else host name and port | The `host:port` other layers reach this node on, as announced to the group |
| `KYTHIRA_REDIS_PLACEMENT_GROUP` | none | The placement group announced to the group |
| `KYTHIRA_REDIS_FRONT_END_INDEX` | the node id, when 1-16383 | The number that names this front end in the `SCAN` cursors it issues |
| `KYTHIRA_REDIS_CAPACITY_LAYER` | none | `gateway` or `front_end`: the membership group's leader scales that layer through the capacity controller. Needs `KYTHIRA_REDIS_MEMBERSHIP`. See [redis-layers.md](redis-layers.md#scaling-a-stateless-layer) |
| `KYTHIRA_REDIS_CAPACITY_DRY_RUN` | `true` | Decide and log, but add and remove nothing |
| `KYTHIRA_REDIS_CAPACITY_SCALE_IN` | `true` | Remove members too, not only add them |
| `KYTHIRA_REDIS_CAPACITY_MIN_MEMBERS` / `_MAX_MEMBERS` | `2` / three times the first size seen | The layer's bounds |
| `KYTHIRA_REDIS_CAPACITY_REQUESTS_HIGH` / `_LOW` | `2000` / `600` | Commands per second per member; `0` turns the signal off |
| `KYTHIRA_REDIS_CAPACITY_CONNECTIONS_HIGH` / `_LOW` | `0` / `0` (off) | Open connections per member |
| `KYTHIRA_REDIS_CAPACITY_OVERLOAD_CPU` | `0.85` | The CPU share at which a member counts as overloaded; `0` turns the signal off |
| `KYTHIRA_REDIS_CAPACITY_SUSTAINED_MS` / `_SCALE_IN_SUSTAINED_MS` / `_COOLDOWN_MS` | `120000` / `900000` / `300000` | How long a signal must hold before a member is added or removed, and the gap between decisions |
| `KYTHIRA_REDIS_CAPACITY_DRAIN_DEADLINE_MS` | `600000` | How long a drain may take before it is abandoned |
| `KYTHIRA_REDIS_CAPACITY_INTERVAL_MS` | `5000` | How often the loop runs |
| `KYTHIRA_REDIS_CAPACITY_PROVIDER` | `docker` | The quorum manager. Only `docker` so far |
| `KYTHIRA_REDIS_CAPACITY_DOCKER_URL` | `unix:///var/run/docker.sock` | The Docker (or Podman) API |
| `KYTHIRA_REDIS_CAPACITY_DOCKER_IMAGE` / `_NETWORK` / `_CLUSTER` | none | The new members' image, network and cluster label. Required with the loop |
| `KYTHIRA_REDIS_CAPACITY_NODE_PORT` | this node's Raft port | The new members' Raft port |
| `KYTHIRA_REDIS_CAPACITY_JOIN_ENV` | none | `KEY=VALUE;...` every new member gets after its `KYTHIRA_NODE_ID` |
| `KYTHIRA_REDIS_CLUSTER` | `KYTHIRA_CLUSTER`, else `default` | The cluster named in layer identities, `kythira://redis/<cluster>/<node id>?roles=...`. A peer certificate naming another cluster carries no identity |
| `KYTHIRA_NODE_INSECURE_PLAINTEXT` | unset | `1` lets a node that is not co-located run without layer identities: the internal secret then stands in for every role, over plaintext. For tests and isolated networks |
| `KYTHIRA_REDIS_DRAIN_TIMEOUT_MS` | `10000` | On shutdown, how long commands already received may finish before the connections close |
| `KYTHIRA_REDIS_CURSOR_DRAIN_MS` | `60000` | How long a draining front end waits for its open `SCAN` cursors before it reports itself drained |
| `KYTHIRA_REDIS_JOIN` | `false` | A data node that founds no group: the groups add it through `KYTHIRA.EVACUATE`. A node that left the data layer joins without it. See [redis-layers.md](redis-layers.md#adding-data-to-a-node) |
| `KYTHIRA_REDIS_REPLICAS` | founding voters | The voters per group an evacuation keeps (1 to 64) |
| `KYTHIRA_REDIS_DISCARD_REPLICAS` | `false` | Lets a node that still holds replicas start without `data`, deleting them. Without it, such a node refuses to start until `KYTHIRA.EVACUATE RELEASE` |
| `KYTHIRA_REDIS_LISTEN` | `0.0.0.0:6379` | Plaintext RESP listener. The daemon warns at every start that secrets and values cross this unencrypted; set it empty to run TLS-only |
| `KYTHIRA_REDIS_TLS_LISTEN` | none | TLS listener; needs `_TLS_CERT` and `_TLS_KEY` |
| `KYTHIRA_REDIS_TLS_CERT` / `_TLS_KEY` / `_TLS_CA` | none | PEM server certificate, key and (for client certificates) the CA to verify them against |
| `KYTHIRA_REDIS_REQUIRE_CLIENT_CERT` | `false` | Refuse TLS clients without a certificate |
| `KYTHIRA_REDIS_ACL_FILE` | required unless anonymous | The ACL file; format below. A file that fails to parse stops the daemon before it binds a port |
| `KYTHIRA_REDIS_ACL_MODE` | `file` | `file`: the ACL file is the table and `ACL SETUSER`/`DELUSER` are refused. `catalog`: the replicated ACL, users kept in the catalog group (level 4) and changed with `ACL`; the file is imported once. Needs a build with `CONFIG_REDIS_GATEWAY_REPLICATED_ACL` (default on); see *The replicated ACL* |
| `KYTHIRA_REDIS_ACL_ALLOW_SHA256` | `false` | Accept Redis's `ACL SETUSER ... #<sha256>` secrets. Off, they are refused: a bare digest is far weaker than the PBKDF2 records |
| `KYTHIRA_REDIS_CLUSTER_MODE` | `off` | Answer the Redis Cluster protocol (`CLUSTER`, `READONLY`, `READWRITE`, `ASKING`) and apply its one-slot rule, for clients that need a cluster endpoint; see *Cluster mode*. Needs a build with `CONFIG_REDIS_GATEWAY_CLUSTER` (default on) |
| `KYTHIRA_REDIS_CLUSTER_ANNOUNCE` | the advertised address | The `host:port` `CLUSTER SLOTS` names for this gateway, e.g. a load balancer in front of the gateways |
| `KYTHIRA_REDIS_CLUSTER_CROSS_SLOT` | `deny` | `allow` lets multi-key commands span slots in cluster mode, as they span groups outside it; needs `KYTHIRA_REDIS_TRANSACTIONS=on` |
| `KYTHIRA_REDIS_KEYSPACE` | `ordered` | `slot` routes keys by Redis hash slot, so each group owns a slot range and `CLUSTER SLOTS` names each range's leader's gateway; see *The slot keyspace*. Needs a `CONFIG_REDIS_GATEWAY_CLUSTER` build, `KYTHIRA_CACHE_PERSISTENCE=memory` and the data role on every node. `KYTHIRA_SHARD_CUTS` entries are then slots (1-16383). Every node of a cluster must use the same value |
| `KYTHIRA_REDIS_CLUSTER_REDIRECTS` | `off` | `on` (slot keyspace): a command for a slot another node leads answers `-MOVED slot host:port` with that node's gateway |
| `KYTHIRA_REDIS_ALLOW_ANONYMOUS` | `false` | Run with no ACL at all. Every connection is an admin. The daemon warns at every start |
| `KYTHIRA_REDIS_READ_CONSISTENCY` | `leader` | `leader` (reads go to the shard leader), `any_replica` (any local replica answers, may lag) or `linearizable` (a read goes through the log) |
| `KYTHIRA_REDIS_MAX_VALUE_BYTES` | `8388608` | Largest value a `SET` may carry; larger is refused |
| `KYTHIRA_REDIS_MAX_COLLECTION_BYTES` | `67108864` | Largest total size of one hash, set or list (each element's bytes plus 16); a write past it is refused |
| `KYTHIRA_REDIS_MAX_COLLECTION_ELEMENTS` | `4194304` | Most elements in one hash, set or list; a write past it is refused |
| `KYTHIRA_REDIS_MAX_CLIENTS` | `1024` | Connection cap; beyond it new connections are refused. `CONFIG SET maxclients` replaces it on every node |
| `KYTHIRA_REDIS_IDLE_TIMEOUT_MS` | `300000` | Idle connections are closed after this. `CONFIG SET timeout` (seconds, `0` for none) replaces it on every node |
| `KYTHIRA_REDIS_COMMAND_TIMEOUT_MS` | `5000` | A command that cannot be committed in this time answers with an error |
| `KYTHIRA_REDIS_CURSOR_IDLE_MS` | `600000` | A `SCAN`, `HSCAN` or `SSCAN` cursor unused this long is forgotten; using it then answers `-ERR invalid cursor` |
| `KYTHIRA_REDIS_MAX_CURSORS` | `100000` | Cursors one node holds at once; past it the least recently used is forgotten |
| `KYTHIRA_REDIS_KEYS_LIMIT` | `10000` | Most keys `KEYS` returns; past it `KEYS` answers an error rather than a truncated list |
| `KYTHIRA_REDIS_ALLOW_FLUSH` | `false` | Let admins run `FLUSHDB` and `FLUSHALL`. Off, both answer an error and the refusal is audited |
| `KYTHIRA_REDIS_ENABLE_DEBUG` | `off` | Redis 7's `enable-debug-command`: `on` lets admins run `DEBUG`, `local` only from loopback connections; off, `DEBUG` answers Redis's refusal. `CONFIG GET enable-debug-command` shows it |
| `KYTHIRA_REDIS_RANGE_DELETE_KEYS` | `1000` | Most keys one log entry of `KYTHIRA.DELPREFIX` or a flush deletes (1 to 1000000); a larger range takes several entries |
| `KYTHIRA_REDIS_SLOWLOG_SLOWER_THAN_US` | `10000` | Commands slower than this many microseconds go to `SLOWLOG`; negative disables it, `0` logs everything. `CONFIG SET slowlog-log-slower-than` replaces it on every node |
| `KYTHIRA_REDIS_SLOWLOG_MAX_LEN` | `128` | Entries `SLOWLOG` keeps; the oldest is dropped past it. `CONFIG SET slowlog-max-len` replaces it on every node |
| `KYTHIRA_REDIS_LATENCY_MONITOR_THRESHOLD_MS` | `0` | Redis's `latency-monitor-threshold`: commands at least this many milliseconds long are `LATENCY` samples (event `command`, or `fast-command` for commands Redis flags fast); `0` records none. `CONFIG SET latency-monitor-threshold` replaces it on every node |
| `KYTHIRA_REDIS_MAX_SHARD_BYTES` | `1073741824` | Per-shard budget; over it the leader evicts least-recently-used keys (the LRU is the leader's own view and starts over on a leadership change). Under snapshot isolation it counts each key's newest value, not the older versions waiting for garbage collection. A cluster that is a replica (`REPLICAOF`) never evicts, as a Redis replica ignores `maxmemory` by default |
| `KYTHIRA_REDIS_SWEEP_BATCH` | `1024` | Expired keys removed per sweep command |
| `KYTHIRA_REDIS_IMMUTABLE_VALUES` | `true` | A `SET` to an existing key with different bytes is refused. sccache keys are content hashes, so a conflicting write is a corrupted client, not an update |
| `KYTHIRA_REDIS_MIGRATION_KMS` | (the Raft log's `KYTHIRA_RAFT_LOG_KMS`) | The KMS provider that seals `KYTHIRA.MIGRATE SECRET` values: `off`, `local`, `aws` or `kythira`, with `KYTHIRA_REDIS_MIGRATION_KMS_KEY_ID`, `_PASSPHRASE`, `_KMS_ENDPOINT`, `_KMS_REGION` and `_KMS_CA` as for the Raft log. Every gateway needs the same one |
| `KYTHIRA_REDIS_MIGRATION_DIR` | (empty) | The directory `KYTHIRA.RDB IMPORT` reads RDB files from and `KYTHIRA.RDB EXPORT` writes them to; paths are relative to it and may not leave it. Empty refuses both |
| `KYTHIRA_REDIS_REPL_BACKLOG_BYTES` | `67108864` | Each group's change feed for outbound replication keeps at most this many bytes of effects; a replica further behind takes a full sync |
| `KYTHIRA_REDIS_REPL_RDB_VERSION` | `11` | The RDB version of an outbound replica's full sync and `RESTORE` payloads: 10, 11, 12 or 80 (Valkey). 11 suits Redis 7.2+ and Valkey; 10 Redis 7.0 |
| `KYTHIRA_REDIS_FORWARDING` | `true` | Forward a command whose shard this node does not lead to the leader's gateway, one hop. Off, the client gets a retryable error instead |
| `KYTHIRA_REDIS_INTERNAL_USER` | `kythira-internal` | The ACL user forwarded commands authenticate as on the peer |
| `KYTHIRA_REDIS_INTERNAL_SECRET` | none | That user's secret. Empty disables forwarding. The daemon appends the user to the loaded ACL itself, so the file never carries it |
| `KYTHIRA_REDIS_FORWARD_TLS` | `true` when `TLS_LISTEN` is set | Forward to the peers' TLS listeners |
| `KYTHIRA_REDIS_FORWARD_TLS_CA` | `_TLS_CA` | CA every peer's certificate must chain to. Forwarding over TLS without one refuses to start |
| `KYTHIRA_REDIS_FORWARD_TLS_CERT` / `_KEY` | `_TLS_CERT` / `_TLS_KEY` | Client certificate presented to peers that require one; it needs the `clientAuth` extended key usage, or none |
| `KYTHIRA_REDIS_ALLOW_PLAINTEXT_FORWARDING` | `false` | Forward over plaintext TCP, sending the internal secret unencrypted. Without this or TLS forwarding, a command for a shard led elsewhere gets the retry error |
| `KYTHIRA_REDIS_PEER_GATEWAYS` | peer host + `LISTEN` port (`TLS_LISTEN` port when forwarding over TLS) | `id=host:port,...` of every peer's RESP listener, for forwarding |
| `KYTHIRA_REDIS_IO_THREADS` | `2` | Listener/IO threads |
| `KYTHIRA_REDIS_WORKER_THREADS` | `8` | Command workers |
| `KYTHIRA_REDIS_LOG_COMMANDS` | `false` | Log every command (keys, never values or secrets) at debug |
| `KYTHIRA_REDIS_COMPAT_VERSION` | `7.0.0` | The Redis compatibility level reported as `HELLO`'s `version` and `INFO`'s `redis_version`; see *Server identity*. Must be a plain `major.minor.patch`, or the node refuses to start |
| `KYTHIRA_REDIS_TRANSACTIONS` | `off` | Run `MSET`, multi-key `DEL`, `MGET` and `MULTI`/`EXEC`/`DISCARD` as cross-shard transactions; see *Transactions*. Refused at startup by a build without `CONFIG_REDIS_GATEWAY_TRANSACTIONS=y`, and with `KYTHIRA_CACHE_PERSISTENCE=file` (allowed with `memory` and `engine`) |
| `KYTHIRA_REDIS_NOTIFY_KEYSPACE_EVENTS` | empty (off) | `notify-keyspace-events` in Redis's letters (`KEA`, `Ex`, ...) until `CONFIG SET` stores one in the catalog; see *Keyspace notifications*. A letter Redis does not know is refused at startup |
| `KYTHIRA_REDIS_TXN_ISOLATION` | `read_committed` | Each connection's isolation until it sends `KYTHIRA.ISOLATION`. A level the build cannot give refuses to start |
| `KYTHIRA_REDIS_TXN_MAX_RETRIES` | `2` | Automatic retries of a transaction that met another one's lock, each under a fresh transaction id |
| `KYTHIRA_REDIS_TXN_VERSION_BUDGET_BYTES` | `268435456` | Under snapshot isolation, the bytes one shard's old versions may hold before its leader collects them early (one minute instead of ten, never past a running transaction that holds a key there); `0` always waits the full ten minutes. See *Transactions* |
| `KYTHIRA_REDIS_TXN_LOCK_TTL_MS` | `3000` | How long a prepared write stays locked without its coordinator's heartbeat before any party may abort the transaction |

`KYTHIRA_RAFT_BIND` and the host part of the two listen addresses accept:

- An IPv4 or IPv6 literal. `0.0.0.0` is IPv4 only and `::` is IPv6 only.
  In a listen address, write IPv6 in brackets, for example `[::1]:6379`.
- `*`, which listens on both `0.0.0.0` and `::` with separate sockets.
- A host name listed in `/etc/hosts`. DNS is never consulted. The daemon
  listens on every address the name is listed under, so `localhost` covers
  `127.0.0.1` and `::1`. Each address must belong to this host, or the
  daemon refuses to start.

The `KYTHIRA_CACHE_*` variables of the disk-backed mode, which is the
default, are under *The disk-backed cache* below.

### Shard cuts

Keys are plain byte strings ordered lexicographically, and a shard is a
half-open range of them. `KYTHIRA_SHARD_CUTS` gives the initial boundaries;
the host splits shards further as they grow. sccache keys have the shape
`<prefix><h>/<h>/<h>/<64 hex>` where `h` is a hex digit of the hash, so with
`SCCACHE_REDIS_KEY_PREFIX=sccache/` the cut `sccache/8` puts half the keys in
each shard. Cuts that sit outside the keys actually written are harmless but
useless.

## The ACL file

One user per line; `#` starts a comment and blank lines are ignored:

```
user <name> <secret-record|nopass|disabled> <role> [rule or scope ...] [cert=<subject>] [auth=password|iam|both]
```

- `<secret-record>` is `pbkdf2-sha256$<iterations>$<base64 salt>$<base64 key>`
  as printed by `redis_gateway_node --hash-secret [iterations]`, which reads
  the secret from stdin so it never appears on a command line or in shell
  history. `nopass` means the user has no password: it can only connect
  with a client certificate, so the line must carry a `cert=` (the ACL is
  rejected otherwise) and `AUTH` as that user always fails. `disabled` in
  this position keeps the line but lets nobody authenticate as the user.
- `<role>` is the starting set of commands, named by Redis ACL categories:
  `read_only` is `+@all -@write -@admin -@dangerous` (the reads, the
  connection commands, `COMMAND`, `MULTI`/`EXEC`), `read_write` is
  `+@all -@admin -@dangerous` (adds `SET`, `DEL` and every write) and
  `admin` is `+@all` (adds `INFO` and `KYTHIRA.FORMAT`). One exception:
  `EVAL`, `EVALSHA` and `SCRIPT` are in `read_write`, not `read_only`,
  although their categories (`@scripting @slow`) name no write, because a
  script may write and `SCRIPT` changes the cache every client shares;
  `EVAL_RO` and `EVALSHA_RO` stay in `read_only`. `ro` and `rw` are
  accepted abbreviations. `none` starts from no commands, as a Redis or
  ElastiCache user does, so an access string can follow it verbatim (see
  *ElastiCache access strings* below). A command's categories are the ones
  `COMMAND INFO` reports; a subcommand is matched by its own, as in Redis
  (`OBJECT ENCODING` is `@read`, `CLIENT LIST` and `CLIENT KILL` are
  `@admin @dangerous`).
- Rules after the role edit that set, left to right, the later rule
  winning as in Redis: `+@<category>` / `-@<category>` (`@string`, `@hash`,
  `@set`, `@list`, `@keyspace`, `@read`, `@write`, `@admin`,
  `@dangerous`, `@connection`, `@transaction`, `@fast`, `@slow`, ...;
  categories with no command in this build yet, like `@stream`, are
  accepted and match nothing), `+<command>` / `-<command>`, and
  `allcommands` / `nocommands`. A rule never reaches a command the build
  does not ship; one naming a command Redis 7.2 or Valkey 8 knows that this
  build does not ship (`-setbit`) is accepted and matches nothing, and a
  name neither knows rejects the file. Subcommand rules (`+client|list`)
  are refused for a command this build ships.
- Key scopes are prefixes. A bare word, or `~prefix`, lets the user read and
  write keys under it; `*`, `~*` and `allkeys` mean every key.
  `%R~prefix` grants reads only and `%W~prefix` writes only (`%RW~` is
  `~`). What a command needs of each key follows Redis's key specs. One
  that only looks at a key's metadata (`EXISTS`, `TYPE`, `STRLEN`,
  `TOUCH`, `OBJECT`, `MEMORY USAGE`) accepts either scope; the TTL family
  reads. One that both writes and returns or uses the old value (`INCR`,
  `GETDEL`, `GETEX`, `GETSET`, `SET ... GET`) needs a scope granting both,
  as in Redis: `%R~*` with `%W~app:` does not let `INCR app:n` through.
  Sources and destinations differ: `COPY` and the `*STORE` set commands
  read their sources and only write the destination, and `RENAME`,
  `SMOVE`, `LMOVE` and `RPOPLPUSH` read and write the source but only
  write the destination. A trailing `*` is
  optional (`~app:*` is `~app:`); any other glob character rejects the
  file. A user with no scope can run `PING` and nothing that names a key:
  scope is granted, never assumed.
- `mutable~prefix` names keys the immutable-value rule lets this user
  change (see *Strings*). It grants no access by itself.
- Pub/sub channels: `allchannels` grants every channel, `&pattern` the
  channels matching a glob, and `resetchannels` drops the grants before it.
  With none of them a user reaches no channel, Redis 7's default (see
  *Pub/sub*). `@pubsub` names the pub/sub commands in `+`/`-` rules.
- `cert=<subject>` maps an mTLS client certificate's subject to this user,
  so it is authenticated on connect without an `AUTH`.
- `auth=` says how `AUTH` authenticates the user: `password` (the default)
  against the secret record, `iam` only with an ElastiCache-style IAM auth
  token, and `both` with a token first and then the password. A repeated or
  unknown value rejects the file. Tokens are checked only by a
  `redis_gateway_node` built with `CONFIG_REDIS_GATEWAY_IAM` and started
  with `KYTHIRA_IAM_VOTERS` (see "IAM authentication" below); anywhere else
  an `auth=iam` user cannot log in at all and an `auth=both` user logs in by
  password. For an `iam` or `both` user, `nopass` needs no `cert=`, and
  `disabled` means "no password" rather than "no login".

**Rolling upgrades.** A gateway built before `auth=` existed reads
`auth=iam` as a key prefix and still accepts the user's password for keys
starting `auth=iam`. Run the new build on every gateway in the cluster
before any ACL file uses `auth=`. Where that cannot be guaranteed, give an
IAM-only user the secret `disabled`: an old build refuses that user
outright, and a new one logs it in with a token only.

The rules and scopes above have the same hazard: a gateway built before
them reads every one of these words as a key prefix. Most of that fails
closed: `~app:`, `%R~app:` and `mutable~app:` become prefixes no key
starts with, so the old gateway refuses those keys (or keeps them
immutable), and `+@hash` grants nothing it did not already. A `-` rule
fails open: an old gateway ignores `-flushdb` and the role's full set
applies. So upgrade every gateway before adding `-` rules or narrowing a
user with `%R~`/`%W~`, or meanwhile give the user the narrower role. The
original line format reads exactly as before, except that a bare prefix
beginning with `+`, `-`, `~` or `%`, or spelled `allkeys`, `allcommands`,
`nocommands`, `mutable~...`, `allchannels`, `resetchannels` or
`&...`, is now syntax: write such a prefix as `~<prefix>`. A gateway built
before channel grants reads `allchannels` and `&pattern` as key prefixes
(granting keys that start with those words) and serves no pub/sub anyway,
so upgrade every gateway before adding them. `services/redis/tests/golden/redis/acl_permissions.txt` pins
what the original lines grant.

**ElastiCache access strings** (redis-general-data-types Requirement
25.3). After the `none` role, a line reads an ElastiCache or Redis access
string as ElastiCache does:

```
user app pbkdf2-sha256$600000$...$...  none on ~app:* &* +@string -@dangerous
```

`on` and `off` enable and disable the user (`on` never enables one whose
secret is `disabled`); `&<pattern>`, `allchannels` and `resetchannels` are
accepted and grant nothing until pub/sub ships; `resetkeys` drops the key
scopes before it and `reset` starts the user over (disabled, no commands,
no keys). A bare word is an error rather than a key prefix, and so is a
password word (`>secret`, `nopass`): the secret is the line's third word.
Key patterns are prefixes here as everywhere (`~app:*`), so a pattern
with a glob in the middle (`~user:*:profile`) rejects the file. To the
cache's HTTP front end, which knows roles and not rules, a `none` user is
`read_only`. The replay test logs in with 22 such strings (ElastiCache's
own examples and one per kind of word) and sends a probe for every
command: the gateway grants exactly what Redis 7.2 and Valkey 8's
`ACL DRYRUN` grant (`services/redis/tests/differential/recs/acl/`).

Example, the shape of a build farm:

```
# the main-branch runners populate the cache
user ci-main   pbkdf2-sha256$600000$...$...  read_write sccache/
# PR runners read it and cannot poison it
user ci-pr     pbkdf2-sha256$600000$...$...  read_only  sccache/
# operators
user ops       pbkdf2-sha256$600000$...$...  admin      *  cert=CN=ops.example
```

A refused command answers `-NOPERM ...` and the daemon logs one audit line
per refusal (`redis audit`, tagged `stream=audit`) naming the user, the source
address, the command and the reason, and never the secret or the value.
Failed `AUTH`s are rate-limited per source (the IPv4 address, or the IPv6
/64; not per connection, so reconnecting does not reset the count), because
each one costs a PBKDF2 derivation. An attempt is counted when it starts and
refunded if it succeeds, so concurrent guesses cannot overrun the limit.
Clients behind one NAT share a budget; size `_auth_failure_limit`
accordingly. At most `_max_concurrent_auth` derivations run at once across
the gateway (default: half the worker pool); past that `AUTH` answers
`-ERR too many concurrent authentication attempts, retry later`, which
keeps the other workers free for authenticated traffic.

Until a connection authenticates it is held to Redis's limits for
unauthenticated clients: at most 10 arguments of at most 16 KiB each, parsed
one command at a time. Once authenticated, a command may have up to 1,048,576
arguments of up to 32 MiB each, within 64 MiB buffered per connection. A
client that pipelines `AUTH` and a large `SET` in one
write is fine; the `SET` is parsed after `AUTH` has run. A client that stops
reading its replies stops having its commands executed once
`_max_output_buffer_bytes` (32 MiB; 64 KiB before `AUTH`) of replies are
waiting for it, and the idle timeout eventually closes it.

### The replicated ACL

With `KYTHIRA_REDIS_ACL_MODE=catalog` the users live in the catalog group
(see *The catalog group*, which `KYTHIRA.FORMAT UPGRADE 4` creates) and the
`ACL` command changes them on every gateway at once:

- **First start.** When the catalog has never imported an ACL, the first
  gateway to see it writes the ACL file's users into it, then records the
  import (the catalog setting `kythira-acl-imported`). From then on the
  file is not read again; a changed file changes nothing, and the gateway
  logs a warning saying so. Deleting every user later does not bring the
  file back on a restart. Until the catalog exists the file is the table,
  as in file mode.
- **Changes.** `ACL SETUSER`, `DELUSER` and `LOAD` reply once every gateway
  the node knows has installed the new table; a gateway that did not
  confirm is named in a `-TRYAGAIN` reply (the change still applied). A
  connection already logged in sees the change at its next command: a user
  deleted or switched `off` gets `-NOAUTH` and must log in again, any
  other change takes effect for it at once.
- **Secrets.** `>password` is hashed with PBKDF2 on the gateway that runs
  `SETUSER` (`redis_acl_default_iterations`), so the plaintext never enters
  the log or the catalog; `<password` removes it, `resetpass` drops all.
  Redis's `#<sha256>` is refused unless `KYTHIRA_REDIS_ACL_ALLOW_SHA256` is
  on, and is then stored as `sha256$<hex>`; `!<hash>` removes it. A user
  holds one secret: a second `>` replaces the first.
- **Rules.** Redis's: `on`/`off`, `~pattern`, `%R~`/`%W~`, `allkeys`,
  `resetkeys`, `&pattern`, `allchannels`, `resetchannels`, `+@cat`, `-@cat`,
  `+cmd`, `-cmd`, `allcommands`, `nocommands`, `nopass`, `reset`. Kythira's
  are prefixed `kythira:` so Redis's own parser would refuse them rather
  than misread them: `kythira:role=read_only|read_write|admin` (the
  starting command set), `kythira:auth=password|iam|both`,
  `kythira:cert=<subject>`, `kythira:resetcerts`,
  `kythira:mutable~<prefix>` and `kythira:resetmutable`. Key patterns are
  prefixes as in the file (`~app:*`); selectors (`(...)`), subcommand rules
  (`+config|get`) and other glob characters are refused. A user switched
  `on` needs a password or a `kythira:cert=` subject (or `kythira:auth=iam`):
  Kythira has no passwordless login. A new user starts `off`, `read_only`,
  with no keys and `-@all`, as in Redis.
- **Reading.** `ACL USERS`, `LIST` (the file format), `GETUSER` (Redis's
  map: flags, passwords as their stored records, commands, keys,
  channels), `DRYRUN <user> <command> [args]`, `CAT [category]`. `WHOAMI`,
  `GENPASS [bits]`, `CAT` and `HELP` need no admin role; the rest do.
- **ACL LOG.** Each gateway keeps its last 128 refusals (command, key,
  channel and failed `AUTH`), fed by the audit stream; a repeat of the same
  refusal within 60 seconds raises the entry's count. `ACL LOG RESET`
  clears it. The log is per gateway, as Redis's is per server.
- **The internal user** (`KYTHIRA_REDIS_INTERNAL_USER`) is each node's own,
  made from its secret: it never enters the catalog, `ACL` does not list
  it, and `SETUSER`/`DELUSER` refuse it.

**Moving between the modes.** File to catalog: set
`KYTHIRA_REDIS_ACL_MODE=catalog` on every gateway and restart them; the
first start imports the file. Catalog to file: `ACL SAVE` writes the
catalog's users to the gateway's `KYTHIRA_REDIS_ACL_FILE` (written whole,
then renamed into place), copy that file to every node, set
`KYTHIRA_REDIS_ACL_MODE=file` and restart. In file mode `ACL LOAD` reads
the node's own file again, as Redis does, and the changes that need the
catalog answer `-ERR ACL SETUSER needs the replicated ACL`. In catalog
mode `ACL LOAD` replaces the catalog's users with the file's.

### IAM authentication

A `redis_gateway_node` built with `CONFIG_REDIS_GATEWAY_IAM` (on whenever
the gateway and the IAM module both are) can embed a read replica of the
IAM Raft group and accept, for `auth=iam` and `auth=both` users, the IAM
auth tokens ElastiCache clients already make: a SigV4 presigned
`GET http://<cache name>/?Action=connect&User=<user>` for service
`elasticache`, valid for at most 15 minutes, sent as the `AUTH` password
(or in `HELLO ... AUTH`). Every check runs against the local replica, so an
`AUTH` makes no network call. The token's signer must be allowed
`elasticache:Connect` on both
`arn:aws:elasticache:<region>:<account>:user:<user>` and
`arn:aws:elasticache:<region>:<account>:replicationgroup:<cache name>`. The
ACL user's role and key prefixes then apply as for a password login. The
forwarding link between gateways keeps its internal ACL user and never needs
IAM.

`redis_gateway_node --help` lists the variables. `KYTHIRA_IAM_VOTERS` turns
the feature on; the replica also needs its id in the IAM group
(registered with `kythira-iam replica-add`), an RPC port, a data
directory, the IAM cluster's unseal passphrase file, mutual-TLS material
whose certificate carries the replica id's reserved peer name, and the
cache's account, region and name. A replica that falls more than
`KYTHIRA_IAM_MAX_STALENESS_SECS` behind refuses IAM logins until it
catches up; password logins are unaffected.

As on ElastiCache, an IAM-authenticated connection lasts 12 hours, or less
when the token's signer used temporary credentials that expire sooner. The
gateway closes it at that deadline, idle or not, and a command that arrives
after it gets `-NOAUTH credential expired`. A client keeps the connection by
sending `AUTH` again with a fresh token before then: each accepted `AUTH`
starts its own 12 hours, and is authorized afresh, so a revoked policy
stops the extension. A refused re-`AUTH` leaves the connection on its
earlier login and deadline, as a refused `AUTH` does in Redis. A password
`AUTH` on the same connection drops the deadline. Refused tokens spend
the source address's failure budget (above) exactly as wrong passwords do.

An example: the ACL line

```
user app disabled read_write app/ auth=iam
```

and a token made with botocore, the way the ElastiCache documentation does
it, signed by credentials Kythira's IAM issued (an IAM user's key, or
temporary credentials from its STS):

```python
import urllib.parse
import botocore.session
from botocore.model import ServiceId
from botocore.signers import RequestSigner

def iam_auth_token(cache_name, user, region="us-east-1"):
    session = botocore.session.get_session()
    signer = RequestSigner(ServiceId("elasticache"), region, "elasticache", "v4",
                           session.get_credentials(), session.get_component("event_emitter"))
    query = urllib.parse.urlencode({"Action": "connect", "User": user})
    url = signer.generate_presigned_url(
        {"method": "GET", "url": f"https://{cache_name}/?{query}", "body": {},
         "headers": {}, "context": {}},
        operation_name="connect", expires_in=900, region_name=region)
    return url.removeprefix("https://")

print(iam_auth_token("kythira-cache", "app"))
```

then

```sh
redis-cli -h gateway.example.internal --user app --pass "$(python3 token.py)" PING
```

The signer needs a policy like:

```json
{"Version": "2012-10-17", "Statement": [{"Effect": "Allow",
  "Action": "elasticache:Connect",
  "Resource": ["arn:aws:elasticache:us-east-1:111111111111:user:app",
               "arn:aws:elasticache:us-east-1:111111111111:replicationgroup:kythira-cache"]}]}
```

The IAM conformance job (`services/iam/tests/docker/conformance/driver.py`)
runs exactly this against two gateways.

## Configuring sccache

sccache's `redis` backend needs nothing beyond its standard variables:

```sh
export SCCACHE_REDIS_ENDPOINT=tcp://kv1:6379      # rediss:// for the TLS listener
export SCCACHE_REDIS_USERNAME=ci-main
export SCCACHE_REDIS_PASSWORD=...
export SCCACHE_REDIS_KEY_PREFIX=sccache/          # must match the user's ACL prefix
export SCCACHE_REDIS_EXPIRATION=1209600           # optional; makes every write a SETEX
```

Any node's listener will do as the endpoint: a node that does not lead the
key's shard forwards the command one hop. Point different runners at
different nodes to spread the connection load.

### Forwarding security

A forwarded command reaches the peer on a connection authenticated as
`KYTHIRA_REDIS_INTERNAL_USER`, which can read and write every key, so that
connection's `AUTH` must not cross the network in the clear. The gateway
forwards in one of two ways:

- **TLS** (the default once `KYTHIRA_REDIS_TLS_LISTEN` is set). The peer's
  certificate must chain to `KYTHIRA_REDIS_FORWARD_TLS_CA` and name the host
  in the peer's endpoint: a DNS SAN for a name, an IP SAN for an address.
  The node presents its own certificate, so peers may require client
  certificates on their TLS listener.
- **Plaintext**, only with `KYTHIRA_REDIS_ALLOW_PLAINTEXT_FORWARDING=true`,
  for a network private to the cluster. The daemon warns at every start.

With neither, forwarding is off in effect: the gateway logs why at startup,
and a command for a shard led elsewhere gets
`-ERR shard has no reachable leader, retry`. Every forward, connect and TLS
handshake included, must finish within `KYTHIRA_REDIS_COMMAND_TIMEOUT_MS`;
a peer that stops answering costs one command timeout and the retry error.

**`SCCACHE_REDIS_RW_MODE=READ_ONLY` is a client-side convenience, not a
control.** It stops a runner from *trying* to write; the gateway's `read_only`
role is what stops it from *succeeding*. Give a PR runner both — the role for
safety and the mode so its sccache does not spend a round trip per compile
being told no — but never rely on the mode alone, because the password it
holds is the same one every other runner holds.

### What sccache does when the cache is unreachable

sccache 0.10 probes its storage when its server starts: it writes
`<prefix>.sccache_check` and reads it back. A refused write only demotes the
server to read-only mode (hits are still served; every attempted store counts
as a `cache_write_error`). But a read that fails — the gateway down, a user
whose prefix does not cover `.sccache_check` — aborts the server, and every
subsequent `sccache rustc` fails with `Server startup failed`. Left as it is,
that makes an unreachable cache a build dependency.

The fix is in the CI job, not the gateway: start the server explicitly and
only export the wrapper if that worked.

```sh
if sccache --start-server; then
    export RUSTC_WRAPPER=sccache
fi
```

`services/redis/docker/sccache_runner/run.sh` does exactly this, and the acceptance test
`docker_sccache_e2e_test` (`make docker-sccache-e2e-tests`) asserts that a
build with every gateway stopped still succeeds. It also asserts the read-only
runner's builds succeed with a non-zero `cache_write_errors`, and that a user
scoped to another prefix gets an uncached build rather than a failed one.

## The disk-backed cache

By default (`KYTHIRA_CACHE_PERSISTENCE=file`) a node keeps values on disk
and only the key index in RAM, so a node with 1 GB of memory can serve a
cache much larger than that. It also serves an HTTP object API next to
RESP, which is what sccache's WebDAV backend and vcpkg's `http` binary
source speak. `KYTHIRA_CACHE_PERSISTENCE=memory` is the older mode with
every value in RAM. It refuses the variables below that need a data
directory, and the rest of this section does not apply to it.
`KYTHIRA_CACHE_PERSISTENCE=engine` keeps values in a RocksDB database per
node instead; see *Engine storage* below.

`services/redis/docker/cache-cluster/compose.yml` runs three nodes this way as uid 10001,
with no capabilities, under Docker or rootless Podman, and
`services/redis/docker/cache-cluster/client/` holds a real sccache and vcpkg pointed at it.
The design is `.kiro/specs/disk-backed-build-cache/`.

### Variables

| Variable | Default | Meaning |
|---|---|---|
| `KYTHIRA_CACHE_PERSISTENCE` | `file` | `file`, `engine` (RocksDB; needs `CONFIG_REDIS_GATEWAY_ENGINE=y`), or `memory` for values in RAM. `file` and `engine` need `KYTHIRA_WIRE_SERIALIZER=cbor` |
| `KYTHIRA_CACHE_DATA_DIR` | required | Chunk store and Raft state; see *Disk layout* |
| `KYTHIRA_CACHE_MAX_DISK_BYTES` | required | This node's disk budget. Over it, shard leaders evict least-recently-read keys, counting reads served by followers |
| `KYTHIRA_CACHE_MIN_FREE_BYTES` | `1073741824` | Below this much free space on the data filesystem, writes are refused with a retryable error and reads continue |
| `KYTHIRA_CACHE_MIN_FREE_INODES` | `10000` | The same for free inodes (`statvfs` `f_favail`). A leader also refuses while any voter of the shard reports itself under either floor |
| `KYTHIRA_CACHE_CHUNK_BYTES` | `4194304` | Values are split into chunks of this size, at most 16 MiB. One chunk is one Raft entry |
| `KYTHIRA_CACHE_PACK_THRESHOLD_BYTES` | `65536` | Chunks smaller than this go into shared pack files instead of a file each, so small values cannot exhaust inodes |
| `KYTHIRA_CACHE_MAX_VALUE_BYTES` | `2147483648` | Largest value an HTTP `PUT` may carry; larger answers 413 |
| `KYTHIRA_CACHE_ORPHAN_GRACE_ENTRIES` | `100000` | Log entries a chunk with no committed key survives before it is collected (the chunks of a `PUT` whose client went away) |
| `KYTHIRA_CACHE_FETCH_BYTES_PER_SEC` | `50000000` | Rate limit for fetching missing chunks from peers |
| `KYTHIRA_CACHE_SNAPSHOT_THRESHOLD_BYTES` | `268435456` | Applied bytes after which a shard snapshots and compacts its log. A snapshot names chunks by hash, so a node that installs one fetches the chunks from peers |
| `KYTHIRA_CACHE_HTTP_LISTEN` | empty | Plaintext HTTP listener, `host:port`. Refused unless `KYTHIRA_CACHE_ALLOW_PLAINTEXT_HTTP=true` |
| `KYTHIRA_CACHE_ALLOW_PLAINTEXT_HTTP` | `false` | Allow the plaintext listener, which carries credentials and values unencrypted |
| `KYTHIRA_CACHE_HTTPS_LISTEN` | empty | TLS listener |
| `KYTHIRA_CACHE_HTTPS_CERT` / `_HTTPS_KEY` | `KYTHIRA_REDIS_TLS_CERT` / `_TLS_KEY` | PEM certificate and key for the TLS listener |
| `KYTHIRA_CACHE_PEER_HTTP` | each peer's host with this node's listener port | `id=host:port,...` of every peer's HTTP front end, the kind this node forwards over (TLS when `KYTHIRA_REDIS_FORWARD_TLS` is on) |
| `KYTHIRA_CACHE_AUTH_CACHE_SECONDS` | `300` | How long a successful authentication is remembered. Requests that arrive while the same credentials are being checked wait for that check rather than starting their own |

Two gateway variables change meaning in file mode:

- `KYTHIRA_REDIS_MAX_VALUE_BYTES` may be at most 16 MiB, because a RESP
  `SET` is stored as one chunk. Larger values go over HTTP.
- `KYTHIRA_REDIS_MAX_SHARD_BYTES` applies only when set. Left unset, the
  disk budget is what bounds a shard; the 1 GiB default meant for RAM
  evicted keys long before the disk was full.

Forwarding, TLS for forwarding, `KYTHIRA_REDIS_INTERNAL_SECRET` and the ACL
are shared with RESP: an HTTP request for a shard another node leads is
relayed to the leader's front end with the client's own credentials, one
hop, under the same plaintext and TLS rules as a forwarded command.

### HTTP API

The path after the leading `/` is the key, percent-decoded, under 1 KiB.
Authentication is `Authorization: Basic` with an ACL user and its secret,
or `Bearer <secret>`. Basic is cheaper with more than a few users, because
a bearer token is tried against each user's record. The role and prefixes
are the user's ACL line, exactly as on RESP.

| Request | Role | Answer |
|---|---|---|
| `GET /<key>` | `read_only` | 200 with the value streamed, 206 for one `Range`, 404 on a miss |
| `HEAD /<key>` | `read_only` | 200 with `Content-Length` and `ETag` (the value's SHA-256), or 404 |
| `PUT /<key>` | `read_write` | 201 once committed; 413 over `KYTHIRA_CACHE_MAX_VALUE_BYTES`; 507 under a free-space or inode floor |
| `DELETE /<key>` | `read_write` | 204, or 404 |
| `PROPFIND /<dir>/` | `read_write` | 207 for any collection; 207 or 404 for a key |
| `MKCOL /<dir>/` | `read_write` | 201, and does nothing |
| `GET /_metrics` | `admin` | Counters as text, one `name value` per line |
| `GET /_chunk/<sha>` | internal | One chunk, for peers only (`KYTHIRA_REDIS_INTERNAL_SECRET`) |

401 means no or wrong credentials, and 403 a user whose role or prefixes do
not cover the request.

A `PUT` holds at most two chunks of its body in memory at a time, and a
client that disconnects mid-body leaves the old value in place. Every chunk
is hash-checked as it is read. A bad first chunk is a miss, or the leader's
copy where the node forwards. A bad later chunk is found after the headers
have gone out, so the node closes the connection and the client sees a
short body, never a wrong one. Either way the node drops the bad chunk and
fetches a good copy from a peer.

**The WebDAV subset** is just what sccache 0.17.0's WebDAV backend sends:
`GET`, `PUT`, `PROPFIND` and `MKCOL`. sccache sends a `PROPFIND` on the
parent collection before every `PUT`, and only on the write path. The node
answers 207 for any collection path because keys have no real directories,
so a `PUT` costs one `PROPFIND` and the `PUT`, with no `MKCOL` walk. There
are no locks, no `COPY` or `MOVE`, and no listings.

### Disk layout

```
DATA_DIR/
  chunks/ab/cd/abcd…      one chunk at or over the pack threshold, by SHA-256
  chunks/tmp/             writes in progress, cleared at start
  packs/pack.<n>          smaller chunks, appended; a .dead sidecar per pack
  raft/<group>/           each shard replica's log, snapshots and state
```

Chunks are content-addressed and shared by every key and every shard
replica on the node that uses them. They are deleted when the last key that
references them is gone. A pack is closed at 64 MiB and compacted once its
live bytes fall under half. So the file count follows the disk budget, not
the key count: the task 11 measurement stored a full g++ build of this
repository, 752 objects and 288 MB, in 611 files per node.

`INFO` has a `# Cache` section (`cache_keys`, `cache_chunks`,
`cache_store_bytes`, `cache_store_files`, `cache_loose_chunks`,
`cache_packed_chunks`, `cache_hash_failures`, `cache_fetch_pending_chunks`,
`cache_fetched_chunks`, `cache_fs_free_bytes`, `cache_fs_free_inodes`,
`cache_space_refusals` and more), and `GET /_metrics` has the HTTP
counters (`kythira_cache_http_requests`, `_hits`, `_misses`, `_puts`,
`_forwards`, `_forward_failures`, `_auth_failures`, `_forbidden`, ...)
plus the store's.

**Diagnosing slow writes.** The same section says where a write's time
and bytes go, so a slow cache can be read from a live node instead of
from host-wide disk and CPU figures:

| Field | Meaning |
|---|---|
| `cache_put_body_ms` | Leader time spent waiting on clients for `PUT` body bytes. High means the writers or their source are the limit, not the cache. |
| `cache_put_chunk_wait_ms`, `cache_put_commit_ms` | Leader time spent waiting for `put_chunk` proposals (one in flight per request) and for the `commit`. High means the shard is the limit. |
| `cache_puts`, `cache_put_bytes`, `cache_put_chunks` | What those times were spent on. A forwarded `PUT` is timed on the leader it went to. |
| `cache_forwards` | Requests this node relayed to a shard leader. |
| `cache_relay_apply_waits`, `cache_relay_apply_wait_ms` | Relayed `PUT`s and `DELETE`s this node held until its own replica had applied them, and the total time. A client that writes through a follower can read the result back from that follower at once. |
| `cache_log_append_bytes`, `cache_log_append_ms` | Raft log bytes written on this node over every shard replica, and the time spent framing and writing them. |
| `cache_log_fsyncs`, `cache_log_fsync_ms` | Log fsync rounds (concurrent appends share one) and their total time. |
| `cache_disk_write_bytes` | This process's bytes written to storage (`/proc/self/io`). |
| `cache_store_written_bytes` | Bytes the chunk store wrote: new chunks, pack records, compaction copies. |
| `cache_write_amplification` | The ratio of those two. About 2 in steady state: each chunk goes to the Raft log and then to the store. |
| `cache_shard_<group>` | Per shard replica: `role`, the log's `last_log`, `commit` and `applied` indices, proposals still waiting (`pending`), and on a leader `slowest_follower_lag`. A shard that cannot keep up shows as a gap that keeps growing. |

`GET /_metrics` carries `kythira_cache_http_put_chunks`,
`_put_body_ns`, `_put_chunk_wait_ns` and `_put_commit_ns`, plus
`kythira_cache_disk_write_bytes`, `kythira_cache_store_written_bytes` and
`kythira_cache_log_append_bytes`.

Two cautions when measuring from outside. First, a container's block-I/O
counters (`docker stats`) add up every device in the cgroup's I/O stats.
On an mdadm mirror that can be the md device plus each member, so one
write may be counted three times. Use `cache_write_amplification`
instead. Second, when writers stream their
objects from somewhere else, `cache_put_body_ms` shows whether the cache or
the source is the bottleneck. The cache-cluster test's `matrix` client mode
(`services/redis/docker/cache-cluster/client/run.sh`) measures aggregate
`PUT` throughput across writer counts and object sizes, along with each
node's write amplification.

### Clients

The same ACL users serve RESP and HTTP. A build farm usually has a
`read_write` user for main-branch runners and a `read_only` user for pull
requests:

```
user ci-main  pbkdf2-sha256$600000$...$...  read_write  sccache/ vcpkg/
user ci-pr    pbkdf2-sha256$600000$...$...  read_only   sccache/ vcpkg/
```

**sccache (0.17 or later) over WebDAV.** Any node will do as the endpoint:

```sh
# read-write: main-branch runners
export SCCACHE_WEBDAV_ENDPOINT=https://cache1.example:8443/sccache
export SCCACHE_WEBDAV_USERNAME=ci-main
export SCCACHE_WEBDAV_PASSWORD=...

# read-only: pull-request runners
export SCCACHE_WEBDAV_ENDPOINT=https://cache1.example:8443/sccache
export SCCACHE_WEBDAV_USERNAME=ci-pr
export SCCACHE_WEBDAV_PASSWORD=...
export SCCACHE_WEBDAV_RW_MODE=READ_ONLY
```

As with `SCCACHE_REDIS_RW_MODE`, `READ_ONLY` is a client-side courtesy:
the `read_only` role is what stops a write, and the mode stops sccache from
spending a request per compile being told no. Measured with both set, a
full warm build served every object and attempted no write. Unset any
`SCCACHE_BUCKET` / `SCCACHE_S3_*` variables on the same runner: sccache
picks S3 over WebDAV when both are configured. The `.sccache_check` probe
at server start is the cache's availability contract, as on RESP; start
the server explicitly and only export the wrapper if it started.

**vcpkg's `http` binary source.** The template is `{name}/{version}/{sha}`
under a prefix the user may touch, and the fourth field is a header vcpkg
sends with every request:

```sh
# read-write
auth="Authorization: Basic $(printf '%s:%s' ci-main "$SECRET" | base64 -w0)"
export VCPKG_BINARY_SOURCES="clear;http,https://cache1.example:8443/vcpkg/{name}/{version}/{sha},readwrite,${auth}"

# read-only
auth="Authorization: Basic $(printf '%s:%s' ci-pr "$SECRET" | base64 -w0)"
export VCPKG_BINARY_SOURCES="clear;http,https://cache1.example:8443/vcpkg/{name}/{version}/{sha},read,${auth}"
```

The header carries the secret, so keep `VCPKG_BINARY_SOURCES` out of logs.

### Measured

Task 11 built this repository through the cluster on a GitHub-hosted
runner, with the three nodes on that same runner. A warm g++-13 build took
5.30 minutes against 5.58 through the OCI bucket on the same runner and
commit. All 752 objects were hits, at 3.8 ms each against OCI's 168 ms,
with no read or write errors. Each node's memory peaked at 240 MiB or
less. The full numbers are in `.kiro/specs/disk-backed-build-cache/tasks.md`.

### Engine storage

A daemon built with `CONFIG_REDIS_GATEWAY_ENGINE=y` (which needs
`CONFIG_ENGINE_ROCKSDB=y` and the vcpkg feature `rocksdb`) and started with
`KYTHIRA_CACHE_PERSISTENCE=engine` runs each shard on
`persistent_kv_state_machine`: values live in one RocksDB database per node,
a restart reloads nothing, and a follower that falls behind is caught up by
streaming checkpoint files rather than one snapshot buffer
(`.kiro/specs/persistent-state-machine/`, `doc/persistent_state_machines.md`).
There is no chunk store and no HTTP object API, so the chunk store's and the
HTTP front end's variables are refused.

`KYTHIRA_CACHE_DATA_DIR` holds `engine/` (the database), `raft/<group>` (each
shard's Raft log) and `snapshots/` (checkpoints and incoming transfers).
`KYTHIRA_CACHE_MAX_DISK_BYTES` is checked against the size of `engine/`, and
the free-space and inode floors work as in file mode, voters' reports
included. `KYTHIRA_CACHE_MIN_FREE_BYTES` is also the margin a follower keeps
beyond an incoming snapshot's size. `KYTHIRA_CACHE_SNAPSHOT_THRESHOLD_BYTES`
sets how many command bytes are applied between log compactions.
`KYTHIRA_CACHE_SNAPSHOT_BYTES_PER_SEC` (engine only, default `0`,
unlimited) caps the snapshot bytes per second this node sends to followers
it catches up, across all its shards, so a restarted or replaced node does
not take the whole link. It is refused in the other modes, where it would do
nothing: file mode catches a follower up by fetching chunks, at
`KYTHIRA_CACHE_FETCH_BYTES_PER_SEC`.

After the format gate (*Format level and the rolling upgrade*) the engine
store holds hashes, sets and lists as well as strings. A string is one row,
as before. A collection is a header row (type, deadline, element count,
size and, for a list, its first position) followed by one row per element,
so writing one field, member or list element rewrites that row and the
header, never the whole collection, and the rows of a key always travel
together in a split, a merge or a snapshot transfer. Pushing or popping at
either end of a list, `LSET` and `LTRIM` write O(1) rows; `LINSERT` and
`LREM` in the middle move the shorter side. A node keeps up to 64 MiB of
recently written collections decoded in memory, so a run of writes to one
large collection reads its rows once.

Keys containing a NUL byte are stored escaped once a shard has passed the
gate (the gate itself rewrites the few that exist). For the same reason the
engine store never splits a shard at such a key, and a shard whose bounds
contain one (only possible from a split made by an older build) refuses the
gate, so its typed commands keep answering the gate error until it is merged
with a neighbour. An older build refuses a gated shard's metadata at
startup instead of misreading it.

`services/redis/docker/engine-chaos-compose.yml` runs three nodes this way,
and `docker-engine-chaos-tests` SIGKILLs and restarts them under load
(the history, which covers strings, hashes and lists, must be linearizable)
and kills a follower in the middle of a snapshot transfer (it must still
catch up), under Docker and rootless Podman.

## Command tables

The commands this build serves, by Redis's command group. † marks a
phase 1 command (`.kiro/specs/redis-general-data-types/`), served by a
build with `CONFIG_REDIS_GATEWAY_DATA_TYPES=y` once the cluster has passed
the format gate; the rest predate that spec. `COMMAND LIST` on a node is
the authoritative list, and `COMMAND INFO` and `COMMAND DOCS` give each
command's arity, flags, key positions and ACL categories as Redis 7.2 does.
`COMMAND GETKEYS` and `GETKEYSANDFLAGS` name the keys of a given command
line (from the key positions, or `numkeys` for the scripts, functions,
`LMPOP`, `BLMPOP`, `SINTERCARD` and the sorted-set `ZMPOP`, `BZMPOP`,
`ZUNION`, `ZINTER`, `ZDIFF`, `ZINTERCARD` and `STORE` forms, a store's
destination first), which cluster clients ask before
`EVAL_RO` and `FCALL`. The sections after this one describe each group.

| Group | Commands |
|---|---|
| string | `GET` `SET` `SETEX` `STRLEN` `GETRANGE` `MGET` `MSET`, and † `APPEND` `DECR` `DECRBY` `GETDEL` `GETEX` `GETSET` `INCR` `INCRBY` `INCRBYFLOAT` `MSETNX` `PSETEX` `SETNX` `SETRANGE`, and the phase 3 `LCS` `SUBSTR` (at any format level: they store nothing new) |
| generic | `DEL` `EXISTS` `TTL`, and † `COPY` `EXPIRE` `EXPIREAT` `EXPIRETIME` `KEYS` `OBJECT` `PERSIST` `PEXPIRE` `PEXPIREAT` `PEXPIRETIME` `PTTL` `RANDOMKEY` `RENAME` `RENAMENX` `SCAN` `TOUCH` `TYPE` `UNLINK`, and the phase 3 `SORT` `SORT_RO` (`SORT … STORE` at format level 12) |
| hash | † `HSET` `HSETNX` `HMSET` `HGET` `HMGET` `HDEL` `HEXISTS` `HLEN` `HSTRLEN` `HKEYS` `HVALS` `HGETALL` `HINCRBY` `HINCRBYFLOAT` `HRANDFIELD` `HSCAN`, and the phase 3 `HTTL` `HPTTL` `HEXPIRETIME` `HPEXPIRETIME`, with `HEXPIRE` `HPEXPIRE` `HEXPIREAT` `HPEXPIREAT` `HPERSIST` and Redis 8's `HGETDEL` `HGETEX` `HSETEX` at format level 13 (*Hash field expiry*) |
| set | † `SADD` `SREM` `SISMEMBER` `SMISMEMBER` `SMEMBERS` `SCARD` `SPOP` `SRANDMEMBER` `SMOVE` `SINTER` `SUNION` `SDIFF` `SINTERCARD` `SINTERSTORE` `SUNIONSTORE` `SDIFFSTORE` `SSCAN` |
| list | † `LPUSH` `RPUSH` `LPUSHX` `RPUSHX` `LPOP` `RPOP` `LLEN` `LINDEX` `LRANGE` `LSET` `LINSERT` `LREM` `LTRIM` `LPOS` `LMOVE` `RPOPLPUSH` `LMPOP` |
| sorted set | ‡ `ZADD` `ZINCRBY` `ZREM` `ZCARD` `ZCOUNT` `ZLEXCOUNT` `ZSCORE` `ZMSCORE` `ZRANK` `ZREVRANK` `ZRANGE` `ZRANGEBYSCORE` `ZREVRANGEBYSCORE` `ZRANGEBYLEX` `ZREVRANGEBYLEX` `ZREVRANGE` `ZREMRANGEBYRANK` `ZREMRANGEBYSCORE` `ZREMRANGEBYLEX` `ZPOPMIN` `ZPOPMAX` `ZRANDMEMBER` `ZRANGESTORE` `ZMPOP` `ZSCAN` `ZUNION` `ZINTER` `ZDIFF` `ZUNIONSTORE` `ZINTERSTORE` `ZDIFFSTORE` `ZINTERCARD` `BZPOPMIN` `BZPOPMAX` `BZMPOP` |
| geo | ‡ `GEOADD` `GEODIST` `GEOHASH` `GEOPOS` `GEOSEARCH` `GEOSEARCHSTORE` `GEORADIUS` `GEORADIUSBYMEMBER` `GEORADIUS_RO` `GEORADIUSBYMEMBER_RO` |
| stream | ‡ `XADD` `XRANGE` `XREVRANGE` `XLEN` `XDEL` `XTRIM` `XSETID` `XREAD` `XINFO` (at format level 9), and the consumer groups' `XGROUP` `XREADGROUP` `XACK` `XPENDING` `XCLAIM` `XAUTOCLAIM` (at 10) |
| bitmap | ‡ `SETBIT` `GETBIT` `BITCOUNT` `BITPOS` `BITOP` `BITFIELD` `BITFIELD_RO` (at format level 11) |
| hyperloglog | ‡ `PFADD` `PFCOUNT` `PFMERGE` (at format level 11) |
| json | ‡ `JSON.SET` `JSON.GET` `JSON.MGET` `JSON.MSET` `JSON.DEL` `JSON.FORGET` `JSON.TYPE` `JSON.NUMINCRBY` `JSON.NUMMULTBY` `JSON.STRAPPEND` `JSON.STRLEN` `JSON.ARRAPPEND` `JSON.ARRINDEX` `JSON.ARRINSERT` `JSON.ARRLEN` `JSON.ARRPOP` `JSON.ARRTRIM` `JSON.OBJKEYS` `JSON.OBJLEN` `JSON.CLEAR` `JSON.TOGGLE` `JSON.MERGE` `JSON.RESP` `JSON.DEBUG` (at format level 16, with `CONFIG_REDIS_GATEWAY_JSON`; *JSON*) |
| bloom | ‡ `BF.RESERVE` `BF.ADD` `BF.MADD` `BF.INSERT` `BF.EXISTS` `BF.MEXISTS` `BF.INFO` `BF.CARD` `BF.DEBUG` `BF.SCANDUMP` `BF.LOADCHUNK` (at format level 17, with `CONFIG_REDIS_GATEWAY_PROBABILISTIC`; *Probabilistic types*) |
| cuckoo | ‡ `CF.RESERVE` `CF.ADD` `CF.ADDNX` `CF.INSERT` `CF.INSERTNX` `CF.EXISTS` `CF.MEXISTS` `CF.COUNT` `CF.DEL` `CF.COMPACT` `CF.INFO` `CF.DEBUG` `CF.SCANDUMP` `CF.LOADCHUNK` (likewise) |
| transactions | `MULTI` `EXEC` `DISCARD` `WATCH` `UNWATCH` (with `KYTHIRA_REDIS_TRANSACTIONS=on`) |
| connection | `AUTH` `HELLO` `CLIENT` `ECHO` `PING` `QUIT` `RESET` `SELECT` |
| server | `COMMAND` `CONFIG` `DBSIZE` `INFO` `TIME` `LOLWUT` `WAITAOF` `MEMORY` (`USAGE`, `STATS`, `DOCTOR`, `MALLOC-STATS`, `PURGE`), and † `FLUSHDB` `FLUSHALL` `SLOWLOG` `LATENCY` |
| Kythira | `KYTHIRA.FORMAT` (*Format level and the rolling upgrade*), `KYTHIRA.ADVISE`, `KYTHIRA.ISOLATION` and `KYTHIRA.TXN` (*Transactions*), and † `KYTHIRA.USAGE` `KYTHIRA.DELPREFIX` (*Admin tools and introspection*) |

‡ marks a phase 3 command, served once the cluster has passed format
level 8 (streams: 9, their consumer groups: 10, the bit and HyperLogLog commands: 11,
*Format level and the rolling upgrade*); below it the command answers the format refusal.
`LCS` reads its two keys where they are, in one group or two, and
computes the answer on the node the client talks to, with Redis 7.4's
table and walk, so its `IDX` ranges are Redis's to the byte; `SUBSTR` is
`GETRANGE` under its old name, as in Redis. `SORT` and `SORT_RO` sort on
the node the client talks to, with Redis 7.4's options, order and errors;
the keys a `BY` or `GET` pattern names are read where they live, and must
be on the sorted key's group unless transactions are on, else the answer
is `-CROSSSLOT` (D15). As in Redis, a pattern needs a user who may read
every key. `STORE` writes the sorted list through one log entry that
carries it, so the destination may be on any group; scripts refuse `BY`
and `GET` patterns, since the keys they name are not declared. Where
Redis leaves an order unspecified (a set under a constant `BY`, or equal
`ALPHA` weights), Kythira gives the set's byte order, and an element
whose score is out of a double's range is refused on its own, where
Redis 7.4 can also refuse a later `SORT` after one (it reads a stale
`errno`). The
rest of Redis is later phase 3 tasks; until they ship they answer `unknown command`, exactly as
a command Redis does not know.

### Differences from Redis

Where a phase 1 command answers otherwise than Redis 7.2 and Valkey 8, on
purpose. The ids are the design's
(`.kiro/specs/redis-general-data-types/design.md`, *Differences from the
reference servers*), which also lists the later phases' rows. The
differential suite (*Conformance suites*) compares every other reply byte
for byte.

| Id | Difference | Why |
|---|---|---|
| D1 | `INCRBYFLOAT` and `HINCRBYFLOAT` compute in IEEE binary128 everywhere. amd64 Redis uses 80-bit `long double`, so in rare cases its 17th decimal differs; arm64 Redis matches exactly | replicas on amd64 and arm64 must agree byte for byte |
| D2 | `HGETALL`, `HKEYS`, `HVALS`, `SMEMBERS` and `SCAN` return byte order | every replica answers the same; Redis promises no order, so clients cannot depend on one |
| D3 | `SCAN` never returns a key twice, and survives shard splits | the cursor is a key position, not a hash-table bucket |
| D4 | `SCAN`, `HSCAN` and `SSCAN` cursors expire (`-ERR invalid cursor`, `KYTHIRA_REDIS_CURSOR_IDLE_MS`) | the cursor's state lives on the node that issued it |
| D6 | `FLUSHDB` and `FLUSHALL` need `KYTHIRA_REDIS_ALLOW_FLUSH=true`, and a flush or prefix delete is atomic per shard only | safety on a shared cluster; shards commit independently |
| D7 | `KEYS` is admin-only and bounded by `KYTHIRA_REDIS_KEYS_LIMIT` | a full listing of a large cluster is an outage |
| D9 | ACL lines take only `pbkdf2-sha256$...` secrets; Redis's `>password` and `#<sha256>` words are refused | an unsalted SHA-256 is weaker than the stored PBKDF2 format, and a cleartext password does not belong in the file |
| D11 | the immutable-value rule refuses a change to an existing key outside the user's `mutable~` prefixes (*Mutability and categories*) | the compile-cache poisoning defence of `.kiro/specs/redis-compatible-kv/` Requirement 11 |
| D12 | `GEOSEARCHSTORE` and `GEORADIUS … STORE` store what the node that received the command read, as an explicit list of members, not a result computed where the log entry applies; scripts refuse the geo commands that measure distances; members at exactly the same distance may come in another order after `COUNT` | `libm` trigonometry is not bit-identical across platforms, so it never runs where replicas apply entries |
| D13 | `XADD … MAXLEN ~` and `MINID ~` remove whole runs of 128 entries (by the order each entry was added), where Redis removes whole radix-tree nodes, whose sizes depend on its `stream-node-max-*` settings and history; `XADD` and `XTRIM` without `~`, and `LIMIT`, behave as in Redis | the runs are a function of the stream's entries, so every replica, and a replica rebuilt from a snapshot, trims the same entries |
| D14 | `PFCOUNT` never writes its cached cardinality back into the value, so the value's cache bytes (8-15) stay marked stale where Redis's would hold the count; the answer is the same | a read that writes would be a log entry per count, and a replica would have to apply it |
| D15 | `SORT … BY` and `GET` patterns naming keys on another group need transactions, else answer `-CROSSSLOT` | the pattern's keys are undeclared, so the gateway cannot know their groups before the read |
| D16 | `OBJECT ENCODING` reports the encoding Redis would choose, not Kythira's layout | tools branch on Redis's names |
| D24 | a hash field past its deadline is absent for every command at once, `HLEN` included; Redis 7.4 counts such a field in `HLEN` until its sweep or an access deletes it | a read must not depend on when a replica last swept |

A key's commands also refuse a cross-shard pair without transactions with
`-CROSSSLOT`, as a Redis Cluster does. `SELECT` takes databases 0-15 as
*Databases* below describes; in the slot keyspace only database 0 exists,
as in a Redis Cluster.

### Mutability and categories

Two rules decide whether a user may run a command, both in the ACL file
(*The ACL file*):

- **ACL categories.** Each command carries Redis 7.2's categories
  (`@read`, `@write`, `@string`, `@hash`, `@set`, `@list`, `@keyspace`,
  `@admin`, `@dangerous` and the rest, as `COMMAND INFO` shows them), and
  a subcommand carries its own (`OBJECT ENCODING` is `@read`, `CLIENT
  KILL` is `@admin`). A user's role is a starting set of categories, and
  `+@category` / `-@category` / `+command` / `-command` rules adjust it,
  last rule winning, as in Redis. Key patterns (`~`, `%R~`, `%W~`) are
  checked per key position: `COPY`'s source needs read and its
  destination write, `RENAME`'s source needs read and write. The
  ElastiCache access-string syntax is accepted too (*ElastiCache access
  strings*).
- **Mutability.** With `KYTHIRA_REDIS_IMMUTABLE_VALUES=true` (the
  default) a command that would change a live key's bytes or deadline, or
  take it away as `GETDEL` does, answers `-ERR value conflict for an
  existing key`, unless the key is under one of the user's `mutable~`
  prefixes. That covers a `SET` of other bytes, `APPEND`, `INCR`, any
  change to an existing hash, set or list, and `RENAME` or `COPY REPLACE`
  onto an existing key. Creating a key, rewriting the same bytes and `DEL`
  are always allowed. The decision is made where the write applies,
  against the stored value, so two writers racing to create a key cannot
  both pass. With the rule off every key is mutable. Refusals count in
  `INFO`'s `kythira_value_conflicts` and the `redis.value_conflicts`
  metric.

The per-group sections below give each command's mutability case.

## Strings

After the format gate the gateway also answers the tier 1 string commands
of `.kiro/specs/redis-general-data-types/`, with Redis 7.2's replies in
RESP2 and RESP3:

| Command | Notes |
|---|---|
| `INCR` `DECR` `INCRBY` `DECRBY` | 64-bit, Redis's overflow and not-an-integer errors |
| `INCRBYFLOAT` | IEEE binary128 on every architecture, printed as Redis prints `long double` (D1: matches arm64 Redis exactly; amd64 Redis's 80-bit arithmetic can differ in the 17th decimal) |
| `SET key value [NX\|XX] [GET] [EX\|PX\|EXAT\|PXAT n\|KEEPTTL]` | a plain `SET key value` still writes the old record, so sccache's log is unchanged |
| `SETNX` `PSETEX` `GETSET` `GETDEL` `GETEX` `APPEND` `SETRANGE` | |
| `TYPE` `TOUCH` `OBJECT ENCODING` `UNLINK key` | `OBJECT ENCODING` names the encoding Redis would choose (D16) |

A write that depends on the current value is decided where the log is
applied, at the entry's command time (the leader's clock, never earlier
than the group's last), so every replica gives the same answer and an
expiring key cannot satisfy two `SET NX` at once. `APPEND` and `SETRANGE`
refuse a result longer than `KYTHIRA_REDIS_MAX_VALUE_BYTES`.

With immutable values on (`KYTHIRA_REDIS_IMMUTABLE_VALUES`, the default),
a command that would change a live key's bytes or deadline, or take it
away as `GETDEL` does, answers `-ERR value conflict for an existing key`,
unless the key is under one of the user's `mutable~` prefixes (see *The
ACL file*). Creating a key and rewriting the same bytes are allowed, and
`DEL` works as before. The front end marks each key it proposes as
mutable or not, and the decision is made against the stored value where
the log is applied, so two writers racing to create a key cannot both
pass: one creates it and the other finds it existing. A plain `SET` or
`SETEX` of a key in a mutable prefix goes as an `exec` record once its
group has the typed-values gate, so the mark reaches the leader even
through a follower; before the gate only `SET` on the leader's node honours
it. With the rule off every key is mutable. `COMMAND`, `COMMAND INFO` and `COMMAND DOCS` describe exactly the
commands the node accepts, from the command registry
(`services/redis/tools/redis_commands.yaml`).

### Expiry

| Command | Notes |
|---|---|
| `EXPIRE` `PEXPIRE` `EXPIREAT` `PEXPIREAT key n [NX\|XX\|GT\|LT]` | 1 when the deadline was set (or the key deleted), 0 when the key is missing or the condition fails |
| `PERSIST` | 1 when a deadline was removed |
| `TTL` `PTTL` `EXPIRETIME` `PEXPIRETIME` | -2 missing, -1 no deadline |

The node that receives the command checks the options and the number and
turns a relative time into an absolute deadline with its own clock; the
log decides the rest at the entry's command time. A deadline at or before
that time deletes the key and answers 1, as Redis does. `GT` treats a key
without a deadline as never expiring (it never passes there) and `LT`
always passes there. The leader's expiry sweep names each key with the
deadline it saw, so an `EXPIRE` or `PERSIST` that lands in the log after
the sweep was built and before it applied keeps the key alive. Under the
immutable-value rule a deadline is part of what the rule protects.

### Multi-key commands

| Command | Notes |
|---|---|
| `DEL` `UNLINK` `EXISTS key [key ...]` | count of keys removed or present |
| `RENAME` `RENAMENX` | the destination takes the source's deadline |
| `COPY src dst [DB 0] [REPLACE]` | one database: any other `DB` answers `-ERR DB index is out of range` |
| `MSETNX` | all keys or none, only if none exists |

The node that receives the command routes every key first. Keys that live
in one shard make one log entry there, with no transaction, so the
command is atomic and as fast as a single-key write. Keys in several
shards run as one transaction across them, at the connection's isolation
(as `MSET`), on a build and node with transactions on; anywhere else the
command answers `-CROSSSLOT Keys in request don't hash to the same slot`,
the error Redis Cluster clients already handle, and changes nothing. If a
shard splits between routing and submission so that one entry would name
a key the shard no longer owns, the entry is refused before it is
proposed, the node learns the new layout and plans again (it may then
become a transaction). `EXISTS` with several keys reads each where it
lives and needs no transaction. Under the immutable-value rule `RENAME`
needs the source, and an existing destination, to be in the user's
mutable prefixes, and `COPY REPLACE` needs an existing destination to be;
`MSETNX` and `COPY` to a new key only create. Before the typed-values gate a
multi-key `DEL` keeps its earlier form: a transaction where transactions
are on, refused elsewhere.

## Hashes

`HSET`, `HSETNX`, `HMSET`, `HGET`, `HMGET`, `HDEL`, `HEXISTS`, `HLEN`,
`HSTRLEN`, `HKEYS`, `HVALS`, `HGETALL`, `HINCRBY`, `HINCRBYFLOAT` and
`HRANDFIELD` behave as in Redis 7, with the in-memory and engine stores
(`KYTHIRA_CACHE_PERSISTENCE=memory` or `engine`) once a shard has passed
format level 3. The disk-backed cache (`file`) stays string-only: there,
every command of `.kiro/specs/redis-general-data-types/` other than a plain
`SET`, `GET` or `DEL` answers `-ERR this command needs
KYTHIRA_CACHE_PERSISTENCE=memory or engine`, and its formats never change.
`HSCAN` is described with `SCAN` below.

- A key holds one type. A hash command on a string, or a string command
  (`GET`, `INCR`, `APPEND`, ...) on a hash, answers `-WRONGTYPE Operation
  against a key holding the wrong kind of value` and changes nothing.
  Plain `SET` replaces a key of any type, as in Redis. `TYPE` and
  `OBJECT ENCODING` (`listpack` up to 512 fields of at most 64 bytes,
  otherwise `hashtable`: Redis's compiled-in defaults) report it.
- `HDEL` of the last field deletes the key. Field writes keep the key's
  deadline; `EXPIRE`, `PERSIST`, `RENAME`, `COPY` and `DEL` work on a hash as
  on a string. A `RENAME` or `COPY` whose keys are in different shards
  moves the whole hash in one transaction where transactions are on, and
  answers `-CROSSSLOT` elsewhere, as for a string.
- Fields come back in byte order of the field, on every replica. Redis
  promises no order for `HGETALL`, `HKEYS` or `HVALS`; byte order is
  Kythira's.
- One hash holds at most `KYTHIRA_REDIS_MAX_COLLECTION_ELEMENTS` fields and
  `KYTHIRA_REDIS_MAX_COLLECTION_BYTES` (each field and value's bytes plus 16).
  A write past either answers `-ERR collection exceeds the configured maximum
  of N elements` (or `bytes`) and changes nothing. The limits travel in the
  write's log entry, so every replica refuses the same write. A key is never
  split across shards, so its whole value lands in one shard's snapshots.
- `HINCRBYFLOAT` uses the same 128-bit arithmetic and formatting as
  `INCRBYFLOAT`.
- `HRANDFIELD` picks on the node that serves the read, never in the log.
  With `WITHVALUES` a RESP3 connection gets `[field, value]` pairs and a
  RESP2 one a flat array, as from Redis.
- Under the immutable-value rule, creating a hash is allowed and changing an
  existing one needs the key in one of the user's mutable prefixes; a write
  that changes nothing (the same value again, `HDEL` of a missing field)
  succeeds. ACL key scopes follow Redis's key specs: `HINCRBY` and
  `HINCRBYFLOAT` need read and write, `HLEN`, `HEXISTS` and `HSTRLEN` only
  look at metadata.

### Hash field expiry

`HEXPIRE`, `HPEXPIRE`, `HEXPIREAT`, `HPEXPIREAT` (with `NX`, `XX`, `GT`
and `LT`), `HPERSIST`, `HTTL`, `HPTTL`, `HEXPIRETIME` and `HPEXPIRETIME`
answer as Redis 7.4 does, per field and error for error
(`services/redis/tests/golden/redis/hash_ttl_vectors.txt` holds Redis's
own answers, which the unit test replays). Redis 8's `HGETDEL`,
`HGETEX` (`EX`, `PX`, `EXAT`, `PXAT`, `PERSIST`) and `HSETEX` (`FNX`,
`FXX`, `EX`, `PX`, `EXAT`, `PXAT`, `KEEPTTL`) answer as Redis 8.0 does
(`hash_ex_vectors.txt`, recorded the same way). The writes need format
level 13 (`KYTHIRA.FORMAT UPGRADE 13`), the reads do not.

- A relative deadline counts from the log entry's command time, so every
  replica sets the same one. A deadline already past deletes the field
  (code 2), and the key with its last field; a deadline past Redis's
  limit (2^46 ms) is refused as Redis refuses it.
- A field past its deadline is gone for every command at once, `HLEN`
  and `HGETALL` as much as `HGET`, and a hash whose fields have all
  passed is gone (D24).
- `HSET` and `HMSET` clear a field's deadline, `HINCRBY` and
  `HINCRBYFLOAT` keep it, as in Redis. `OBJECT ENCODING` answers
  `listpackex` for a small hash with deadlines.
- `DUMP` of a hash with deadlines answers RDB 12 (Redis 7.4's format,
  types 24 and 25), the one format that holds them, and `RESTORE` takes
  Redis 7.4's and Valkey 9's. `KYTHIRA.INSTALL` and `KYTHIRA.LOAD` carry
  them as type `hashttl` (field, value, deadline triples).
- Keyspace notifications are Redis's: `hexpire`, `hpersist`, and `hdel`
  (with `del` when the key empties) for a field a past deadline deleted;
  `HGETDEL` raises `hdel` and `HSETEX` `hset` first. One difference:
  `HGETEX … PERSIST` raises `hpersist` when it found any of the fields,
  where Redis raises it only when one of them had a deadline, which the
  command's reply does not tell the node that raises the event.
- `HSETEX` obeys the collection limits, as `HSET` does, and reads its
  arguments before it looks at the key, so a malformed one answers its
  error even against a key of another type, as in Redis.
- A hash with deadlines is written whole in each MVCC version rather
  than sharing chunks between versions; the engine store keeps each
  deadline in a row of its own beside the field's.
- The group leader's maintenance tick reclaims fields past their
  deadline, with the key sweep's batch size: one `KYTHIRA.HEXPIRED` log
  entry per hash names each field with the deadline it was collected at,
  and deletes it only if that is still its deadline, so an `HSET` or a
  new deadline in between keeps it. Each reclaimed hash raises
  `hexpired` (class `h`), and `del` when its last field went, as in
  Redis. `KYTHIRA.HEXPIRED` is a log record only: a client sending it
  gets `unknown command`, and `COMMAND` does not list it.
- An RDB import (`KYTHIRA.MIGRATE`, `KYTHIRA.RDB IMPORT`) carries each
  field's deadline. A field already past it is dropped, and a hash left
  with no field counts as expired, as Redis does on load. Below format
  level 13 such a hash is refused as `unsupported` and the keys beside
  it in its batch still arrive. `KYTHIRA.RDB EXPORT` writes the
  deadlines at `VERSION 12` and `80`, and leaves such a hash out, named,
  at 10 and 11. A copy to a Redis target that writes type by type sends
  them as `HPEXPIREAT`, so a target older than 7.4 refuses the key
  rather than keeping its fields forever.

A hash is stored in chunks of at most 128 fields. A write copies the one
chunk it changes and shares the rest, so a write to a large hash costs a
chunk, not the hash; a read takes a handle to the hash under the shard's
lock and builds its reply after releasing it, so `HGETALL` on a large hash
never copies it under the lock.

## Sets

`SADD`, `SREM`, `SISMEMBER`, `SMISMEMBER`, `SMEMBERS`, `SCARD`, `SPOP`,
`SRANDMEMBER`, `SMOVE`, `SINTER`, `SUNION`, `SDIFF`, `SINTERCARD`,
`SINTERSTORE`, `SUNIONSTORE` and `SDIFFSTORE` behave as in Redis 7, on the
same stores and format level as hashes, with the same type errors, limits,
deadlines, chunking and immutable-value rule. `SSCAN` is described with
`SCAN` below.

- Members come back in byte order on every replica; Redis promises no
  order. `OBJECT ENCODING` reports what Redis 7.2 would choose: `intset`
  (every member an integer, at most 512), else `listpack` (at most 128
  members of at most 64 bytes), else `hashtable`.
- Random picks never happen in the log. `SRANDMEMBER` picks on the node
  that serves the read. `SPOP` picks on the node that serves the read of
  the set and proposes the removal of exactly those members; each is
  removed only if it is still there when the entry applies, and the reply
  names what was removed. A pop racing another pop of the same member
  therefore returns fewer members (nil without a count) rather than the
  same member twice.
- `SMOVE` and the `*STORE` forms are multi-key writes: their keys in one
  shard make one log entry. A `*STORE` replaces its destination whatever
  it held and deletes it when the result is empty. Keys in several shards
  run as one transaction where transactions are on, and answer
  `-CROSSSLOT` elsewhere.
- `SINTER`, `SUNION`, `SDIFF` and `SINTERCARD` read each key where it
  lives, at the connection's consistency, and combine them on the node
  that received the command, so their keys may be in different shards.
  The keys are read one after another, not as one snapshot.

## Lists

`LPUSH`, `RPUSH`, `LPUSHX`, `RPUSHX`, `LPOP` and `RPOP` (with a count),
`LLEN`, `LINDEX`, `LRANGE`, `LSET`, `LINSERT`, `LREM`, `LTRIM`, `LPOS`,
`LMOVE`, `RPOPLPUSH` and `LMPOP` behave as in Redis 7, on the same stores and
format level as hashes, with the same type errors, limits, deadlines and
immutable-value rule. The blocking forms are described below.

- A list is stored in chunks of at most 128 elements. Pushing or popping
  at either end copies one chunk and the list of chunks, never the
  elements; an index operation walks chunks from the nearer end.
- `LMOVE`, `RPOPLPUSH` and `LMPOP` are multi-key writes: their keys in one
  shard make one log entry; keys in several shards run as one transaction
  where transactions are on, and answer `-CROSSSLOT` elsewhere.
- `OBJECT ENCODING` reports `listpack` while the list would fit Redis 7.2's
  default 8 KiB listpack, else `quicklist`. Redis converts a quicklist back
  only once it shrinks to half that, a history Kythira does not keep.

### Blocking list commands

`BLPOP`, `BRPOP`, `BLMOVE`, `BRPOPLPUSH` and `BLMPOP`, and the sorted-set
`BZPOPMIN`, `BZPOPMAX` and `BZMPOP` (at format level 8), behave as in
Redis 7.4, with Redis's timeouts: seconds, fractions allowed, `0` waiting
forever, a timeout answering a null array (`BLPOP`, `BRPOP`, `BLMPOP` and
the sorted-set three) or a null bulk string (`BLMOVE`, `BRPOPLPUSH`).
`BZPOPMIN` and `BZPOPMAX` answer `[key, member, score]`, the score a
double in RESP3. They are built in with
`CONFIG_REDIS_GATEWAY_BLOCKING` (on by default); without it they answer
`-ERR unknown command`. Nothing about them is stored, so turning them on or
off changes no format.

A client whose keys are empty is **parked**: its connection runs no other
command, and its idle timeout does not close it, until an element arrives
or its timeout ends. Meanwhile the front end holds a **key watch** with the
leader of each key's group (`KYTHIRA.DATA WATCH`, a lease of 10 seconds by
default, renewed every third of that). When the leader commits any write to
a watched key, it tells the front end (`KYTHIRA.DATA WOKEN`), which pops for
its parked clients on that key, oldest first. A pop that finds the list
empty, because another client was faster, parks the client again; it never
answers early.

Watches are soft state, kept only in the leader's memory. A new leader has
none, so a front end re-registers its watches as soon as it sees a key's
group change leader, and on every renewal, and after each registration
pops once more for its clients on the key. A push that landed while no
watch was registered is found by that pop, because a pop always reads the
list: a leader change, a lost wake or a lease that ran out delays a client
at most until the next registration, and never loses an element.

Differences from Redis:

- Clients blocked on one key at one front end are served in the order they
  blocked. Across front ends there is no order: a push may go to a client
  that blocked later on another front end.
- A client that disconnects while its pop is in flight may take an element
  with it, which nobody receives (Redis, being single-threaded, has no such
  window).
- Inside `MULTI` a blocking command does not block, as in Redis: it pops if
  it can and otherwise answers the timeout's null.
- In a script they pop if they can and otherwise answer nil, as in Redis.
- `BLMOVE`, `BRPOPLPUSH`, `BLMPOP` and `BZMPOP` across shards follow their
  non-blocking forms: one transaction where transactions are on,
  `-CROSSSLOT` elsewhere, answered before any wait.
- A gateway without a front end (`KYTHIRA_REDIS_ROLES` without
  `front_end`) parks the client itself and has no watches: it tries at its
  front end every 100 ms, reading the lists' lengths and popping only when
  one is not empty, so a client there may wait up to that long after a
  push, and its clients are served in arrival order per gateway. A front
  end without the data layer watches keys at the data nodes' leaders like
  a co-located one, at its advertised address. A key whose watch cannot be
  registered is tried the same way until it can.

`INFO clients` reports `blocked_clients`, and `INFO stats` the totals
`kythira_blocked_total`, `kythira_block_timeouts`,
`kythira_block_wakes_sent` (as a leader) and
`kythira_block_wakes_received` (as a front end).

## Sorted sets

`ZADD` (with `NX`, `XX`, `GT`, `LT`, `CH` and `INCR`), `ZINCRBY`, `ZREM`,
`ZCARD`, `ZCOUNT`, `ZLEXCOUNT`, `ZSCORE`, `ZMSCORE`, `ZRANK` and
`ZREVRANK` (with `WITHSCORE`), `ZRANGE` (with `BYSCORE`, `BYLEX`, `REV`,
`LIMIT` and `WITHSCORES`), the legacy `ZRANGEBYSCORE`, `ZREVRANGEBYSCORE`,
`ZRANGEBYLEX`, `ZREVRANGEBYLEX` and `ZREVRANGE`, `ZREMRANGEBYRANK`,
`ZREMRANGEBYSCORE`, `ZREMRANGEBYLEX`, `ZPOPMIN`, `ZPOPMAX`,
`ZRANDMEMBER`, `ZRANGESTORE`, `ZMPOP`, `ZSCAN`, `ZUNION`, `ZINTER`,
`ZDIFF`, their `STORE` forms (with `WEIGHTS` and `AGGREGATE`) and
`ZINTERCARD` behave as in Redis 7.4, with the same type errors, argument
errors in the same order, limits, deadlines and immutable-value rule as
the other collections. They need format level 8 (`KYTHIRA.FORMAT UPGRADE
8`), and a build without Lua does not have them.

- Lex ranges (`BYLEX`, `ZRANGEBYLEX`, `ZLEXCOUNT`, `ZREMRANGEBYLEX`)
  assume every member has the same score. Redis calls the answer for a set
  with several scores undefined; Kythira walks the set the way Redis walks
  a set of up to 128 members, so such sets answer exactly as Redis does,
  and a larger one answers the same on every replica.
- A sorted set is stored in chunks of at most 128 members in (score,
  member) order, with an index by member, so a write copies the chunks it
  touches and the index, never the whole set. The engine store keeps one
  row per member, keyed by member, holding the score's eight bytes.
- Text becomes a score once, on the node that received the command, with
  Redis's `strtod` rules (`0x10` is 16, `inf` and `+inf` are accepted,
  `nan`, surrounding spaces and values that overflow or underflow are
  not). The log entry carries the score's bits, so every replica applies
  the same double. `ZINCRBY` and `ZADD INCR` add in binary64 where the
  entry applies, and refuse a result that is not a number as Redis does.
- Scores print exactly as Redis 7.4 prints them: integers within 2^62 as
  integers, `inf` and `-inf`, and other values through the same Grisu2
  conversion Redis uses (`fpconv`), which is not always the shortest text
  that reads back. 100,000 random doubles print the same as Redis; a
  sample of them is the test's golden file.
- A score of -0 answers `0` while the set is small enough for Redis's
  listpack encoding (at most 128 members of at most 64 bytes), because
  Redis 7.2+ stores an integral listpack score as an integer, and `-0` in a
  larger set, as Redis's skiplist does. `OBJECT ENCODING` reports
  `listpack` or `skiplist` by the same limits.
- `ZRANDMEMBER` picks on the node that serves the read. `ZPOPMIN` and
  `ZPOPMAX` pop where the entry applies, so concurrent pops never return a
  member twice.
- RESP3 clients get scores as doubles and member-score pairs as two-element
  arrays, as Redis 7.4 sends them; RESP2 clients get the flat form.
- `DUMP`, `RESTORE`, RDB import and export, the key copier and the
  verifier carry sorted sets: Kythira writes the listpack form (RDB type
  17) for a small set and `ZSET_2` (type 5) beyond it, and reads types 3,
  5, 12 and 17. Every server in `services/redis/tests/golden/rdb/` restores
  Kythira's dumps with the encoding and contents of its own. Below level 8
  a `RESTORE` of a sorted set answers the format refusal, and an RDB
  import or key copy refuses each sorted set as `unsupported` (`ERR sorted
  sets need format level 8`) and writes the keys beside it; a record that
  still carries one is refused where it applies, so no group below the
  level ever stores one. A `DRYRUN` import does not know the level and
  counts those keys as written.
- `ZUNION`, `ZINTER`, `ZDIFF` and `ZINTERCARD` read each key where it
  lives and combine on the node that received the command, so their keys
  may be in any groups. A plain set takes part with every member scored
  1. As in Redis, a union or intersection takes its inputs smallest first,
  which fixes the order scores are added in (and so the floating-point
  sum); infinity times a weight of 0 counts 0, and opposite infinities
  sum to 0.
- The `STORE` forms, `ZRANGESTORE` and `ZMPOP` are one log entry when
  every key they name is in one group, and a multi-Raft transaction when
  they span groups; a build without transactions answers `-CROSSSLOT` for
  those. A store replaces the destination whatever it held, drops its
  deadline, and deletes it when the result is empty.
- `ZSCAN` returns a listpack-sized set whole with cursor 0, as Redis
  does; a larger one is walked in score order, the cursor holding the
  last element returned, so a member is never returned twice within one
  walk (Redis walks its hash table instead, so the pages differ). Scores
  come back as text in both protocols, as from Redis.
- `BZPOPMIN`, `BZPOPMAX` and `BZMPOP` wait as the blocking list pops do
  (*Blocking list commands*), woken by any write to a key they watch.
- Key permissions follow Redis 7.4's key specifications: a pop and
  `ZINCRBY` need read and write access to their key, `ZADD` and the
  removals only write access, and a store write access to its
  destination and read access to its sources.
- All of them queue inside `MULTI` and run in scripts, where replies take
  Redis's RESP2 shapes (flat member, score lists; `ZMPOP` nested).
  `ZRANDMEMBER` is refused in a script, as `SRANDMEMBER` is, because
  every replica must reach the same result, and `ZSCAN` is refused there
  like `SSCAN`.
- A `ZADD` that only changes scores, without `CH`, raises no `zadd`
  keyspace notification. Redis raises one; the event is decided where the
  entry is proposed, from the reply.

## Geo

`GEOADD` (with `NX`, `XX` and `CH`), `GEODIST`, `GEOHASH`, `GEOPOS`,
`GEOSEARCH` and `GEOSEARCHSTORE` (`FROMMEMBER`/`FROMLONLAT`,
`BYRADIUS`/`BYBOX`, `ASC`/`DESC`, `COUNT` with `ANY`, `WITHCOORD`,
`WITHDIST`, `WITHHASH`, `STOREDIST`) and the deprecated `GEORADIUS`,
`GEORADIUSBYMEMBER` (with `STORE` and `STOREDIST`) and their `_RO` forms
behave as in Redis 7.4, with the same errors in the same order. A geo set
is a sorted set, so they need format level 8 as sorted sets do, and every
`Z*` command reads one.

- `GEOADD` is the `ZADD` Redis itself runs: the node that received it
  turns each longitude and latitude into Redis's 52-bit geohash score
  (latitude within ±85.05112878°), and the log entry is that `ZADD`, so
  keyspace notifications say `zadd` as in Redis.
- Reads and searches run on the node that serves the read, over the set
  as that node reads it, with Redis's own geohash boxes, search-area
  estimate, haversine distance on its 6,372,797.560856 m sphere, and
  output formats (distances with four decimals, coordinates as Redis's
  17-decimal text, as doubles in RESP3). The search was compared with
  Redis 7.4 on 9,900 random searches: every reply matched except the
  order of members at exactly the same distance after `COUNT`, where
  Redis's partial sort leaves ties in its own order (D12).
- A store (`GEOSEARCHSTORE`, `STORE`, `STOREDIST`) is one log entry that
  writes the members and scores the search found, replacing the
  destination, or deleting it when the search found nothing (D12). The
  trigonometry never runs where entries apply, because `libm` does not
  promise the same last bit on every platform. Only the destination is
  written, so the source may be on another group; in cluster mode the two
  keys must share a slot, as in Redis. `COMMAND GETKEYS` and the key
  checks find a `GEORADIUS` store key as Redis's `georadiusGetKeys` does.
- Key permissions follow Redis 7.4's key specifications: `GEOADD` needs
  write access, the reads read access, and a store write access to its
  destination and read access to its source. `@geo` is its own ACL
  category.
- All of them queue inside `MULTI`, where a search reads the transaction's
  view. In a script, `GEOADD`, `GEOPOS` and `GEOHASH` run (plain
  arithmetic, the same on every replica); the commands that measure
  distances are refused there, since a script runs where entries apply.

## Streams

`XADD` (with `NOMKSTREAM`, `MAXLEN`/`MINID`, `=` or `~`, `LIMIT`, and
IDs given as `*`, `<ms>-*` or `<ms>-<seq>`), `XRANGE` and `XREVRANGE`
(with `-`, `+`, exclusive `(` bounds and `COUNT`), `XLEN`, `XDEL`,
`XTRIM`, `XSETID` (with `ENTRIESADDED` and `MAXDELETEDID`), `XREAD` (with
`COUNT`, `BLOCK`, and `$` and `+` IDs) and `XINFO` (`STREAM` with `FULL`
and `COUNT`, `GROUPS`, `CONSUMERS`, `HELP`) behave as in Redis 7.4, with the same errors in the same order. They need format level
9 (`KYTHIRA.FORMAT UPGRADE 9`); below it they answer the format refusal,
and a replica below 9 never sees a stream.

- An ID given as `*` comes from the command time, the clock reading the
  node that received the command put in the log entry, so every replica
  assigns the same one; if that time is behind the stream's last ID, the
  sequence goes up instead, as Redis does with its own clock.
- A stream keeps Redis's metadata: the last ID, the entries ever added,
  the largest ID deleted and the first ID, so `XSETID`'s checks and its
  answers match. A stream trimmed or deleted down to no entries stays a
  key (`TYPE` is `stream`), as in Redis.
- Approximate trims (`~`) remove whole runs of 128 entries (D13): each
  entry carries the number of the entry it was in the order of adding,
  and run *k* is every entry numbered from 128*k* to 128*k*+127. Redis
  removes whole radix-tree nodes instead, so after a `~` trim a Kythira
  stream may hold a different number of entries than Redis, never fewer
  than the threshold asks for. `LIMIT` counts entries, as in Redis (by
  default 10,000 for `~`, Redis's 100 times its default node size).
- `KYTHIRA_REDIS_MAX_COLLECTION_BYTES` and `_ELEMENTS` count a stream's
  entries (each entry's field and value bytes, plus 24 for its ID and
  number and the usual 16 per element); `XADD` checks them after its own
  trim, so a stream capped with `MAXLEN` keeps accepting entries.
- `XLEN` needs no key permission, as in Redis 7.4's key specifications;
  `@stream` is its own ACL category. Keyspace notifications send `xadd`,
  `xtrim`, `xdel` and `xsetid`; an `XADD` that trims does not yet send
  Redis's extra `xtrim`.
- Snapshots hold a stream as its metadata and its entries; the multi-
  version store shares unchanged runs of 128 entries between versions,
  and the engine store keeps one row per entry (keyed by its 16-byte ID),
  so an `XADD` writes one entry row, the metadata row and the header.
- `XREAD` reads each stream where it lives, so its streams may sit on
  different groups (in cluster mode they must share a slot, as in
  Redis). `$` is the stream's last ID when `XREAD` arrives and `+` reads
  its last entry (Redis 7.4.12's meaning). With `BLOCK` and nothing to
  read, the client is parked as the blocking pops park it (*Blocking
  list commands*): any write to one of its streams wakes it, and it reads
  past the IDs resolved on arrival. Inside `MULTI` and in scripts
  `BLOCK` never waits, as in Redis.
- `XINFO STREAM`'s `radix-tree-keys` and `radix-tree-nodes` count
  Kythira's 128-entry runs (the runs, and one more), not Redis's radix
  tree, whose shape depends on its settings and history (D13); for a
  stream that fits one Redis node, as most small streams do, the numbers
  are Redis's.
- The stream commands queue inside `MULTI`, where they read and write the
  transaction's view, and run in scripts, where an ID given as `*` takes
  the script record's command time. A script on a group below format
  level 9 gets the format refusal for a stream command (and below 8 for
  a sorted-set or geo one), since the script record itself only needs
  level 5.
- `DUMP`, `RESTORE`, RDB import and export, the key copier and the
  verifier carry streams. Kythira writes type 21 (type 19 for RDB 10),
  splitting nodes as a stream built by `XADD` alone would be split at the
  default `stream-node-max-bytes 4096` and `stream-node-max-entries 100`:
  without LZF its bytes are exactly those every server in
  `services/redis/tests/golden/rdb/` writes (`streams.dumps`), and with it
  only the compressed nodes differ, since Kythira's LZF is not liblzf.
  It reads types 15, 19 and 21, drops Redis's deleted-entry tombstones and
  keeps the last ID, entries-added, the largest deleted ID and the
  recorded first ID. Each restored entry gets the next ordinal, so a
  restored stream's 128-entry runs (D13) start afresh. Below level 9 a
  `RESTORE` of a stream answers the format refusal, and an import or key
  copy refuses each stream as `unsupported` (`ERR streams need format
  level 9`). Consumer groups travel with their stream (*Consumer
  groups*); a key copy that falls back to reads without `DUMP` still
  refuses streams by name.

### Consumer groups

`XGROUP` (`CREATE` with `MKSTREAM` and `ENTRIESREAD`, `SETID` with
`ENTRIESREAD`, `DESTROY`, `CREATECONSUMER`, `DELCONSUMER`, `HELP`),
`XREADGROUP` (with `COUNT`, `NOACK`, `>` and history IDs), `XACK`,
`XPENDING` (the summary, and the extended form with `IDLE` and a
consumer), `XCLAIM` (with `IDLE`, `TIME`, `RETRYCOUNT`, `FORCE`, `JUSTID`
and `LASTID`), `XAUTOCLAIM` (with `COUNT` and `JUSTID`) and `XINFO`'s
`GROUPS`, `CONSUMERS` and `STREAM FULL` groups behave as in Redis 7.4,
with the same errors in the same order. They need format level 10
(`KYTHIRA.FORMAT UPGRADE 10`); below it they answer the format refusal,
and a replica below 10 never sees a group.

- A group lives in its stream's value: its last-delivered ID,
  entries-read, pending entries (each with its consumer, delivery time
  and count) and consumers (seen and active times). So a snapshot, the
  engine store's metadata row, `KYTHIRA.INSTALL`, `DUMP` and the verifier
  carry the groups with the stream, and the collection limits count them.
- Every time a write records comes from the command time in the log
  entry, so every replica stamps the same delivery, seen and active
  times, and `XCLAIM`'s and `XAUTOCLAIM`'s idle tests decide alike on
  every replica. The reads (`XPENDING`'s idle, `XINFO CONSUMERS`' idle and
  inactive) use the clock of the node that answers.
- Redis checks some arguments only after it has found the key and group
  (an invalid `XGROUP CREATE` ID on a missing key answers the key's error
  first). The front end carries such an error in the record and the
  replica answers it in Redis's place, so the error precedence is Redis's.
- `XREADGROUP`'s keys need only read permission, as in Redis 7.4's key
  specifications, and in cluster mode they must share a slot. Keyspace
  notifications send `xgroup-create`, `xgroup-setid`, `xgroup-destroy` and
  `xgroup-createconsumer` for `XGROUP`; not yet `xgroup-delconsumer`
  (its reply cannot tell a consumer with nothing pending from none), nor
  the `xgroup-createconsumer` Redis sends when `XREADGROUP`, `XCLAIM` or
  `XAUTOCLAIM` make a consumer.
- `DUMP` writes a stream's groups as Redis does: with every server in
  `services/redis/tests/golden/rdb/` a Kythira `DUMP` of a stream with
  groups, pending entries and consumers `RESTORE`s to the same `XINFO
  STREAM FULL` as the server's own. Types 15 and 19 load as Redis loads
  them (19 has no active time, so it is the seen time; 15 has no
  entries-read, so it is estimated from the last ID). An import, key copy
  or `RESTORE` of a stream with groups below level 10 is refused as the
  stream is below 9 (`ERR stream consumer groups need format level 10`).
- The group commands queue inside `MULTI`, where an `XREADGROUP` of
  streams on two groups reads and updates both in one transaction, and
  run in scripts, where `XREADGROUP`'s `BLOCK` never waits, as in Redis.
- `XREADGROUP` with `BLOCK` waits, as `XREAD` does, at the client's
  gateway for an entry past the group's last-delivered ID: each new entry
  serves one waiting consumer, a write to the key that adds no entry
  serves none, and deleting the key or destroying the group answers
  `NOGROUP`, as in Redis 7.4. Before a retry the gateway reads the group's
  last-delivered ID and the stream's last ID, and tries again only when
  there is something to deliver: an empty `XREADGROUP` still writes the
  consumer's seen time, and that write would wake every other waiter on
  the key in turn. So a consumer's seen time is when it started waiting.

## Bitmaps

A bitmap is a string value, bit 0 the most significant bit of the first
byte, as in Redis. `SETBIT`, `GETBIT`, `BITCOUNT` (with `BYTE` or `BIT`
ranges), `BITPOS`, `BITOP` (`AND`, `OR`, `XOR`, `NOT`, the operations
Redis 7.4 has), `BITFIELD` (every type, `#` offsets, `OVERFLOW WRAP`,
`SAT` and `FAIL`) and `BITFIELD_RO` behave as in Redis 7.4, with the same errors in the same
order: a command's arguments are checked before the key's type, so a bad
offset on a hash answers the offset's error, not `WRONGTYPE`. They need
format level 11 (`KYTHIRA.FORMAT UPGRADE 11`); below it they answer the
format refusal, reads included. `services/redis/tests/golden/redis/
bitmap_vectors.txt` holds Redis 7.4.12's answers to 6,000 seeded calls,
which the unit tests replay (`services/redis/tools/
generate_bitmap_vectors.py` records them again).

- An offset whose byte is at or past the gateway's value limit
  (`KYTHIRA_REDIS_MAX_VALUE_BYTES`) answers `ERR bit offset is not an
  integer or out of range`, as Redis answers one past
  `proto-max-bulk-len`.
- `BITOP` writes its destination as Redis's `SET` does: any type is
  replaced and the deadline cleared, and an empty result deletes it. With
  sources on another group it is a transaction, or `CROSSSLOT` without
  transactions, like the other stores (*Multi-key commands*).
- Outside the user's mutable prefixes a bit write may create a key or
  leave it as it is, but not change it (*Mutability and categories*).
- The commands queue inside `MULTI` and run in scripts.
- `BITFIELD` goes through the log even when it only reads, since it is a
  write command; `BITFIELD_RO` is the read.
- `SETBIT` raises its `setbit` notification when it flips the bit. Redis
  also raises it when the bit keeps its value but the string was created
  or grew; Kythira does not, because the reply (the old bit) cannot tell
  that case from no change. `BITFIELD` raises `setbit` when a `SET` or
  `INCRBY` was applied, including one that wrote the value already
  there, where Redis raises none.

## HyperLogLog

`PFADD`, `PFCOUNT` and `PFMERGE` keep a HyperLogLog in Redis's own string
layout, byte for byte: the `HYLL` header with its cached cardinality, the
sparse and dense encodings of 16384 six-bit registers, Redis's
MurmurHash64A and its estimator. A sketch therefore moves between Redis
and Kythira with `DUMP`/`RESTORE`, `GET`/`SET` or an RDB file and counts
the same on both sides. The commands need format level 11, like the bit
commands, and behave as in Redis 7.4.12, errors included (`WRONGTYPE Key
is not a valid HyperLogLog string value.` for another string, `INVALIDOBJ
Corrupted HLL object detected` for a damaged sketch, with 7.4.12's
stricter checks of sparse runs). `services/redis/tests/golden/redis/
hll_vectors.txt` holds that server's answers to 3,000 seeded calls, with
damaged sketches among them, and the values' bytes, which the unit tests
replay (`services/redis/tools/generate_hll_vectors.py` records them
again).

- A sketch turns dense when a register passes 32 or the sparse value
  would pass 3000 bytes, Redis's default `hll-sparse-max-bytes`, which
  Kythira does not make configurable. Every replica applies the same
  change, since `PFADD` and `PFMERGE` are log records.
- `PFCOUNT` answers a valid cached cardinality as Redis does and
  otherwise counts, every time: it never stores the count (D14), so a
  `GET` of a sketch can differ from Redis's in bytes 8-15 after a count,
  and nowhere else.
- `PFCOUNT` over several keys reads each where it lives, so its keys may
  sit on different groups. `PFMERGE` merges its destination with its
  sources, as Redis does; with sources on another group it is a
  transaction, or `CROSSSLOT` without transactions.
- Outside the user's mutable prefixes `PFADD` and `PFMERGE` may create a
  sketch or leave it as it is, but not change it.
- The commands queue inside `MULTI` and run in scripts. `PFADD` and
  `PFMERGE` raise the `pfadd` notification, as Redis does.
- `PFDEBUG` and `PFSELFTEST`, Redis's testing commands, are not served.

## JSON

A build with `CONFIG_REDIS_GATEWAY_JSON=y` (the default) serves Redis 8's
JSON documents, the commands of RedisJSON 2.8 (Requirement 48.1 of
`.kiro/specs/redis-general-data-types/`, task 49). A document is a value
type of its own: `TYPE` answers `ReJSON-RL` and `OBJECT ENCODING` `raw`,
as in Redis, string commands on it answer `WRONGTYPE`, and `COPY`,
`RENAME`, `DEL`, deadlines and `SCAN … TYPE ReJSON-RL` treat it as any
key. The commands need format level 16 (`KYTHIRA.FORMAT UPGRADE 16`),
which only builds with Lua reach; below it they answer the format
refusal, and a replica below it refuses the records. Off in the build,
they answer `unknown command`.

| Command | Notes |
|---|---|
| `JSON.SET key path value [NX\|XX]` | a log record carrying the value's text, read in `apply()` by the same reader everywhere |
| `JSON.GET key [INDENT s] [NEWLINE s] [SPACE s] [NOESCAPE] [FORMAT STRING\|EXPAND\|EXPAND1] [path ...]` | `FORMAT` only in RESP3; `EXPAND` answers RESP3's own types |
| `JSON.MGET key [key ...] path` | each key read where it lives |
| `JSON.MSET key path value [key path value ...]` | one record, or a transaction across groups |
| `JSON.DEL key [path]`, `JSON.FORGET key [path]` | deleting the last member of the root deletes the key |
| `JSON.TYPE key [path]` | one array more in RESP3, as Redis |
| `JSON.NUMINCRBY key path n`, `JSON.NUMMULTBY key path n` | integers stay integers (wrapping), anything else becomes a double; RESP3 answers numbers, and a legacy path as its JSONPath |
| `JSON.STRAPPEND key [path] value`, `JSON.STRLEN key [path]` | lengths in bytes |
| `JSON.ARRAPPEND`, `JSON.ARRINSERT`, `JSON.ARRPOP`, `JSON.ARRTRIM`, `JSON.ARRINDEX`, `JSON.ARRLEN` | `ARRINDEX` tells 1 from 1.0; `ARRPOP`'s index falls back to -1 when it does not parse |
| `JSON.OBJKEYS key [path]`, `JSON.OBJLEN key [path]` | |
| `JSON.CLEAR key [path]` | empties containers and sets numbers to 0, counting what changed |
| `JSON.TOGGLE key path` | |
| `JSON.MERGE key path value` | RFC 7396 at every selected location |
| `JSON.RESP key [path]` | the document as RESP (`[` and `{` markers) |
| `JSON.DEBUG MEMORY key [path]`, `JSON.DEBUG HELP` | the bytes Kythira holds for each value, not the module's count |

The reader, the writer and the path engine follow RedisJSON's own
(serde_json and its JSONPath): the same parse errors with line and column,
the same number text (`1e16`, `1.0`, `-0.0`), legacy paths (`.a`, `a[0]`)
beside JSONPath (`$..a[?(@.b > 1)]`), and the module's quirks kept on
purpose, such as a filter over an object naming each match by its member's
position, so a write through it reaches no member, and the answer of a
write to several locations following one of them. `services/redis/tests/
golden/redis/json_vectors.txt` holds Redis 8.0.6's answers to 8,360
seeded calls in RESP2 and RESP3, with each document read after every
write, which the unit tests replay (`services/redis/tools/
generate_json_vectors.py` records them again), and `json_ops_vectors.txt`
its answers to 8,200 calls of the other commands (`--ops`).

The commands other than `JSON.SET`, `DEL`, `FORGET` and `MSET` find every
selected value first and then change each at its location, in selection
order, in what the earlier changes left, as the module does. So a
location an earlier change moved answers `ERR Path does not exist`
(`JSON.ARRINSERT k '$..a' 0 1` over an array nested in another), and an
error part of the way (`result is not a number`, `ERR index out of
bounds`) keeps the changes made before it, as in Redis. Each write that
changed something raises `json.<command>` in the module class (`d`;
`JSON.FORGET` raises `json.del`), as the module does.

- The documents live in memory as an immutable tree; a write copies the
  path it changes and shares the rest, and `MEMORY USAGE` and the
  collection byte limit count the tree. A document past the limit is
  refused with `ERR collection exceeds the configured maximum of N bytes`
  and stays as it was.
- Writes keep the key's deadline. Outside the user's mutable prefixes a
  write may create a document but not change one.
- `JSON.GET` of several paths answers an object whose members come in the
  order of the paths; RedisJSON's come in its hash map's order, which
  changes between runs.
- `JSON.MGET` reads each key where it lives, one after another, so it is
  not one snapshot of its keys. A key of another type answers nil, as in
  Redis.
- RedisJSON 2.8 aborts the server on a `JSON.DEL` or `JSON.FORGET`
  through a filter over an object (`JSON.FORGET k '$[?(true)]'` on an
  object); Kythira answers, deleting nothing there.
- `FORMAT EXPAND` answers maps whose members come in the document's
  order; RedisJSON's come in hash order. `JSON.RESP` and `FORMAT EXPAND`
  of a key on another node fetch the whole document from it and answer
  here, since the hop between nodes speaks RESP2.
- `JSON.DEBUG MEMORY` counts Kythira's own tree, so its numbers differ
  from the module's.

`INFO modules` lists `ReJSON` (version 80001, Redis 8.0.6's bundled
module) in a build that serves JSON, so a client that probes for the
module finds it; nothing is loaded. redis-py's `tests/test_json.py` and
go-redis's JSON specs run in the client suites.

`DUMP` answers a document as Redis 8 does, byte for byte: RDB 12's
module type under `ReJSON-RL` encoding version 3, holding the compact
JSON text, so Redis 8 with its JSON module restores it, and `RESTORE`
reads Redis 8's own. Imports (`KYTHIRA.LOAD`), key copies and `MIGRATE`
carry documents the same way; a group below level 16 refuses them (`ERR
JSON documents need format level 16`), and a build without JSON answers
`RESTORE` of one with `ERR Bad data format`, as Redis without the module
does. A payload of another module is refused by name. Inside `MULTI` the
JSON commands queue and run against the transaction's view like the
other typed commands, across groups as one transaction. Scripts call
them too and hear RESP2, as a module command answers a script that has
not asked for RESP3; a script's JSON call is gated by the group's format
level alone, so a build with JSON off still runs one that a build with
it on sent.

## Probabilistic types

A build with `CONFIG_REDIS_GATEWAY_PROBABILISTIC=y` (the default) serves
the types of Redis 8's bundled RedisBloom module (Requirement 48.2 of
`.kiro/specs/redis-general-data-types/`, task 50), answering as RedisBloom
8.0 does. Each is a value type of its own, needing format level 17
(`KYTHIRA.FORMAT UPGRADE 17`, one level for all five); below it the
commands answer the format refusal, and a replica below it refuses the
records. Off in the build, they answer `unknown command`. The commands
carry the module's `COMMAND INFO` (flag `module`, key spec `RW ACCESS
UPDATE`, so each needs read and write access to its key) and `COMMAND
DOCS` (module `bf`), and the ACL categories `@bloom`, `@cuckoo`, `@cms`,
`@topk` and `@tdigest`.

### Bloom filters

| Command | Notes |
|---|---|
| `BF.RESERVE key error capacity [EXPANSION n] [NONSCALING]` | `EXPANSION 0` makes a filter that does not scale |
| `BF.ADD key item`, `BF.MADD key item ...` | a new key gets error 0.01, capacity 100, expansion 2 |
| `BF.INSERT key [CAPACITY n] [ERROR e] [EXPANSION n] [NOCREATE] [NONSCALING] ITEMS item ...` | creation options are ignored for a key that exists |
| `BF.EXISTS key item`, `BF.MEXISTS key item ...` | 0 for a key of another type, as the module |
| `BF.INFO key [CAPACITY\|SIZE\|FILTERS\|ITEMS\|EXPANSION]`, `BF.CARD key`, `BF.DEBUG key` | `Size` is the module's count: 32 + 64 a filter + the bits |
| `BF.SCANDUMP key cursor`, `BF.LOADCHUNK key cursor data` | the module's header and chunks, so a filter copies between Kythira and Redis 8 either way |

A filter is a chain, as in RedisBloom: the same MurmurHash64A double
hashing, the same bits for every item, and a new filter of `expansion`
times the capacity at half the error rate when the newest is full. The
module's quirks are kept: `BF.RESERVE` finds `EXPANSION` and `NONSCALING`
anywhere among its words (a key named `nonscaling` makes a filter that
does not scale) and ignores words it does not know; an error rate above
0.25 is taken as 0.25; `BF.MADD` and `BF.INSERT` stop at the first item a
full, non-scaling filter refuses; `BF.INSERT` knows an option by its first
letter or two (`C`, `ER`, `E`, `NOC`, `N`, `I`), so `CAPX` is `CAPACITY`;
`BF.INSERT`'s option errors and `BF.SCANDUMP`'s cursor error have no `ERR`
prefix. RESP3 answers booleans and `BF.INFO` a map.
`services/redis/tests/golden/redis/bloom_vectors.txt` holds Redis 8.0.6's
answers to 9,714 seeded calls in RESP2 and RESP3,
each write followed by the key's `BF.DEBUG` and first chunk of bits, and
filters copied between keys through `SCANDUMP` and `LOADCHUNK`, which the
unit tests replay (`services/redis/tools/generate_bloom_vectors.py`
records them again).

- A filter's bits are held in 4 KiB pages shared between versions: an
  add copies the few pages its bits fall in, so the MVCC store and
  snapshots keep one copy of the rest. The collection byte limit counts
  the module's `Size` and is checked before a filter is made, grown or
  loaded, so a refused size allocates nothing (`ERR collection exceeds
  the configured maximum of N bytes`). The disk store rewrites a filter's
  one row on each change.
- Writes keep the key's deadline. Outside the user's mutable prefixes a
  write may create a filter but not change one.
- `TYPE` answers `MBbloom--` and `OBJECT ENCODING` `raw`; `COPY`,
  `RENAME`, migrations and snapshots carry filters. `DUMP`, `MULTI` and
  scripts follow in task 50's last part.

### Cuckoo filters

| Command | Notes |
|---|---|
| `CF.RESERVE key capacity [BUCKETSIZE n] [MAXITERATIONS n] [EXPANSION n]` | capacity from 2 × bucket size to 2^30; expansion rounded up to a power of two, 0 for a filter that does not grow |
| `CF.ADD key item`, `CF.ADDNX key item` | a new key gets capacity 1024, bucket size 2, 20 iterations, expansion 1 |
| `CF.INSERT key [CAPACITY n] [NOCREATE] ITEMS item ...`, `CF.INSERTNX ...` | -1 (RESP3: false) for an item a full filter refuses |
| `CF.EXISTS key item`, `CF.MEXISTS key item ...`, `CF.COUNT key item` | 0 for a missing key or one of another type, as the module |
| `CF.DEL key item`, `CF.COMPACT key` | a delete compacts newer filters into older ones once more than a tenth of the items are deleted |
| `CF.INFO key`, `CF.DEBUG key` | `Size` is the module's count: 40 + 16 a filter + the slots |
| `CF.SCANDUMP key cursor`, `CF.LOADCHUNK key cursor data` | the module's header and chunks, so a filter copies between Kythira and Redis 8 either way |

A filter is laid out, hashed and kicked as in RedisBloom: MurmurHash64A of
the item with seed 0 gives the one-byte fingerprint (`h % 255 + 1`) and
the two buckets; when neither bucket of any filter has a free slot the
item kicks fingerprints through the newest filter up to `MAXITERATIONS`
times, putting every one back if that fails, and then a filter of
`expansion ^ n` times the first's buckets is added, up to 32 filters. So
the same items land in the same slots and `SCANDUMP` answers the same
bytes. The module's quirks are kept: `CF.RESERVE` finds its options
anywhere among its words (the first of each wins) and ignores pairs it
does not know; `CF.INSERT` knows an option by its first letter alone (the
last of each wins); a filter of 32 filters refuses every add, even of an
item it holds, with `Maximum expansions reached`; `CF.DEL` answers `Not
found` for a key of another type; `CF.SCANDUMP` of a filter with no items
answers the end at once, and a filter of at most 16 MiB is one chunk from
its start whatever the cursor inside it. Most errors have no `ERR` prefix.
`services/redis/tests/golden/redis/cuckoo_vectors.txt` holds Redis
8.0.6's answers to 12,247 seeded calls in RESP2 and RESP3, each write
followed by the key's `CF.DEBUG` and slots, with filters kicked, grown,
compacted, filled to the last filter and copied between keys, which the
unit tests replay (`services/redis/tools/generate_cuckoo_vectors.py`).

- Slots are held in shared 4 KiB pages as a Bloom filter's bits are, and
  the collection byte limit is checked before a filter is made, grown or
  loaded. Redis 8 takes a `LOADCHUNK` header naming any size without
  allocating it; Kythira refuses one past the limit, and one that does not
  grow yet names several filters.
- `TYPE` answers `MBbloomCF` and `OBJECT ENCODING` `raw`; writes keep the
  deadline and obey the immutable-value rule, as for Bloom filters.

## Serialization and key migration

`DUMP`, `RESTORE` and `MIGRATE` move single values in Redis's own RDB
serialization (Requirement 44 of `.kiro/specs/redis-general-data-types/`),
for strings, hashes, sets, lists, sorted sets and streams, with the same
stores, format level and limits as the typed commands.

| Command | Notes |
|---|---|
| `DUMP key` | answers in RDB 11 (Redis 7.2), which every Redis 7.2-8.4 and Valkey 7.2-9.0 restores; nil for a missing key |
| `RESTORE key ttl payload [REPLACE] [ABSTTL] [IDLETIME s] [FREQ f]` | reads RDB 9-12 and Valkey 9's version 80; `BUSYKEY` without `REPLACE` |
| `MIGRATE host port key\|"" db timeout [COPY] [REPLACE] [AUTH pw] [AUTH2 user pw] [KEYS ...]` | to any Redis-protocol server; refused to a gateway of this cluster |
| `OBJECT REFCOUNT\|IDLETIME\|FREQ\|HELP` | see below |

- `RESTORE` checks the payload's CRC64 and version (`-ERR DUMP payload
  version or checksum are wrong`) and decodes every encoding the reference
  servers write: listpacks, intsets, quicklists and, from older files,
  ziplists and zipmaps. Malformed blobs are refused as Redis's
  `sanitize-dump-payload yes` would refuse them, with the reason after
  `-ERR Bad data format`. Streams with consumer groups, module values and
  hashes with field expirations are refused the same way until Kythira
  holds them. The log carries the decoded value, not the payload, so replicas
  never decode RDB, and the stored value is exactly what a `HSET`, `SADD`
  or `RPUSH` of the same elements would hold.
- A relative TTL counts from the command's time in the log. An `ABSTTL`
  deadline in the past installs nothing (and removes the key under
  `REPLACE`), as in Redis. Under the immutable-value rule `RESTORE REPLACE`
  of an existing key needs the key to be in the user's mutable prefixes.
- `IDLETIME` and `FREQ` are checked as Redis checks them, then ignored:
  access statistics are kept by each shard's leader and never replicated,
  so a restored key starts fresh.
- `MIGRATE` serializes each key where it lives (asking the key's leader
  when that is another node), opens one plain TCP connection, sends
  `AUTH`/`SELECT` when asked and one `RESTORE` per key, and then deletes
  the keys the target accepted unless `COPY`. A key a target refuses stays,
  and the reply is `-ERR Target instance replied with error: ...`. A target
  that resolves to this gateway or another gateway of the same cluster is
  refused, since the keyspace is shared: the check compares addresses with
  the gateways' listen and forwarding addresses, so a gateway reached
  through another address (a load balancer) is not recognized.
- `RESTORE` and `MIGRATE` are `@dangerous`, so they need an admin user, as
  they need `+@dangerous` in Redis. `DUMP` needs a read scope on the key.
- `OBJECT REFCOUNT` is computed, as `OBJECT ENCODING` is (D16): 2147483647
  for the strings Redis keeps as shared integers (0 to 9999), 1 for
  anything else. `OBJECT IDLETIME` is the seconds since the shard's leader
  last saw the key read or written (0 when it has not since it became
  leader, and from a node that serves reads from any replica). `OBJECT
  FREQ` answers Redis's error for a server without an LFU policy until
  memory policies ship.

### Migration jobs

The migration tooling (`.kiro/specs/redis-migration-tooling/`) runs RDB
imports and exports, replication and bulk copies as **jobs**. Which path
to use, the cut-over runbooks with their rollbacks, and the ElastiCache
and MemoryDB specifics are in [redis-migration.md](redis-migration.md);
this section and the ones after it are the reference. A job record
holds its kind, endpoints (never credentials, only a reference to them),
options, state, checkpoint, counts, the first refusals by name, and a
lease. A worker claims a job with a fenced lease: claiming bumps the
lease epoch, every progress write carries the epoch, and a write under an
epoch that is no longer current is refused, so a worker that lost its
lease (it stalled and another took over) cannot move the checkpoint back.
A job whose worker stops renewing goes to the next worker, which resumes
from the checkpoint.

| Command | Effect |
|---|---|
| `KYTHIRA.MIGRATE STATUS [job]` | The job (a map), or every job (an array of maps): state, endpoints, operator, checkpoint (`position`, `db`, `last-key`), lease, `counts`, `refusals`, `options` |
| `KYTHIRA.MIGRATE PAUSE job` | A job no worker holds pauses at once; a running one is asked to, and its worker pauses after its current batch |
| `KYTHIRA.MIGRATE RESUME job` | A paused job goes back to `pending` for a worker to claim |
| `KYTHIRA.MIGRATE CANCEL job` | As `PAUSE`, but the job ends as `cancelled` |

`KYTHIRA.MIGRATE` is admin only. Every change is logged and audited with
the job, its endpoints and the operator.

Job records live in the catalog group's migration section once the
cluster has a catalog (`KYTHIRA.FORMAT UPGRADE 4`), so every front end
answers `STATUS`, `PAUSE`, `RESUME` and `CANCEL` for every job, and a
job whose worker stopped (its front end drained or died) is claimed by
the next front end whose maintenance pass finds it, from the checkpoint:

- Copies and verifications with credentials by reference (no password,
  `PASSWORD-FILE`, `PASSWORD-ENV`, `IAM`) move to any front end. One
  with an inline `PASSWORD` stays where it started: the password is only
  in that front end's memory.
- RDB imports and exports run on the front end that started them (their
  `node` option names it): the file is on that node. If that node is
  gone for good, cancel the job and start it again where the file is.
- Inbound replication runs on the front end that ran `REPLICAOF`.

#### Migration nodes

Workers run on front ends by default. A node with
`KYTHIRA_REDIS_ROLES=migration` runs **only** workers: it holds no
replica, serves no clients (its listener answers other nodes and `PING`),
runs no sweeps or keyspace copier, and reaches the data layer over
`KYTHIRA.DATA` at `KYTHIRA_REDIS_DATA_NODES`, as a front end without data
does. The role runs alone; `migration` with any other role is refused at
start. Apart from co-located nodes it presents a layer identity naming
`roles=migration` (`kythira://redis/<cluster>/<node>?roles=migration`),
which data nodes accept for the data-layer API and refuse for
`KYTHIRA.CALL`; on an isolated network `KYTHIRA_NODE_INSECURE_PLAINTEXT=1`
and the internal secret stand in. Its jobs show `lease-owner
migration-<node id>`, and kythira_node reports it as
`kythira_redis_role{role="migration"} 1`. No migration path needs such a
node.

A job moves between a front end and a migration node, either way, by
draining the worker that runs it: when the layer membership group marks a
node draining (`KYTHIRA.LAYERS DRAIN <id>`), its workers hand their jobs
back (pending, checkpoint kept) and it claims no new ones, and the next
worker whose maintenance pass finds a job claims it under the next lease
epoch. `KYTHIRA.LAYERS SERVE <id>` lets it claim again. A migration
node is a member of the membership group so that it can be drained;
gateways never pick it as a front end.

Each record carries the catalog version it was written at, and a write
compares that, not the catalog's own version, so jobs, settings and
users changing at the same time do not hold each other up. Progress
writes do not wait for every front end to confirm them (a node that is
down would hold each one up for the command timeout); other front ends
see them within the catalog's read allowance. Finished jobs are kept for
7 days, and at most the newest 100 of them: older ones are pruned when
a job is created. Before the cluster has a catalog, and for jobs created
before it did, records live in memory on the front end that runs them.

Keys reach the cluster through the **key writer**: it batches keys per
Raft group (or, with transactions on, across groups as one multi-Raft
transaction) into one `KYTHIRA.LOAD` record per batch, an internal
command no client can send. Each key in a batch is answered on its own:
installed, expired (its deadline already passed), left because it exists
(`ON-CONFLICT skip` or `fail`), or refused by the immutable-value rule.
Keys the cluster cannot hold (a database other than 0, a type Kythira lacks,
a hash with field expirations, a value over the configured limits, a key
outside the operator's ACL scope) are refused by name and counted, and
the job goes on unless it is strict. The checkpoint after each
acknowledged batch is the earliest source position not yet written, so a
restart rewrites a few keys at most and never skips one.

### Importing an RDB file

`KYTHIRA.RDB IMPORT` loads a `dump.rdb` (or an ElastiCache or MemoryDB
backup exported to S3 and copied down) into the cluster as a job:

    KYTHIRA.RDB IMPORT <file> [DB n|ALL] [PREFIX old new]
                       [ON-CONFLICT replace|skip|fail] [DRYRUN] [STRICT] [WAIT]

| Option | Effect |
|---|---|
| `<file>` | A path inside `KYTHIRA_REDIS_MIGRATION_DIR` on the gateway that runs the command (relative, or absolute under it; `file://` allowed). Paths outside it, including through `..` or links, are refused. Object-store URLs are refused until credentials by reference ship; copy the file down first |
| `DB n` / `ALL` | Import only the file's database `n`, or every database (default). A key keeps its database number, and only database 0 exists until multiple databases ship, so keys of other databases are refused by name |
| `PREFIX old new` | Rename keys starting with `old` (`PREFIX "" app:` prefixes every key) |
| `ON-CONFLICT` | `replace` (default) overwrites a live key; `skip` leaves it and counts it; `fail` stops the job at the first one |
| `DRYRUN` | Read and checksum the whole file, write nothing, and report counts per database and type (`keys.<db>:<type>`) and every key that would be refused |
| `STRICT` | Stop at the first refused key instead of going on |
| `WAIT` | Answer when the job ends, with its `KYTHIRA.MIGRATE STATUS` map; without it the answer is the job id |

Every RDB version Redis 7.x-8.x and Valkey 7.2-9.x write is read (RDB 9-12
and Valkey's 80), with every encoding of strings, lists, sets and hashes.
Keys whose deadline has passed are skipped and counted, as Redis does when
loading. Sorted sets, streams, module types and hashes with field
expirations are refused by name (`refused.unsupported`) until Kythira holds
them. Function libraries (`FUNCTION2`) are loaded as the operator would
with `FUNCTION LOAD REPLACE` (`functions-loaded`); one the cluster refuses
(no scripts in the build, the format level, bad code) is a refusal named
`(function library) <name>`, and a dry run only counts them
(`functions-skipped`). Exports and a Redis replica's sync write the
catalog's libraries before the keys (`functions-written`), and copies
carry them through `FUNCTION LIST WITHCODE` and `FUNCTION LOAD REPLACE`,
on every primary of a cluster target. Module `AUX` data is counted and
left. Keys go
through the key writer (above), so the cluster's size limits, immutable-value
rule and the operator's ACL scopes apply.

The job's counts move after every acknowledged batch, and the first 100
refusals are named in its record when it ends. A job paused, cancelled, or
handed back because its gateway stopped resumes from its checkpoint: the
file is read again from the start without writing up to the checkpoint,
then written from there, so the checksum still covers the whole file. The
checksum is checked at the end of the file; a mismatch fails the job with
the keys before it already written, so run `DRYRUN` first on a file you do
not trust. Until the catalog group ships, a job lives on the gateway that
started it, and resumes there.

### Exporting an RDB file

`KYTHIRA.RDB EXPORT` writes the cluster's keys as an RDB file that
`redis-server`, Valkey, or ElastiCache's and MemoryDB's restore-from-S3
load, as a job:

    KYTHIRA.RDB EXPORT <file> [DB n|ALL] [VERSION v] [WAIT]

| Option | Effect |
|---|---|
| `<file>` | A path inside `KYTHIRA_REDIS_MIGRATION_DIR` whose directory exists. The file is written beside it and renamed over it once synced, so a reader never sees half a file |
| `VERSION` | `10` (Redis 7.0; what ElastiCache's and MemoryDB's Redis OSS 7.1 engines write), `11` (default: Redis 7.2 and Valkey 7.2-8.x, and every newer server), `12` (Redis 7.4 and later), `80` (Valkey 9). Each value is encoded the way that version's own server writes it; a value the version cannot hold is named in the job's refusals and left out |
| `DB n` / `ALL` | Export one database or every one; only database 0 exists until multiple databases ship |
| `WAIT` | Answer when the job ends, with its status; without it the answer is the job id |

The export runs on the gateway it is sent to, which must hold a replica of
every group (a front end without data refuses it). Each group is read at
its own applied index from that replica, after a read barrier on the groups
this node leads (a follower's replica can trail its leader by its
replication lag). The keys and their immutable entries are taken in one
pass under the group's state machine, so the read costs a pointer per key
and holds the group only for that pass; the values are encoded and written
after it. The file is therefore consistent per group, not across groups
(deviation M3): it says so in the `kythira-consistency` `AUX` field
(`per-group`) and records each group's index in a `kythira-group` field
(`<group>:<index>`), and the job's options say `consistency per-group`.
A single-timestamp export on the snapshot-isolation build is a follow-up.
An interrupted export leaves no destination file and starts over when
resumed. Expired keys are left out.

Exports at each version load in every pinned server that reads it: RDB 10
and 11 in Redis 7.2-8.4 and Valkey 7.2-9.0, RDB 12 in Redis 7.4-8.4, and
RDB 80 in Valkey 9.0 (checked with `golden/rdb/generate_rdb_goldens.py
--load-check`, using `KYTHIRA_RDB_EXPORT_KEEP=DIR` to keep the files that
`redis_gateway_integration_test`'s `rdb_export_round_trip` writes).

**Restoring into ElastiCache or MemoryDB.** Upload the file to S3 in the
cache's region, and give the service read access with a bucket policy
naming its regional service principal. For ElastiCache (`--snapshot-arns`
on `create-replication-group` or `create-cache-cluster`):

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": {"Service": "REGION.elasticache-snapshot.amazonaws.com"},
    "Action": ["s3:GetObject", "s3:ListBucket", "s3:GetBucketAcl"],
    "Resource": ["arn:aws:s3:::BUCKET", "arn:aws:s3:::BUCKET/*"]
  }]
}
```

For MemoryDB (`--snapshot-arns` on `create-cluster`), the same with
`REGION.memorydb-snapshot.amazonaws.com`. MemoryDB clusters have only
database 0. Pick the version the engine reads: `VERSION 10` for the
Redis OSS 7.1 engines (they write RDB 10; reading RDB 11 has not been
checked against them), `11` for the Valkey 7.2-8.x engines (MemoryDB's
Valkey 7.3 writes RDB 11), and `80` or `11` for Valkey 9 (ElastiCache's
Valkey 9.1 writes 80). Restoring into the managed services from Kythira
exports is exercised by the real-cloud bundle (task 10), not by CI.

### Credentials for the other side

`REPLICAOF` and `KYTHIRA.MIGRATE FROM`, `TO` and `VERIFY` log in to the
other server with the same options. `<endpoint>` is `host:port`,
`redis://[user@]host:port` or `rediss://[user@]host:port` (TLS);
`<password>` is one of:

| Option | The password |
|---|---|
| `PASSWORD-FILE file` | The file's contents (a trailing line break dropped), a file in the migration directory (`KYTHIRA_REDIS_MIGRATION_DIR`) |
| `PASSWORD-ENV name` | The gateway's environment variable `name`, which must start with `KYTHIRA_MIGRATE_` (so a command cannot send another of the process's secrets to a server of its choosing) |
| `SECRET name` | A password `KYTHIRA.MIGRATE SECRET SET name password` sealed in the catalog under the cluster's KMS provider (`KYTHIRA_REDIS_MIGRATION_KMS*`, else `KYTHIRA_RAFT_LOG_KMS*`); see `doc/redis-migration.md`, *Before any migration*. `SECRET LIST`, `DEL name` and `ROTATE` manage them |
| `IAM service region name` | An IAM authentication token for an ElastiCache or MemoryDB IAM-enabled user: `service` is `elasticache` (`name` = the replication group), `elasticache-serverless` (the serverless cache) or `memorydb` (the cluster). The token is signed with the gateway's `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and `AWS_SESSION_TOKEN` and made anew for every connection (it lasts 15 minutes). Needs `USER` (the user's id) and `TLS` |
| `PASSWORD secret` | Inline. It shows in no log, audit record or `SLOWLOG`, but it is on the command line of whoever runs it, and the job can only run on the front end that took it |

A password by reference is read when the job starts and each time it
resumes (a rotated secret is picked up), and the job record keeps only
the reference, so any worker can resume the job. A password in a URL
(`redis://user:secret@...`) is refused.

`TLS` verifies the server's certificate against `CACERT` (or the system's
roots) and its name; `INSECURE` skips that, and the worker logs a warning
at every connection that uses it. `CERT` and `KEY` present a client
certificate. Certificate files come from the migration directory too.

Before a copy or a verification starts, the job asks the other side
`INFO server` and `CONFIG GET databases` and records what it found in its
`peer` option: `redis 7.0.15`, `valkey 9.0.0`, `kythira <version>`, with
`(ElastiCache)` or `(MemoryDB)` by the endpoint's AWS name, or `(managed:
CONFIG refused)`. A copy out starts with the `RESTORE` payload version the
peer reads (RDB 9 before Redis 7.0, 10 for 7.0 and 7.1, 11 otherwise) and
still steps down if refused. Every connection a job opens names Kythira
with `CLIENT SETINFO LIB-NAME kythira-migrate` and `LIB-VER`, so the other
side's `CLIENT LIST` shows who is copying (Redis before 7.2 refuses
`SETINFO`; that is ignored).

### Replicating from a Redis primary

`REPLICAOF host port` (or `SLAVEOF`) makes the cluster a replica of a
self-managed Redis or Valkey primary, as `redis-server` does:

    REPLICAOF host port [USER name] [<password>]
              [TLS [INSECURE] [CACERT file] [CERT file KEY file]]
    REPLICAOF NO ONE

Redis reads the primary's credentials from `masteruser`/`masterauth` and
TLS from `tls-replication`; Kythira takes them on the command, the
password preferably by reference (see "Credentials for the other side"
below). The password is never written to the job's record. The managed
services (ElastiCache, MemoryDB) refuse `PSYNC`; use an RDB file or bulk
copy for them.

- The front end runs it as a migration job (`replicate-in`, visible in
  `KYTHIRA.MIGRATE STATUS`): it sends `PING`, `AUTH`, `REPLCONF
  listening-port`, `REPLCONF capa eof capa psync2` and `PSYNC ? -1`, loads
  the snapshot through the RDB importer (both the `$<length>` and the
  disk-less `$EOF:` framings), then applies the command stream as the
  operator who ran `REPLICAOF`. Keys the snapshot does not hold are left
  as they were: run `FLUSHALL` first for an exact copy.
- `SELECT` follows the stream; only database 0 exists, so commands for
  other databases are counted (`commands-other-db`) and left. A
  `MULTI`/`EXEC` block applies as one transaction with transactions on;
  with them off it applies command by command when one group holds every
  key, and a block spanning groups fails the job with `CROSSSLOT` (the
  cluster stays read-only until `REPLICAOF NO ONE`). A command Kythira
  refuses (a sorted set, a stream, a module type) is counted as
  `commands-failed` and named in the job's refusals, as a Redis replica
  logs and skips such errors.
  A command the cluster cannot take yet (it still answers "retry" after
  the worker's eight attempts, as when no group can commit) is not
  skipped: the worker counts it as `commands-deferred`, drops the link
  and resumes from the offset before it, so the primary sends it again.
  A retried command can still commit twice, since a proposal that timed
  out may commit later. From format level 6 (`KYTHIRA.FORMAT UPGRADE 6`,
  a build with scripts) each proposal carries a stream fence: the job,
  the replication id and the command's offset. Each group then applies
  a command once and treats a later copy as done
  (`redis_stream_fence.hpp`). A group below level 6, a group with no
  replica on the worker's node, and a `MULTI` block run with
  transactions on are still unfenced.
- The worker sends `REPLCONF ACK <offset>` every second and answers
  `REPLCONF GETACK`, so the primary's `INFO replication` and `WAIT` see
  Kythira's applied offset. The offset and replication id are recorded in
  the job every second; a lost link is retried with backoff (half a
  second doubling to thirty) and resumes with `PSYNC <replid> <offset+1>`,
  falling back to a full sync when the primary no longer holds that
  offset.
- While the job is active the front end refuses client writes with
  `-READONLY You can't write against a read only replica.` and does not
  sweep expired keys (reads still hide them; the primary's `DEL`s remove
  them). `INFO replication` and `ROLE` report `slave`, the primary, the
  link state, `master_last_io_seconds_ago` and the offset, with
  `kythira_replication_*` fields for the job, its command count and its
  full and partial syncs.
- `REPLICAOF NO ONE` stops the worker after the command it is applying,
  ends the job as `done`, restarts sweeps and makes the cluster writable.
  `REPLICAOF` of another primary does the same first.

Until the catalog group holds migration jobs, the replica state is the
front end's that ran `REPLICAOF`: other front ends stay writable and keep
sweeping, so point clients at that gateway (or keep them away) while
replicating, and a gateway restart needs `REPLICAOF` again. A source Redis
Cluster (one stream per primary) is a follow-up.

### Replicating to a Redis replica

A self-managed Redis or Valkey server can be a replica of the cluster:
point it at a gateway with `REPLICAOF host port`, with `masteruser` and
`masterauth` naming a Kythira user allowed `SYNC`, `PSYNC`, `REPLCONF`
(all `@admin @dangerous`, as in Redis). This is how a cluster is
migrated *out* with no downtime: the replica follows every write until
clients move to it and it runs `REPLICAOF NO ONE`.

- The gateway it connects to must be a front end that holds a replica of
  every group (a data node with every group, as for `KYTHIRA.RDB
  EXPORT`); anywhere else the sync ends with an error naming a key whose
  group has no replica there. The string-only cache store refuses it.
- `PSYNC ? -1` (or `SYNC`, or an unknown history) gets `+FULLRESYNC
  <replid> 0` and an RDB of every group, each read at a known log index:
  a group this node leads first applies every write committed before
  the sync began; a follower's replica is read at its own applied index
  and what it lacks comes in the stream. The file's AUX fields name each
  group's index (`kythira-group <group>:<index>`,
  `kythira-consistency per-group`). Its version is
  `KYTHIRA_REDIS_REPL_RDB_VERSION`: 11 by default, which Redis 7.2 and
  later and every Valkey load; set 10 for Redis 7.0. A value the version
  cannot hold is left out and logged.
- A replica that sent `REPLCONF capa eof` (Redis 6 and later) gets the
  disk-less framing (`$EOF:<mark>`), written as it is produced; the
  stream then starts once the replica acknowledged loading it with its
  first `REPLCONF ACK`, as Redis puts a disk-less replica online. Others
  get `$<length>` and the file is built in memory first.
- The stream is `SELECT 0`, then the effect of each write as an absolute
  command: `SET key value [PXAT ms]` for strings, `DEL`, `HSET`/`HDEL`
  for field writes to a hash, and `RESTORE key 0 <payload> REPLACE
  [ABSTTL]` for any other change to a collection. Expiry, sweeps and
  evictions arrive as the `DEL` or `PXAT` they caused, as a Redis primary
  propagates them. A log entry with several effects (a `MULTI` block, a
  script, a multi-key command) is sent as one `MULTI`/`EXEC`. Order is
  kept per group, so per key, but not across groups, and a transaction
  spanning groups arrives as one block per group (a replica can briefly
  show a cross-group order no Kythira reader could).
- Each group's effects come from a change feed fed by its state machine
  on this node, bounded by `KYTHIRA_REDIS_REPL_BACKLOG_BYTES` (64 MiB)
  per group. The feed exists only while a replica streams from it: with
  none, applying a write costs nothing extra.
- The offset counts the stream's bytes from the full sync. Every 64 KiB
  the gateway records the offset with each group's index; a replica that
  reconnects with `PSYNC <replid> <offset>` gets `+CONTINUE` from the
  newest record at or before its offset when every group and its feed
  are still there, and may first see again effects it already applied
  (each is absolute, so applying it twice changes nothing). Otherwise,
  or once its feed dropped the record's index, it gets a full sync.
  The records are this front end's, in memory: after a gateway restart
  a replica takes a full sync.
- A split, merge or snapshot install of a group ends the streams that
  read it (within a second); the replica reconnects and takes a full
  sync. So does a replica too far behind for the backlog.
- `WAIT numreplicas timeout` counts the replicas that acknowledged every
  write applied on this node when it was called, asking a lagging one
  for an `ACK` (`REPLCONF GETACK *`). The stream sends `PING` after ten
  idle seconds.
- `INFO replication` on that gateway reports `role:master`,
  `connected_slaves`, a `slaveN:ip=…,port=…,state=…,offset=…,lag=…` line
  per replica, `master_replid`, `master_repl_offset` and the backlog
  size; `ROLE` lists the replicas as Redis does.

### Copying keys in from a server

`KYTHIRA.MIGRATE FROM` copies another Redis-protocol server's keys into
the cluster while it keeps serving, for sources that refuse replication
(ElastiCache, MemoryDB, proxies) or when a replica is not wanted:

    KYTHIRA.MIGRATE FROM <endpoint> [USER name] [<password>]
                    [TLS [INSECURE] [CACERT file] [CERT file KEY file]]
                    [DB n] [MATCH pattern] [COUNT n]
                    [RATE keys-per-second] [BYTES bytes-per-second]
                    [ON-CONFLICT replace|skip|fail] [PREFIX old new]
                    [NOTIFY auto|enable|off] [THRESHOLD n] [VERIFY] [WAIT]

It answers the job's id (`copy-in-...`), or with `WAIT` the finished job,
as `KYTHIRA.RDB IMPORT` does; `KYTHIRA.MIGRATE STATUS|PAUSE|RESUME|CANCEL`
work on it. With the password by reference (see "Credentials for the
other side") any worker resumes a paused job; an inline password is held
in the memory of the front end that started it, and only that front end
resumes it.

- **Discovery.** `CLUSTER SLOTS` finds a cluster-mode source's primaries,
  and each is walked in turn; any other answer means one server. A
  cluster-mode source has only database 0, so `DB` with one fails the job.
- **The walk.** Each primary is read with `SCAN` (`MATCH`, `COUNT` keys a
  page, default 1000), and each page's keys with one pipeline of `PTTL`
  and `DUMP`; `-MOVED` and `-ASK` are followed, `-BUSY` and `-LOADING`
  wait and ask again. The payload goes through the value codec and the
  key writer, which installs each value whole, with the time it had left.
  The job records the cursor after every page, so a lost link (retried up
  to ten times with backoff) or a resumed job carries on from the last
  page; a source that has forgotten the cursor starts that primary again.
- **Type by type.** A source that refuses `DUMP` (a renamed command, an
  ACL, a proxy), or a payload version Kythira does not read, is read with
  `TYPE`, `PTTL` and `GET`, `HGETALL`, `SMEMBERS` or `LRANGE` instead
  (`keys-fallback`). Since the key writer installs a value in one write,
  no reader sees a half-built collection, so the temporary name and
  `RENAME` the design describes are not needed. A sorted set, stream or
  module value is refused by name (`refused.unsupported`).
- **The final pass.** Keys written during the walk may be missed or
  stale. When the source publishes keyspace notifications
  (`notify-keyspace-events` holds `K` and `A`, or every class `A` stands
  for), the copier subscribes to `__keyspace@<db>__:*` on every primary
  before the first `SCAN`, then copies the keys that changed again, and
  deletes here the ones gone there, until `THRESHOLD` or fewer remain
  (`keys-recopied`, `keys-deleted`, `catch-up-rounds`,
  `keys-changed-left`). `NOTIFY enable` turns them on with `CONFIG SET`
  for the copy and restores the old setting however the job ends.
  Otherwise (`NOTIFY off`, the setting off under `NOTIFY auto`, or a
  source that refuses `CONFIG`, as ElastiCache and MemoryDB do: set
  `notify-keyspace-events` to `KEA` in the parameter group) it walks the
  source a second time, and the job's `final-pass` option says that writes
  during that pass, and keys deleted since the first, need a cut-over with
  writes stopped. A job that resumed after an interruption takes the
  second pass too, since changes while no worker ran went unseen.
- **Pacing.** `RATE` and `BYTES` bound the keys and payload bytes read a
  second, so a production source is not overloaded.
- **Conflicts and names.** `ON-CONFLICT` and `PREFIX` work as for
  `KYTHIRA.RDB IMPORT`. The final pass deletes only under `ON-CONFLICT
  replace`; with `skip` or `fail` a key gone from the source is kept
  (`keys-gone-kept`), since it may not be one the copy wrote.
- **Counts.** Beside the key writer's counts the job reports `keys-read`,
  `bytes-read`, `pages` and `second-pass-pages`. The keys land in database
  0 whatever `DB` reads.

### Copying keys out to a server

`KYTHIRA.MIGRATE TO` copies the cluster's keys to another Redis-protocol
server, the reverse of `FROM` (a way back out, or a feed for a cache that
stays on Redis):

    KYTHIRA.MIGRATE TO <endpoint> [USER name] [<password>]
                  [TLS [INSECURE] [CACERT file] [CERT file KEY file]]
                  [DB n] [MATCH pattern] [COUNT n]
                  [RATE keys-per-second] [BYTES bytes-per-second]
                  [ON-CONFLICT replace|skip|fail] [PREFIX old new] [VERIFY] [WAIT]

- The job (`copy-out-...`) walks the keyspace with this front end's own
  `SCAN` and reads each key with `DUMP` and `PTTL` as the operator, so the
  operator's ACL limits what leaves. Each page goes to the target in one
  pipeline of `RESTORE key ttl payload [REPLACE]` per primary: a
  cluster-mode target's primaries come from `CLUSTER SLOTS` and each key
  goes to its slot's (`MOVED` and `ASK` are followed); `DB` selects the
  target database of a standalone server.
- The payload goes out in RDB 11 (Redis 7.2 and later, every Valkey). A
  target that says the version is too new gets RDB 10 (Redis 7.0), then 9
  (Redis 6.x), for the rest of the job (`payload-version`).
- A target that refuses `RESTORE` (an ACL without `@dangerous`, a renamed
  command, a proxy) is written type by type: `SET`, `HSET`, `SADD` or
  `RPUSH` under a temporary name (the key with a `.kythira-copy-<tag>`
  suffix; for a cluster-mode target one in the key's slot), `PEXPIRE`,
  then `RENAME` into place, so readers never see a half-built collection
  (`keys-fallback`, option `writes` `by-type`). Hash field expiries are
  not carried that way. A key whose braces leave no same-slot temporary
  name is written in place.
- `ON-CONFLICT replace` sends `REPLACE`; `skip` leaves the target's key
  (`keys-skipped-existing`); `fail` fails the job at the first one.
  A write the target refuses (its ACL, its limits) is named in the job's
  refusals and the copy goes on.
- The cluster publishes no keyspace notifications, so the final pass is
  always a second walk, and `final-pass` says that writes during it, and
  keys deleted here since the first, need a cut-over with writes stopped.
  A resumed job continues from its last page (`RESTORE ... REPLACE` makes
  resending a page harmless); a walk the cluster has forgotten starts
  again (`walks-restarted`).

### Verifying a migration

`KYTHIRA.MIGRATE VERIFY` compares the cluster with another
Redis-protocol server key by key, for a check after a copy, an import or
a replication, and the full check the cut-over runbook needs with writes
stopped:

    KYTHIRA.MIGRATE VERIFY <endpoint> [USER name] [<password>]
                  [TLS [INSECURE] [CACERT file] [CERT file KEY file]]
                  [DB n] [MATCH pattern] [COUNT n]
                  [SAMPLE n | FULL] [TOLERANCE ms] [LIMIT n]
                  [RATE keys-per-second] [WAIT]

- Each key is compared by type, by a SHA-256 digest of its value in
  canonical order (strings as bytes, lists in order, sets sorted, hashes
  sorted by field), and by deadline within `TOLERANCE` milliseconds
  (default 1000: the two sides are read a few milliseconds apart). Hash
  field deadlines are held to the same tolerance when the other side
  answers `DUMP`.
- The other side is the reference. The job (`verify-...`) first walks this
  cluster with `SCAN` and reads each key here (`PTTL`, `DUMP`, as the
  operator) and there (one pipeline of `PTTL`, `TYPE` and `DUMP` per
  primary; `MOVED` and `ASK` followed; a type-specific read where `DUMP`
  is refused). Then it walks the other side (each primary of a
  cluster-mode server) and looks for its keys here.
- Counts: `keys-checked`, `keys-missing` (there, not here), `keys-extra`
  (here, not there), `keys-differing`, and `diff.missing`, `diff.extra`,
  `diff.type`, `diff.value`, `diff.ttl`. The first `LIMIT` differences
  (default 100) are named in the job's `refusals` as `<kind> <key>
  <detail>`, for example `type k:4 here string, there list`. A key of a
  type Kythira does not hold (a sorted set, a stream) is `missing` with
  that type in the detail. The job ends `done` whether or not the sides
  agree; they agree when the three key counts are 0.
- `KYTHIRA.MIGRATE FROM ... VERIFY` and `TO ... VERIFY` start a full
  verification against the same endpoint, database and `MATCH` when the
  copy is done, with the copy's credentials; the copy's `verify-job`
  option names it (with `WAIT`, the answer carries it). `VERIFY` cannot
  follow `PREFIX`: the names differ by design.
- `SAMPLE n` checks about `n` keys on each side, each walked key picked
  with probability `n` / `DBSIZE` of its side, instead of every key.
- Under writes, keys that change between the two reads are reported too.
  A resumed job goes on from its last page and may count that page twice.

### The stand-alone tool

`kythira-redis-migrate` runs the bulk-copy and RDB-file paths outside any
Kythira cluster (for example Redis to Redis, or a backup into a new
ElastiCache cluster before Kythira exists), speaking only RESP to both
sides. It is built next to `redis_gateway_node` and needs no Raft stack.

    kythira-redis-migrate copy FROM <endpoint> [endpoint options]
                               TO <endpoint> [endpoint options]
                               [DB n] [MATCH pattern] [COUNT n] [RATE keys/s]
                               [ON-CONFLICT replace|skip] [CHECKPOINT file]
    kythira-redis-migrate import <file.rdb> TO <endpoint> [endpoint options]
                               [DB n] [RATE keys/s] [ON-CONFLICT replace|skip]
                               [CHECKPOINT file]
    kythira-redis-migrate export <file.rdb> FROM <endpoint> [endpoint options]
                               [DB n|ALL] [MATCH pattern] [COUNT n] [RATE keys/s]
                               [VERSION 10|11|12|80] [CHECKPOINT file]
    kythira-redis-migrate verify FROM <endpoint> [endpoint options]
                               TO <endpoint> [endpoint options]
                               [DB n] [MATCH pattern] [COUNT n] [RATE keys/s]
                               [SAMPLE n|FULL] [TOLERANCE ms] [LIMIT n]

- Endpoints and their options are those of `KYTHIRA.MIGRATE`
  (`USER`, `PASSWORD-FILE`, `PASSWORD-ENV KYTHIRA_MIGRATE_<NAME>`, `IAM`,
  `TLS`, `INSECURE`, `CACERT`, `CERT`, `KEY`, and `redis://` or
  `rediss://` URLs). `PASSWORD` is refused, because a secret on a command
  line shows in the process list. A password file is named relative to
  where the tool runs, and is read again on every connection.
- Either side may be a standalone server or a Redis Cluster. A cluster
  source is scanned primary by primary. Writes to a cluster target go to
  the primary of each key's slot, following `MOVED` (it asks the node that
  answered for the new slot map) and `ASK`.
- Keys move as `DUMP` payloads written with `RESTORE` (`REPLACE`, or
  without it for `ON-CONFLICT skip`, which counts an existing key as
  skipped). A copy sends deadlines relative to the source's `PTTL`, so
  the clocks need not agree. An import sends them absolute (`ABSTTL`) and
  skips keys whose deadline has passed.
- A target too old for the payload's RDB version, and a source that
  refuses `DUMP`, get strings, lists, sets and hashes type by type. The
  value is built under a temporary name in the key's slot and renamed
  into place. Other types are refused by name.
- Function libraries travel too. A copy reads them with `FUNCTION DUMP`
  and writes them to every target primary with `FUNCTION RESTORE ...
  REPLACE`; a primary that refuses the payload (Kythira's `FUNCTION
  DUMP` format is its own, so between Kythira and Redis or Valkey it is
  always refused) gets each library's code from `FUNCTION LIST WITHCODE`
  with `FUNCTION LOAD REPLACE` instead. An import loads the file's with
  `FUNCTION LOAD REPLACE`. A side without functions (Redis before 7.0)
  counts them as `functions-refused` and the keys still move.
- `export` writes every database of the source (`DB ALL`, the default; a
  cluster holds only database 0) and its function libraries into an RDB
  file of `VERSION` (11 by default; 10 for Redis 7.0 and ElastiCache's and
  MemoryDB's Redis OSS 7.1, 12 for Redis 7.4 and later, 80 for Valkey 9).
  A `DUMP` payload whose type the version holds is written as it came;
  others are decoded and re-encoded, and a value the version cannot hold
  is refused by name. The file is written as `<file>.partial` and renamed
  at the end, so a stopped export leaves nothing and starts over.
- `verify` compares the target (`TO`) with the source (`FROM`, the
  reference) as `KYTHIRA.MIGRATE VERIFY` does: type, a digest of the value
  in canonical order, and the deadline within `TOLERANCE` milliseconds
  (default 1000). It walks the target and reads each key on both sides,
  then walks the source for keys the target lacks. Differences are
  `missing` (only the source holds the key), `extra`, `type`, `value` and
  `ttl`; `LIMIT` (default 100) caps the names listed, not the counts.
  `SAMPLE n` checks about `n` keys a side. It keeps no checkpoint. Run it
  with writes stopped on both sides for an exact answer.
- `CHECKPOINT file` keeps each source primary's `SCAN` cursor (copy), or
  the keys of the file handled (import), and the counts. It is written
  through a rename at most once a second and at the end. Stop the tool
  (`SIGINT` or `SIGTERM`) and run the same command with the same file to
  resume. A file written for another job is refused.
- The counts go to standard output as `name value` lines, followed by the
  first 100 refused keys (`refused key reason detail`) and a
  verification's differences (`difference key kind detail`). Progress
  lines go to standard error. The exit status is 0 when the job is done,
  4 when it is done but keys were refused or a verification found
  differences, 3 when it was stopped, 2 for a usage error, and 1 for a
  failure.

## Iterating the keyspace

`SCAN`, `HSCAN`, `SSCAN`, `KEYS` and `RANDOMKEY` behave as in Redis 7 with
the in-memory and engine stores (`SCAN`, `KEYS` and `RANDOMKEY` also with
the disk-backed cache, where every key is a string). `SCAN` takes `MATCH`,
`COUNT` and `TYPE`; `HSCAN` and `SSCAN` take `MATCH` and `COUNT`.

- A cursor is a 64-bit number naming the node that issued it and a walk
  that node holds. The walk's position is a key, not a hash slot, so it
  survives splits, merges and leader changes: a full iteration returns
  every key that existed for its whole duration exactly once, and never a
  key twice. That is stronger than Redis, which may repeat a key.
- A cursor works on any node of the cluster: the node that receives it
  sends the call to the node that issued it, one hop. A cursor is good
  only for the user who started the walk.
- A cursor that has finished, or that its node has forgotten (idle past
  `KYTHIRA_REDIS_CURSOR_IDLE_MS`, past `KYTHIRA_REDIS_MAX_CURSORS`, or
  because the node restarted), answers `-ERR invalid cursor`. Start again
  from `0`. Redis would carry on silently from wherever the number points.
- Keys come back in byte order. `MATCH` with a literal prefix (`a/b*`)
  reads only the keys starting with that prefix; any other pattern reads
  every key and filters. `COUNT` is how many live keys a call examines, so
  a call may return fewer keys than `COUNT`, or none, before the end.
  `TYPE` with an unknown type name returns nothing, as Redis 7.2 does.
- A user sees only the keys their ACL scopes let them read. A `MATCH`
  outside all of them returns cursor `0` and no keys at once.
- `HSCAN` and `SSCAN` return a hash or set small enough for Redis's
  compact encodings whole, with cursor `0`, as Redis does. A larger one is
  walked in field or member order.
- `KEYS` is in the `dangerous` category, so only admins may run it. It
  returns every matching key the user may read, or, past
  `KYTHIRA_REDIS_KEYS_LIMIT` keys, `-ERR KEYS would return more than N
  keys` rather than a partial answer.
- `RANDOMKEY` picks a shard with probability proportional to its key
  count, then a key at a random position in it; the walk to that position
  reads up to the shard's keys.
- Expired keys are never returned. Iteration reads at the connection's
  consistency (`KYTHIRA_REDIS_READ_CONSISTENCY`), each page from one shard
  at the time it is read, not as one snapshot.

## Admin tools and introspection

Operators get commands to delete by prefix, see where the space goes, and
watch the gateway, without a client walking the keyspace.

- `KYTHIRA.DELPREFIX prefix` deletes every key starting with `prefix` and
  replies with how many it deleted. It is admin only (`dangerous`). Each
  shard deletes its part through its log in entries of at most
  `KYTHIRA_REDIS_RANGE_DELETE_KEYS` keys, so one call never makes one huge
  entry. Each entry is atomic within its shard; the call as a whole is
  not atomic across shards or entries, and a key written under the prefix
  while it runs may survive. A key held by a running transaction makes the
  entry refuse it; the gateway resolves the lock and retries, as for any
  write. Expired keys not yet swept count as deleted. An empty prefix is
  refused: that is `FLUSHALL`.
- `FLUSHDB` and `FLUSHALL` (with `ASYNC` or `SYNC`, both handled the same
  way) delete every key the same way, but only when
  `KYTHIRA_REDIS_ALLOW_FLUSH` is on; off, they answer
  `-ERR FLUSHDB is disabled on this cluster (KYTHIRA_REDIS_ALLOW_FLUSH)`.
  Every call, deletes and refusals alike, writes an audit line with the
  prefix and the count.
- `KYTHIRA.USAGE [prefix] [DEPTH n] [DELIM d]` (admin only) groups keys by
  their first `n` delimiter-ended segments (default depth 1, delimiter
  `:`) and replies with one `[bucket, keys, bytes]` row per group, largest
  first. A key with fewer segments is its own bucket. Past 1000 buckets
  the rest are summed into one last row whose bucket is nil. Bytes are
  counted as `MEMORY USAGE` counts them. The walk reads each shard at the
  connection's consistency.
- `MEMORY USAGE key [SAMPLES n]` replies with the key's bytes plus its
  value's bytes plus 16 (the same per-element overhead collections are
  limited by), or nil for a missing key. `SAMPLES` is accepted and
  ignored; the count is exact. `MEMORY STATS` answers Redis 7.4's fields
  for this node: its groups' keys and value bytes, glibc's allocator
  numbers (`mallinfo2`) and the resident set, and zero for what has no
  meaning here (replication backlog, AOF buffer, cluster links).
  `MEMORY DOCTOR` gives Redis's "empty" verdict under 5 MB of data and
  its "no issue" one above; `MALLOC-STATS` answers, as Redis on libc
  malloc does, that the allocator has no statistics; `PURGE` returns freed
  memory to the system (`malloc_trim`).
- `CONFIG GET|SET|RESETSTAT|REWRITE|HELP` (admin) know Redis 7.4's 188
  parameters, with their aliases, types, bounds and defaults
  (`services/redis/tools/redis_config_params.yaml`, whose `class` column
  says what each does here). `CONFIG SET` checks every value as Redis does,
  with Redis's errors, and sets nothing when one fails; it stores the
  values in the catalog group (format level 4), in the text `CONFIG GET`
  prints (`1mb` is stored and reported as `1048576`), and replies once every
  node has them, so each parameter has one value for the whole cluster.
  `CONFIG GET` takes exact names (hidden parameters included, answered under
  the name asked) and glob patterns. Each parameter is one of:
  - **mapped**: reports this node's Kythira setting until a `SET` stores
    one. `maxclients` (`KYTHIRA_REDIS_MAX_CLIENTS`) and `timeout`
    (`KYTHIRA_REDIS_IDLE_TIMEOUT_MS`, in seconds) can be set and take effect
    on every gateway at once. `port`, `bind`, `tls-port`, `tls-cert-file`,
    `tls-key-file`, `tls-ca-cert-file`, `tls-auth-clients`,
    `proto-max-bulk-len` and `repl-backlog-size` are the node's own start-up
    settings and answer `can't set immutable config`; `databases` is `16`
    where `SELECT` takes databases 1-15 (*Databases*), else `1`, and
    `cluster-enabled` follows `KYTHIRA_REDIS_CLUSTER_MODE`.
  - **emulated**: stored and honoured. `notify-keyspace-events`
    (*Keyspace notifications*), `slowlog-log-slower-than` and
    `slowlog-max-len` (the slow log; defaults from
    `KYTHIRA_REDIS_SLOWLOG_*`), and `latency-monitor-threshold` take effect
    at once. `maxmemory`, `maxmemory-policy`, `maxmemory-samples`,
    `lfu-log-factor` and `lfu-decay-time` drive eviction (*Memory
    policies*).
  - **inert**: everything else (`save`, `appendonly`, `appendfsync`,
    `hz`, the listpack sizes, ...): accepted, stored and reported, with no
    effect. Kythira keeps data in Raft logs and snapshots, not in
    `dump.rdb` or an AOF file.
  Protected parameters (`dir`, `dbfilename`, ...) answer `can't set
  protected config`, as on a Redis whose `enable-protected-configs` is
  `no`; `requirepass`, `masterauth` and `masteruser` are refused (users and
  passwords are `ACL SETUSER`'s). `CONFIG RESETSTAT` clears this node's
  `INFO` counters, command statistics, error statistics and latency
  histograms. `CONFIG REWRITE` answers `OK`: a `SET` is already durable in
  the catalog.
- `CLIENT` answers every Redis 7.4 subcommand as Redis parses and answers
  it. `CLIENT LIST` (with `TYPE` or `ID`) and `CLIENT KILL` (the old
  `ip:port` form and the `ID`, `ADDR`, `LADDR`, `TYPE`, `USER`, `SKIPME`
  and `MAXAGE` filters) span every gateway of the cluster: the gateway
  asks each other gateway it knows with the internal `KYTHIRA.CLIENTS`,
  and one that does not answer within half a second is left out. Client
  ids are unique across the cluster (their low 12 bits name the node),
  so `CLIENT KILL ID` closes one connection wherever it is. A client line
  has Redis's fields in Redis's order; the buffer and memory fields
  (`qbuf`, `omem`, `tot-mem`, ...) describe Redis's own buffers and are
  0. `CLIENT INFO` describes the connection itself. `CLIENT UNBLOCK`
  answers a client parked on this gateway (`ERROR` answers `-UNBLOCKED`),
  `CLIENT REPLY ON|OFF|SKIP` drops replies as Redis does, and `NO-EVICT`
  and `NO-TOUCH` are kept and shown in the flags (no connection is
  evicted here; `NO-TOUCH` leaves the LRU alone with the memory
  policies). `CLIENT PAUSE` is cluster-wide (*Copying keys in from a
  server*). `TRACKING`, `CACHING`, `GETREDIR` and `TRACKINGINFO` are
  client-side caching's (*Client-side caching*).
- `SHUTDOWN [NOSAVE|SAVE] [NOW] [FORCE]` (admin) stops the node that
  received it as its stop signal does: it drains its connections, then
  stops, and the connection closes without a reply, as Redis's does.
  Every write is in the Raft log before its reply, so `SAVE` and `NOSAVE`
  change nothing and `SHUTDOWN ABORT` always answers that no shutdown is
  in progress. Inside a node that hosts the Redis module, the host process
  owns the stop and `SHUTDOWN` answers an error.
- `FAILOVER [TO host port [FORCE]] [TIMEOUT ms]` (admin) hands the
  leadership of every group the node leads to another voter, spread over
  the voters, or to the voter at `TO`'s gateway address where it holds
  the group, and answers `+OK` once all have moved (within `TIMEOUT`, 5
  seconds by default), or an error naming how many moved. Redis's
  parsing and errors apply; there is nothing to `ABORT`.
- `DEBUG` (admin) is off unless `KYTHIRA_REDIS_ENABLE_DEBUG` is on (D19).
  `SLEEP` (this connection only; Redis stops the whole server),
  `OBJECT` (Redis's line; the address is 0 and `serializedlength` is the
  uncompressed RDB length, so it differs from Redis for long
  compressible strings), `PROTOCOL`, `ERROR`, `LOG` and `HELP` answer as
  Redis 7.4 does; `SET-ACTIVE-EXPIRE`, `QUICKLIST-PACKED-THRESHOLD` and
  the other tuning subcommands answer `OK` and change nothing; those that
  crash, reload or diverge a node on purpose (`SEGFAULT`, `RELOAD`,
  `CHANGE-REPL-ID`, `REPLICATE`, `POPULATE`, ...) and those that describe
  Redis's own memory layout (`DIGEST`, `SDSLEN`, `LISTPACK`, ...) are
  refused.
- `MONITOR` (admin role) streams a line for every command any gateway
  in the cluster runs, in Redis 7.4's form (`+<time> [0 <client
  address>] "arg" ...`, with Redis's escaping). As in Redis, `AUTH`'s
  and `HELLO AUTH`'s credentials print as `(redacted)`, commands and
  subcommands flagged admin (`CONFIG`, `ACL SETUSER`, `CLIENT KILL`, ...)
  and commands refused before running are not shown, `MULTI`'s commands
  are shown when `EXEC` runs them, and the monitoring connection may no
  longer read or write keys, publish or run scripts until `RESET`. A
  monitor sees its own gateway's commands at once; every tenth of a
  second its gateway collects the other gateways' lines (internal
  `KYTHIRA.CLIENTS MONITOR`), each of which keeps up to 16 MiB of lines
  for a monitoring gateway that collected within the last 5 seconds,
  dropping the oldest past that. Lines from different gateways are in
  time order within one collection, not across collections, and lines
  for the commands a script calls are not streamed: scripts run where
  the data is, not at a gateway.
- `TIME` is this node's clock. `LOLWUT` draws Redis 5's and 6's pictures
  for `VERSION 5` and `VERSION 6` (the same drawing code, ported) and
  otherwise prints the version line; the version it names is the
  compatibility level. Scripts refuse `TIME`, as any command whose answer
  differs between replicas.
- `WAITAOF numlocal numreplicas timeout` answers at once with `1` and the
  number of followers any acknowledged write is already on: half the
  voters of the smallest group, rounded down. Kythira's Raft log is always
  on and a write is fsynced on a quorum before its reply (D18), so there is
  nothing to wait for; it never waits for more than that guarantee.
- `LATENCY LATEST`, `HISTORY`, `GRAPH`, `DOCTOR`, `RESET`, `HISTOGRAM` and
  `HELP` (admin, as in Redis) report this node's commands at least
  `latency-monitor-threshold` milliseconds long (0, the default, records
  none), as event `command`, or `fast-command` for commands Redis flags
  fast. Each event keeps 160 one-second slots, as Redis's do; the graph and
  the doctor's report are Redis's own. Redis's fork, AOF and eviction
  events do not exist here. `HISTOGRAM` gives each command's calls by
  power-of-two microsecond bucket, cumulative, as Redis's does.
- `DBSIZE` counts every live key across the cluster exactly, by walking
  the shards; it is not an estimate.
- `INFO [section ...]` offers every section Redis 7.4 has: `server`,
  `clients`, `memory`, `persistence`, `stats`, `replication`, `cpu`,
  `modules`, `commandstats`, `errorstats`, `latencystats`, `cluster` and
  `keyspace`, plus `default`, `all` and `everything`. Each carries every
  field Redis's does, in Redis's order after Kythira's own: Kythira's value
  where it has one (process id, port, clock, CPU time, allocator and
  resident memory, the start time as `rdb_last_save_time`), and Redis's
  value on an idle server with nothing configured where the field has no
  meaning here (`aof_enabled:0`, no background save); `maxmemory`,
  `maxmemory_human` and `maxmemory_policy` are the configured ones. `latencystats` gives each command's p50, p99 and p99.9
  as the bound of the histogram bucket that reaches it. `server` carries `arch_bits` and `cluster` carries
  `cluster_enabled` (1 only in the Cluster compatibility mode), because
  client libraries and their test suites read both without checking.
  `keyspace` shows the cluster-wide `db0:keys=N,expires=M`
  and this node's own counts as `local_*` lines. When a shard cannot be
  paged (no leader, or a peer too old to page during a rolling upgrade),
  `db0` falls back to this node's own counts and `kythira_keyspace_scope`
  says `local` instead of `cluster`; INFO itself never fails for it.
  `commandstats` counts
  calls, time, rejected calls (not authenticated, not permitted, wrong
  arity, unknown, `EXECABORT`) and failed calls per command on this node.
  `errorstats` counts replies by error code, at most 128 codes.
- `SLOWLOG GET [n]`, `LEN`, `RESET` and `HELP` (admin only) show this
  node's commands slower than `KYTHIRA_REDIS_SLOWLOG_SLOWER_THAN_US`.
  An entry keeps the command name, a subcommand (`CONFIG SET`) and the
  keys; every other argument is replaced with `(redacted)`, so values and
  secrets never reach the log. At most 32 arguments of 128 bytes each are
  kept. `AUTH`, `HELLO` and the commands Redis flags `skip_slowlog`
  (`EXEC`) are never logged; `SLOWLOG` itself is, as in Redis.

## Transactions

A daemon built with `CONFIG_REDIS_GATEWAY_TRANSACTIONS=y` and run with
`KYTHIRA_REDIS_TRANSACTIONS=on` turns the multi-key commands into
transactions across shards (`.kiro/specs/multi-raft-transactions/`, task 9).
The build option wraps the key/value state machine in
`transactional_state_machine`, which changes its snapshot format, so every
node of a cluster must be built the same way. The in-memory store and the
engine store are wrapped (with the engine, locks and records live in the
database too): transactions need `KYTHIRA_CACHE_PERSISTENCE=memory` or
`engine`, and a node with file persistence refuses
`KYTHIRA_REDIS_TRANSACTIONS=on` at startup.
With the option off, or
transactions off, nothing below exists: those commands answer `unknown
command`, and `DEL` takes one key, as before.

| Command | What it does |
|---|---|
| `MSET k v [k v ...]` | Every pair, all or none. Under `KYTHIRA_REDIS_IMMUTABLE_VALUES` a key that already holds the same bytes is left out, and one holding other bytes refuses the whole command |
| `MGET k [k ...]` | Each key's committed value at the connection's isolation, or a null |
| `DEL k [k ...]` | Deletes, in one transaction, every key that was present; replies with how many. `DEL` with one key is the plain single-key command |
| `MULTI` ... `EXEC` | Queues every string, keyspace, hash, set and list command that names its keys (not `SCAN`, `KEYS`, `RANDOMKEY`, server, connection or `KYTHIRA.*` commands), plus `PING`, `ECHO` and the server commands that read only the node's own state (`INFO`, `TIME`, `COMMAND`, `LOLWUT`, `CONFIG GET`), then runs them as one transaction. Each runs at `EXEC` and sees the transaction's own earlier writes. A command's runtime error (`WRONGTYPE`, a value conflict, a bad option) is its element of the reply and writes nothing, as in Redis. If the commit does not commit, `EXEC` answers with that error and nothing applied. A command refused while queuing (one `EXEC` cannot run, the wrong number of arguments, not permitted) makes `EXEC` answer `EXECABORT`, as in Redis |
| `DISCARD` | Drops the queue |
| `KYTHIRA.ISOLATION [level]` | Shows or sets this connection's isolation |
| `WATCH k [k ...]`, `UNWATCH` | Snapshot build only (refused on the tier-1 build). The next `EXEC` commits only if no watched key changed since the first `WATCH`; otherwise it answers a null array and applies nothing. `EXEC`, `DISCARD` and `UNWATCH` clear the watch. See below |

Replies that are not Redis's own:

- `-ERR transaction aborted: <why>; nothing applied, retry`: the transaction
  met another one's lock (after `KYTHIRA_REDIS_TXN_MAX_RETRIES` automatic
  retries), or its own locks expired first. Safe to retry.
- `-ERR transaction <id> outcome unknown; it may have applied (...)`: the
  commit point was proposed and its result was lost, for example to a leader
  change. Read the keys before retrying a non-idempotent write.
- `-ERR key is locked by transaction <id>, retry` on a plain `SET`, `SETEX`
  or `DEL`: another transaction holds the key. The gateway first asks that
  transaction's primary shard to finish it, which aborts it if its lock TTL
  has passed, and tries once more; this is the answer when the lock is still
  live.

The coordinator runs on whichever gateway the client is connected to. Its
messages to each shard go to the local replica when it leads, and otherwise
over the forward link to the leader's gateway as an internal `KYTHIRA.TXN`
command. A gateway accepts `KYTHIRA.TXN` only on a connection authenticated
as `KYTHIRA_REDIS_INTERNAL_USER` and never forwards it again, so transactions
need forwarding configured the same way plain forwarding does (an internal
secret, and TLS or the plaintext opt-in). The host's background resolver uses
the same link to finish transactions whose coordinator died.

`MGET` and multi-key `DEL` read their keys in batches at the tier-1
isolation levels: the keys whose shard this gateway leads are read in place,
and the rest go to each shard leader's gateway as one `KYTHIRA.TXN READMANY`
(up to 256 keys a call), so an `MGET` costs one round trip per shard instead
of one per key. Under `read_committed_wait` a key another transaction holds
is then waited for on its own, as before. A peer that does not answer the
batch (it no longer leads the shard, or it is a gateway from before
`READMANY` during a rolling upgrade) costs one wasted round trip, and the
keys are read one by one. Snapshot-isolation reads (`READAT`) are still one
per key.

### Typed values in transactions

Inside `EXEC`, and for a multi-key write whose keys are in several shards,
the gateway evaluates each command itself, with the same code a shard runs
when it applies a log entry, against the transaction's view of each key:
the value the transaction read, with its own earlier writes on top. Each
reply is therefore known before the commit, and the commit writes, for
every key the transaction changed, the resulting value: a delete, a string
(with its deadline) as before, or a hash, set or list as one internal
`KYTHIRA.INSTALL` record that replaces the key's value whole. No shard
evaluates anything again at the commit, so what was replied is what is
installed. A client cannot send `KYTHIRA.INSTALL`.

- A string-only transaction commits the same records it always did, so it
  works before the format gate; a transaction that leaves a hash, set or
  list in a shard needs that shard past level 3, like the command that
  made it.
- The commit carries each changed collection whole, so a transaction's
  collections are bounded by the transaction layer's command size. Plain
  single-shard writes keep sharing chunks between versions.
- Transactional reads (`KYTHIRA.TXN READ` and `READAT`) carry each key's
  type, deadline and, for a collection, its elements after the fields they
  always had. A gateway from before this ignores them and sees a
  collection as present, so a rolling upgrade finishes before typed
  commands are used in transactions.
- `WATCH` covers every type: a typed write makes a new version of the key
  like any other write.

### Snapshot isolation

A daemon built with `CONFIG_REDIS_GATEWAY_SNAPSHOT_ISOLATION=y` as well
keeps every value multi-versioned (`redis_kv_mvcc_state_machine` under
`mvcc::on`, tasks 11 to 14) and runs a timestamp oracle group on every node
beside the shards. `KYTHIRA_REDIS_TXN_ISOLATION=snapshot` and
`KYTHIRA.ISOLATION snapshot` are then accepted, and an `MGET` (or the reads
of a `MULTI`) under `snapshot` reads every key at one start timestamp, so
the transfer above can never show up half done.

What changes with the build:

- **Every write takes two Raft rounds and a timestamp.** A plain `SET`,
  `SETEX` or `DEL` is a prepare, an oracle timestamp, and a commit, as is a
  single-shard transaction. A node that does not lead the oracle group asks
  its leader's gateway for timestamps over `KYTHIRA.TXN TS`.
- **Snapshot reads go to each shard's leader** after a read-index round, over
  `KYTHIRA.TXN READAT` when this node does not lead it. A key held by a
  transaction that started at or below the read's timestamp waits for that
  transaction (or resolves it once its lock TTL has passed); one that started
  later is invisible to the read.
- **Old versions are collected.** Each shard keeps versions newer than its
  safe point, an oracle timestamp at least ten minutes old. A snapshot older
  than that fails with `snapshot ... is older than the safe point`; retry it.
  A shard whose old versions hold more than
  `KYTHIRA_REDIS_TXN_VERSION_BUDGET_BYTES` (256 MiB by default) is collected
  early, to an oracle timestamp one minute old, never past the start of a
  transaction holding a key on the shard. A `WATCH` left open longer than
  that may then fail its `EXEC`. The leader reports the bytes as the
  `kythira.multiraft.txn.gc.version_bytes` gauge, and an early collection is
  `kythira.multiraft.txn.gc.versions` with `trigger=pressure`. Only
  transactions read old versions: the change feed, replicas, `SCAN` and
  `KYTHIRA.RDB EXPORT` read each key's newest value.
- **The snapshot format changes again**, so every node of a cluster must be
  built the same way, and a tier-1 cluster cannot be upgraded to this build
  in place.
- **Write-write conflicts are first committer wins**: a transaction that
  writes a key someone else committed after it started aborts with a write
  conflict, and is not retried automatically, since a retry would be a lost
  update.
- **`serializable` is offered too** (task 16). Every key a transaction reads
  is validated when it commits: if a version of it committed after the start
  timestamp, or another transaction holds it, the commit aborts with
  `a key it read changed after it started` and applies nothing. Validated
  keys stay read-locked until the commit finishes, so a writer meeting one
  waits or retries as it would for a write lock. A read-only transaction (an
  `MGET`) commits without any of this.
- **`WATCH`** takes an oracle timestamp at the first `WATCH`, and the next
  `EXEC` runs as a `serializable` transaction started there, with every
  watched key validated. Unlike Redis, a key changed between two `WATCH`
  commands also aborts the `EXEC` (they share the first timestamp), and the
  reads queued in the `MULTI` see the data as of the `WATCH`, not as of the
  `EXEC`. An `EXEC` with no writes, or none at all, still answers a null
  array if a watched key changed, as in Redis: each shard checks its
  watched keys as a prepare would and is released at once, so it costs two
  log entries per shard watched. Unchanged, its reads are one consistent
  snapshot taken at the `WATCH`.

### Isolation levels

Each level, and the anomaly it still allows. Every example uses a transfer
that `MSET`s `a/alice` from 100 to 90 and `z/bob` from 0 to 10; the two keys
are on different shards.

| Level | Built | A read sees | Still allowed |
|---|---|---|---|
| `read_committed` (default) | always | The last committed value. A key locked by an in-flight transaction reads as its value before that transaction | **Read skew.** The transfer commits at the instant its record on `a/alice`'s shard commits; `z/bob` is rolled forward a moment later. An `MGET a/alice z/bob` in between returns `90` and `0`: the money is briefly nowhere. Also non-repeatable reads, lost updates (two read-modify-write clients) and write skew |
| `read_committed_wait` | always | As above, but a read of a key another transaction holds waits until that transaction finishes (or resolves it once its TTL has passed), up to the command timeout | **Read skew** across reads that straddle a commit: the `MGET` above can no longer see `0` for `z/bob` once `a/alice` has committed, but if it reads `a/alice` before the transfer prepares and `z/bob` after it commits, it returns `100` and `10`. Also non-repeatable reads, lost updates and write skew |
| `snapshot` | `CONFIG_REDIS_GATEWAY_SNAPSHOT_ISOLATION=y` | Every read at one start timestamp | **Write skew.** Two transactions that each read both keys and write a different one both commit. Lost updates are not allowed: first committer wins |
| `serializable` | `CONFIG_REDIS_GATEWAY_SNAPSHOT_ISOLATION=y` | As `snapshot`, with reads validated at commit | Nothing |

Asking for a level the build does not offer is an error, at startup for
`KYTHIRA_REDIS_TXN_ISOLATION` and from `KYTHIRA.ISOLATION` for a connection.
It is never silently downgraded.

## Scripts

A daemon built with `CONFIG_REDIS_GATEWAY_SCRIPTING=y` (the default) and
the `lua51` port accepts `EVAL`, `EVALSHA`, `EVAL_RO`, `EVALSHA_RO` and
`SCRIPT LOAD|EXISTS|FLUSH|KILL|HELP`. A build without either answers them
as unknown, and the disk-backed cache (`KYTHIRA_CACHE_PERSISTENCE=file`)
refuses every script, since it holds only strings. Scripts run in a Lua
5.1 sandbox with Redis's library set
(`redis.*`, `cjson`, `cmsgpack`, `bit`, `struct`); `os`, `io`, `require`
and the rest of the host are absent.

Where a script runs:

- **A script that may write, with every key in one group.** The script
  is logged as one `script` record
  that carries the body itself (never only its SHA, so no replica needs a
  script cache), its keys and arguments, the time and a random seed, and
  the limits, and every replica runs it inside `apply()`. It is atomic and
  replicas cannot diverge. Logging one needs format level 5 (`KYTHIRA.FORMAT
  UPGRADE 5`); before that the answer is `-ERR this cluster has not enabled
  scripts yet (KYTHIRA.FORMAT UPGRADE 5)`.
- **A script with keys in several groups** needs transactions
  (`KYTHIRA_REDIS_TRANSACTIONS=on`); without them it answers `CROSSSLOT`.
  It runs **once**, on the front end the client is connected to, inside a
  multi-Raft transaction: each key it reads is read through the
  transaction, its writes stay buffered, and at the end they commit as one
  transaction. The reply is sent only after the commit, so a client never
  sees a write that then aborts. On a build with snapshot isolation the
  transaction is `serializable` whatever the connection's level: if
  another writer changed a key the script read before it commits, the
  commit aborts and the script runs again from the start, up to
  `KYTHIRA_REDIS_TXN_MAX_RETRIES` times, then answers the
  transaction-aborted error. On a build without it the script runs at the
  connection's isolation, as `EXEC` does, so two scripts that
  read-modify-write the same key can lose an update there. Such a script
  need not be deterministic: it runs once, with `os.clock` and the
  wall-clock limit of any front-end script.
- **A read-only script** (`EVAL_RO`, `EVALSHA_RO`, or the `no-writes`
  shebang flag) with its keys in one group runs on the front end and reads each key from the group's
  current state as it calls it. Unlike Redis, two reads in one read-only
  script are not one snapshot when another client writes between them.
- **A script without keys** runs on the front end and may not touch data.
- **Inside `MULTI`** a script queues like any command and runs against the
  transaction's view at `EXEC`.

What differs from standalone Redis:

- **Declared keys only.** A `redis.call` on a key not in `KEYS` fails with
  `ERR Script attempted to access a non local key in a cluster node script`
  even when that key lives in the same group, as in Redis Cluster.
- **Random commands are refused.** `SPOP`, `SRANDMEMBER` and `HRANDFIELD`
  would differ between replicas; so are the scans (`HSCAN`, `SSCAN`),
  `MEMORY`, admin and fan-out commands, and every command Redis marks
  `noscript`. Blocking commands run once and never wait.
- **Errors keep writes; limits do not.** A script that raises an error
  keeps the writes it made before it, as Redis does. One stopped by its
  instruction budget (500 million instructions) or memory cap (64 MiB)
  keeps none, since every replica stops it at the same instruction. On the
  front end a script also has a 5 second wall-clock limit, and `SCRIPT
  KILL` stops every script running on that front end (read-only, keyless,
  inside `MULTI` or cross-shard). Each buffers its writes, so a killed
  script leaves none and Redis's `UNKILLABLE` never applies. A logged
  script has no wall-clock limit, because replicas must agree, and `SCRIPT
  KILL` cannot stop it; with nothing running on the front end it answers
  `NOTBUSY`.
- **The `EVALSHA` cache is per front end.** `SCRIPT LOAD` on one node does
  not load the script on another, so a client that may reach several nodes
  falls back to `EVAL` on `NOSCRIPT`, which every Redis client library does.
- **Shebang flags.** `no-writes`, `allow-oom`, `allow-stale` and
  `allow-cross-slot-keys` are accepted (keys in several groups take the
  cross-shard path with or without it); `no-cluster` is refused.

`INFO` reports `number_of_cached_scripts` and `used_memory_scripts_eval`,
and counters `kythira_scripts_logged`, `kythira_scripts_local`,
`kythira_scripts_cross_shard`, `kythira_script_retries` (cross-shard re-runs
after a conflict), `kythira_scripts_killed`,
`kythira_script_cache_misses` and `kythira_functions_called`.

### Functions

The same build accepts `FUNCTION LOAD [REPLACE]|DELETE|LIST|FLUSH|DUMP|
RESTORE|STATS|KILL|HELP`, `FCALL` and `FCALL_RO`. A library is Lua code
that starts with `#!lua name=<library>` and calls
`redis.register_function` (either form, with the `no-writes`,
`allow-oom`, `allow-stale`, `no-cluster` and `allow-cross-slot-keys`
flags). Libraries need the catalog group (`KYTHIRA.FORMAT UPGRADE 4`);
calling one that writes is a logged script and needs level 5.

- **One library set for the whole cluster.** Unlike the `EVALSHA` cache,
  libraries live in the catalog, so `FUNCTION LOAD` on any node makes the
  function callable on every node, and the command replies only once
  every node has the new catalog version. If a node does not confirm, the
  answer is `TRYAGAIN` naming it; the change has still applied.
- **`FCALL` runs like `EVAL`.** A function's keys decide where it runs,
  exactly as for a script: logged in its group's log when its keys are in
  one group, once on the front end inside a transaction when they span
  groups, on the front end when it is read-only (`FCALL_RO`, or the
  `no-writes` flag) or keyless. The logged entry carries the library's
  code and the function's name, so replicas never consult the catalog
  while applying it. `FCALL_RO` of a function without `no-writes`
  answers `ERR Can not execute a script with write flag using *_ro
  command.` and a `no-cluster` function is refused, as in Redis Cluster.
- **`redis.call` while loading.** A library's top level may only register
  functions; calling `redis.call` there fails the load.
- **`FUNCTION KILL`** stops what `SCRIPT KILL` stops: every script or
  function running on that front end.
- **`FUNCTION DUMP` is Kythira's format.** The payload holds the library
  codes and a checksum, not Redis's RDB encoding, so a dump restores into
  Kythira only. `FUNCTION RESTORE` takes `APPEND` (the default),
  `REPLACE` or `FLUSH`, and refuses a payload whose checksum is wrong.
- **ACL.** `FUNCTION` and `FCALL` need a `read_write` role, since a
  function may write and `FUNCTION` changes what every client shares;
  `FCALL_RO` is allowed to `read_only`.

## Pub/sub

A daemon built with `CONFIG_REDIS_GATEWAY_PUBSUB=y` (the default) accepts
`SUBSCRIBE`, `UNSUBSCRIBE`, `PSUBSCRIBE`, `PUNSUBSCRIBE`, `PUBLISH` and
`PUBSUB CHANNELS|NUMSUB|NUMPAT|SHARDCHANNELS|SHARDNUMSUB|HELP`, and the
sharded `SSUBSCRIBE`, `SUNSUBSCRIBE` and `SPUBLISH`. Off, they
answer as unknown. Nothing goes through Raft and nothing changes on disk or
in the log.

- **Subscriptions live on the gateway holding the connection.** A
  `PUBLISH` delivers to that gateway's subscribers, then sends the message
  to every other gateway the node knows: the layer membership group's
  gateways when there is one, the catalog peers, and the gateways of the
  nodes holding its groups. Each gateway delivers to its own subscribers.
  Messages from one gateway go out in order, batched, on the internal link.
- **Delivery is at most once,** as in Redis. A message waiting to go to
  other gateways is dropped (and counted) once 64 MiB of them is queued.
  A batch that never left this gateway (the peer's name did not resolve,
  or the dial, TLS or `AUTH` failed, within 500 ms) is sent again, with
  a pause that grows from 50 to 400 ms, for up to 5 seconds, and the
  batches after it wait, so the peer still gets them in order: a cold
  first dial, which under rootless Podman can outlast 500 ms, otherwise
  lost a whole batch. A batch that may have arrived is never sent again,
  and one still unsent after 5 seconds is lost to that gateway's
  subscribers. Until that gateway answers again its batches get one try
  each, so a gateway that is gone holds the others' messages up once.
- **The reply counts this gateway's receivers,** as a Redis Cluster node's
  does: a subscriber elsewhere receives the message but is not counted.
  `PUBSUB CHANNELS`, `NUMSUB` and `NUMPAT` answer for this gateway only,
  also as in Redis Cluster.
- **RESP2 subscriber mode.** A RESP2 connection with a subscription takes
  only `(P|S)SUBSCRIBE`, `(P|S)UNSUBSCRIBE`, `PING` (answered as
  `pong`, the message shape), `QUIT` and `RESET`, with Redis's error for
  anything else. A RESP3 connection (`HELLO 3`) gets messages and
  confirmations as pushes and may run any command meanwhile.
- **Not inside `MULTI`.** A pub/sub command inside `MULTI` is refused and
  the transaction aborts; Redis would queue it. Scripts cannot publish.
- **Channel permissions.** `PUBLISH` and `SUBSCRIBE` need a grant covering
  the channel (`allchannels`, or an `&pattern` matching it), and
  `PSUBSCRIBE` needs the pattern itself among the user's patterns, as in
  Redis 7, since a broader pattern would reach channels the user may not.
  The refusal is `-NOPERM this user has no permissions to access one of
  the channels used as arguments`. Once a changed ACL no longer lets a
  subscriber reach a channel or pattern it holds (or no longer has the
  user), the gateway disconnects it within a quarter of a second.
- **Slow subscribers are disconnected.** A message that would take a
  connection's unsent output past the gateway's output buffer limit
  (32 MiB, the same bound that pauses a client not reading its replies)
  disconnects the subscriber rather than buffering more, as Redis's pubsub
  output-buffer class does.

### Sharded channels

A shard channel's name routes like a key, so it belongs to the group whose
range holds it, and that group's leader carries its messages:

- **`SSUBSCRIBE` registers with the channel's leader.** The subscription
  lives on the connection's gateway as before, and the gateway tells the
  group leader how many of its connections hold the channel, with a
  30-second lease. The registration completes before the confirmation is sent, so an
  `SPUBLISH` sent after it reaches the new subscriber. The channels of one
  `SSUBSCRIBE` must share a group, else `-CROSSSLOT`.
- **`SPUBLISH` goes to the leader,** forwarded one hop when this node does
  not lead the channel's group. The leader delivers to its own gateway's
  subscribers and queues the message for each registered gateway. The
  reply counts every registered subscriber, cluster wide, as a Redis
  Cluster shard does, as of each gateway's last registration.
- **The leader's table is soft state.** Nothing goes through Raft. A
  gateway renews its registrations every third of the lease and
  re-registers as soon as it sees the group's leader change, so after a
  leadership move messages flow again within about a quarter of a second
  of the gateway noticing; messages sent to the new leader before that are
  lost, at most once as for classic channels. An unsubscribe or closed
  connection withdraws the registration on the next pass, and a gateway
  that vanishes ages out when its lease runs out.
- **Separate from classic channels.** `PUBLISH` does not reach shard
  subscribers or `SPUBLISH` classic ones, as in Redis. A RESP2 connection
  with only shard subscriptions is in subscriber mode. `PUBSUB
  SHARDCHANNELS` and `SHARDNUMSUB` answer for this gateway. Channel grants
  apply to shard channels exactly as to classic ones, including the
  revocation sweep.

### Keyspace notifications

`CONFIG SET notify-keyspace-events <flags>` turns on Redis's keyspace
events, with Redis's letters (`K`, `E`, `g`, `$`, `l`, `s`, `h`, `z`, `x`,
`e`, `t`, `m`, `d`, `n`, `A`), and `CONFIG GET notify-keyspace-events`
answers them in Redis's order (*CONFIG* covers the other parameters).

- **One setting for the cluster.** The value lives in the catalog group,
  so `CONFIG SET` needs a cluster at format level 4 or above and replies
  once every node has the new catalog version; each node starts or stops
  emitting within a quarter of a second of that. Before the catalog holds
  a value, each node uses `KYTHIRA_REDIS_NOTIFY_KEYSPACE_EVENTS`.
- **The leader emits.** The node leading a key's group raises the key's
  events once the write has committed there, from the log record and its
  reply; followers never do. Expired (`x`) events come from the leader's
  expiry sweep and evicted (`e`) events from its eviction pass. A pop,
  `LREM`, `LTRIM`, `HDEL`, `SREM`, `SPOP` or `SMOVE` that empties its key
  adds `del`, as in Redis.
- **Where they go.** `__keyspace@0__:<key>` (payload: the event) and
  `__keyevent@0__:<event>` (payload: the key) are published as classic
  messages, so `SUBSCRIBE` and `PSUBSCRIBE` receive them on any gateway,
  through the same broadcast as `PUBLISH`. A client that `SSUBSCRIBE`s to
  `__keyspace@0__:<key>` registers with that key's leader (the channel
  routes by its key) and receives the key's events directly, with no
  broadcast.
- **At most once.** Events raised between an old leader's last send and a
  new leader's first are lost on a leadership change, as Redis loses them
  on failover, and they share the 64 MiB outbound bound with `PUBLISH`.
- **Off costs one check.** With the setting empty, or with no class or no
  `K`/`E`, the write path checks one flag and does nothing else.
- **Not yet emitted.** Writes made by scripts and functions, by
  cross-shard transactions (`MULTI`/`EXEC` and `MSET` with
  `KYTHIRA_REDIS_TRANSACTIONS=on`), `KYTHIRA.DELPREFIX` and `FLUSHALL`
  raise no events. `m` (key miss) and `n` (new key) are accepted and
  shown but never emitted, since the leader does not see reads or the
  key's state before a write. A multi-key `DEL` that removed only some of
  its keys raises `del` for every key it named, and an `S*STORE` that
  stores nothing raises `del` even when the destination did not exist.

`INFO` reports `pubsub_channels` and `pubsub_patterns` (this gateway's),
and counters `kythira_pubsub_published`, `kythira_pubsub_forwarded` and
`kythira_pubsub_forward_failures` (message batches sent to other gateways),
`kythira_pubsub_forward_retries` (sends tried again after they never left),
`kythira_pubsub_received`, `kythira_pubsub_dropped`,
`kythira_pubsub_slow_disconnects`, `kythira_pubsub_revoked` and
`kythira_notify_events` (keyspace events this node raised).

### Memory policies

`CONFIG SET maxmemory <bytes>` with a `maxmemory-policy` other than
`noeviction` makes each node keep the data of the groups it leads within
its `maxmemory`, evicting by the policy: `allkeys-lru`, `volatile-lru`,
`allkeys-lfu`, `volatile-lfu`, `allkeys-random`, `volatile-random` and
`volatile-ttl`, with `maxmemory-samples`, `lfu-log-factor` and
`lfu-decay-time` meaning what they mean to Redis. Evicted keys count in
`evicted_keys` on the node that evicted them and raise `evicted`
notifications. `OBJECT FREQ` answers the key's LFU counter under an LFU
policy and `OBJECT IDLETIME` is refused there, as in Redis.

- **The budget is per node, split among its groups** in proportion to
  their size (D20), so each group is over its share exactly when the node
  is over its budget. Only leaders evict; a node that leads nothing uses
  none of its budget.
- **Eviction runs on the policy tick** (`KYTHIRA_POLICY_INTERVAL_MS`), a
  bounded batch at a time, so a burst of writes can pass the budget for a
  while where Redis would evict before each command. The victims are an
  `evict` entry the leader proposes, so every replica drops the same keys.
- **The statistics are the leader's.** LRU order and LFU counters follow
  the reads and writes the leader sees, plus the reads followers serve
  (with `KYTHIRA_REDIS_READ_CONSISTENCY=any_replica`), which each follower
  reports to the leader once a policy tick, one touch per key per batch.
  `OBJECT FREQ` and `OBJECT IDLETIME` asked on a follower are answered by
  the leader. A connection with `CLIENT NO-TOUCH on` changes no statistic
  except through `TOUCH`, as in Redis. The statistics start over on a new
  leader,
  with the keys nobody read behind the ones read; LFU counters decay on
  the leader's clock. The LRU policies walk an exact order; LFU, random
  and TTL take the best of `maxmemory-samples` keys drawn at random, as
  Redis's sampling approximates.
- **`KYTHIRA_REDIS_MAX_SHARD_BYTES` still applies**: a group over it is
  trimmed least-recently-used first whatever the policy, and no
  `maxmemory` leaves only that rule, under which writes keep being
  accepted.
- **`noeviction` refuses writes** with Redis's `-OOM command not allowed
  when used memory > 'maxmemory'.` once the groups a node leads are over
  its `maxmemory`, from format level 14 (`KYTHIRA.FORMAT UPGRADE 14`; a
  group below it keeps accepting writes). The leader records each group's
  share as a budget in the group's own state (an internal
  `KYTHIRA.MAXMEMORY` entry, on the policy tick when the share moves by
  more than a sixteenth or starts or stops refusing), and the apply holds
  growing writes to it: plain writes, commands Redis flags `denyoom`, and
  scripts. Deletes, expiry and reads go on. Every replica refuses the
  same writes, but the budget lags the node's total by a tick, so a burst
  can pass `maxmemory` for a moment. Writes inside `MULTI`/`EXEC` across
  groups are not refused.

### Persistence commands

Durability is the Raft log (D21), so the persistence commands act on the
groups rather than on a file: no `dump.rdb` or AOF file is written.

- `SAVE` snapshots every replica of every group, on every node, and
  compacts each log behind its snapshot, then answers `+OK` (`-ERR` if a
  replica or a node failed to). `BGSAVE` does the same in the background
  and answers `Background saving started`; `BGSAVE SCHEDULE` is
  accepted, and queues a save behind a running `BGREWRITEAOF`.
- `BGREWRITEAOF` is the same snapshot and compaction in the background,
  reported under the AOF fields (`Background append only file rewriting
  started`).
- `LASTSAVE` answers the oldest of every replica's last snapshot time,
  automatic snapshots included; a replica that has made none counts from
  when its node started, as Redis counts from its start.
- `INFO persistence` reports this node's replicas: `rdb_last_save_time`,
  `rdb_bgsave_in_progress`, `rdb_saves`, `rdb_last_bgsave_status` and the
  matching `aof_rewrite_*` fields. `SAVE` may not run inside `MULTI`;
  `BGSAVE`, `BGREWRITEAOF` and `LASTSAVE` queue there.

### Databases

`SELECT 0` to `SELECT 15` work on the data nodes of the in-memory store
once the cluster is at format level 15 (`KYTHIRA.FORMAT UPGRADE 15`);
below it, `SELECT` of any database but 0 answers why, and `CONFIG GET
databases` answers `1`.

- **Each database is a key space of its own.** Database 0 is the key
  space the cluster always had. Each other database gets its own Raft
  groups, on a host of its own on every data node, founded the first time
  any client selects it: one group on database 0's first group's voters,
  gated at the cluster's level. The catalog records which key space each
  database is in and each key space's groups, so every node founds its
  replicas and routes to them.
- **Every command runs in the connection's database**, on whichever
  gateway it reaches: a command another gateway forwards to the key's
  leader runs in the same database there. `DBSIZE`, `KEYS`, `SCAN` and
  `RANDOMKEY` see that database only, and `FLUSHDB` empties it alone.
  `CLIENT LIST` and `CLIENT INFO`
  show the `db` field, and `RESET` selects database 0.
- **Each database is maintained apart.** The leader's expiry sweep,
  eviction and the `noeviction` budget run on every database's groups
  (`maxmemory` is the node's, shared by all of them), transactions and
  `MULTI`/`EXEC` run in the connection's database, keyspace
  notifications name it (`__keyspace@3__:key`), `INFO keyspace` has a
  `dbN` line for each database that holds keys (and `db0` always), and
  `FLUSHALL` empties every database while `FLUSHDB` empties one.
- **`MOVE` and `COPY … DB` move keys between databases** in one
  transaction across the two key spaces, so they need transactions
  (`KYTHIRA_REDIS_TRANSACTIONS=on`); without them they answer why. The
  whole value arrives, its type and deadline included, and `MOVE` deletes
  the source in the same commit.
- **Inside `MULTI`**, `SELECT` moves the commands queued after it to that
  database, and `MOVE` and `COPY … DB` queue like any write: `EXEC` runs
  them all as one transaction across every database they touch, and the
  connection is in the last database selected once it commits (a wrong
  index is that element's error, as in Redis). A transaction that
  aborts, or is discarded, leaves the connection where it was.
- **`SWAPDB a b`** founds both databases' key spaces if need be, then
  swaps the two catalog entries that map them to key spaces in one
  conditional write. It answers once the swap is committed and this
  gateway serves it; another gateway serves it from its next catalog
  refresh (within its catalog age), so a client that moves between
  gateways can briefly see the old numbering there.
- **Database 0 only** on front ends without data, engine nodes and the
  disk-backed cache, which answer `SELECT` of another database with `ERR
  DB index is out of range` (and `CONFIG GET databases` with `1`). A
  script cannot `SELECT`: it runs on one group of the key space its keys
  pick, so it cannot reach another database's keys (Redis 7 lets a
  script select a database for its own calls). A shard channel
  subscription (`SSUBSCRIBE`) to another database's keyspace channel
  hears nothing, and reads a follower serves in another database do not
  feed the leader's eviction statistics.
- Once a database other than 0 has been selected, `KYTHIRA.KEYSPACE
  MIGRATE TO slot` is refused: the slot keyspace has database 0 only.
- In the slot keyspace only database 0 exists: `SELECT` of another
  answers `ERR SELECT is not allowed in cluster mode`, as a Redis Cluster
  does.

### Client-side caching

`CLIENT TRACKING on|off` with `REDIRECT`, `BCAST`, `PREFIX`, `OPTIN`,
`OPTOUT` and `NOLOOP`, `CLIENT CACHING`, `GETREDIR` and `TRACKINGINFO`
answer as Redis 7.4 does, errors included. A RESP3 connection gets
`invalidate` pushes, one key each, after its reply when its own command
caused them; a RESP2 connection redirects to a connection in pub/sub
mode, which gets them as `__redis__:invalidate` messages (and gets
nothing without a redirect, as in Redis). A flush (`FLUSHALL`,
`FLUSHDB`) sends a `null` invalidation to every tracking connection.
`CLIENT LIST` shows the `t`, `R` and `B` flags, and `INFO` counts
`tracking_clients`, `tracking_total_keys`, `tracking_total_items` and
`tracking_total_prefixes`.

- **Writes on any gateway are heard.** The first read of a key by a
  tracking connection registers the key with its group's leader before
  the read runs, a call to another node when the leader is elsewhere;
  the leader tells the gateway of every later write to it. Expired keys
  are heard of when the leader's sweep deletes them.
- **A leader change invalidates.** A gateway renews its registrations
  every second; when a group's leader changes, or stops answering, every
  key the gateway's connections read on that group is invalidated, so no
  entry goes stale unannounced (D17). Clients see more invalidations than
  Redis would send around a failover.
- **Extra invalidations, never missing ones.** A read that overlaps a
  write of the same key is followed by an invalidation, since the read
  may have seen either value, and so is a read whose key could not be
  registered.
- **`NOLOOP`** skips a connection's own writes when its gateway's node
  leads the key's group; a write forwarded to a leader on another node is
  heard of by the connection that made it.
- **`REDIRECT`** names a connection on the same gateway; another
  gateway's client id is refused as not existing.
- **Gateways without a front end** (the gateway role alone) refuse
  `CLIENT TRACKING`: they see no writes to report.

## Layers

A node runs three layers, which can later be split onto separate
processes (`.kiro/specs/redis-general-data-types/` Requirements 16 to 21,
design Component 9). [redis-layers.md](redis-layers.md) has how the code is
layered, the co-located baseline and, with the spec's task 19, the split
and merge runbook. Every feature works on an all-co-located cluster, and a
node that sets no roles is the node as it has always been; this build
serves only that layout.

| Layer | Runs | Secrets and state it holds | Scale it on |
|---|---|---|---|
| `gateway` | RESP2/RESP3, TLS, `AUTH`/`HELLO`, connection limits, per-connection state (protocol, identity, `MULTI` queue, isolation) | the client TLS certificate and key, the ACL file's secret hashes, the IAM verification settings | connections: memory per connection and TLS handshakes, so scale on `KYTHIRA_REDIS_MAX_CLIENTS` and CPU |
| `front_end` | authorization, planning (one shard, fan-out or transaction), the transaction coordinator, `SCAN` cursors | the ACL rules (categories, key patterns, `mutable~` prefixes), a layer identity certificate for calls to data nodes | commands per second and open cursors (`KYTHIRA_REDIS_MAX_CURSORS`); stateless apart from cursors and in-flight transactions |
| `data` | the multi-Raft host, the state machines, expiry sweeps and evictions | the Raft log and store (values at rest), the Raft TLS material, `KYTHIRA_REDIS_INTERNAL_SECRET` for the co-located forward link | stored bytes and write rate: disk, `KYTHIRA_REDIS_MAX_SHARD_BYTES` per shard, and an odd number of nodes per replica set |

On a co-located node all of these are in one process, as before. Which
layer holds which secret matters once the layers split (tasks 16 to 19):
a gateway will never hold the data or the internal secret, and a data node
will never see a client's password or token, only the front end's
authenticated call. Calls between layers on different nodes will use
mutual TLS with layer identities naming the roles (Requirement 19), and
the internal user and secret will stay valid only between co-located
nodes. The sizing column is where each layer's load lands; measure before
splitting, since the co-located node pays no hop at all (*Co-located
baseline* in redis-layers.md).

## Conformance suites

Three container suites check the gateway against what Redis clients
expect (`.kiro/specs/redis-general-data-types/` Requirement 23):

- `docker-redis-differential-tests` sends one generated command stream to
  Redis 7.2, Valkey 8 and a Kythira cluster and compares every reply
  (`services/redis/tests/differential/README.md`).
- `docker-redis-client-suites-tests` runs the parts of redis-py's,
  go-redis's and ioredis's own test suites that cover the shipped commands,
  unmodified, at pinned releases, against a three-node cluster
  (`services/redis/docker/clients/`). Each library's selection is a list
  of its test names (`redis-py.txt`, `go-redis.txt`, `ioredis.txt`), and
  each test left out is listed there with the reason: a command a later
  task ships (`TIME`, `CONFIG`, `MONITOR`, scripting, blocking pops, sorted
  sets, GEO, pub/sub), a database other than 0, or one limit Kythira keeps
  on purpose: at most half the worker pool derives `AUTH` keys at once, so
  go-redis's test that opens 100 connections together is refused. redis-py
  runs in RESP2 and RESP3.
- `docker-redis-rolling-upgrade-tests` rolls an engine cluster through the
  format gate (*Format level and the rolling upgrade*).

AWS's managed Redis (Requirement 25) is covered without an AWS account on
every run: `redis_differential_replay_test` replays what ElastiCache
Serverless (Valkey and Redis OSS) and MemoryDB answered to the
differential streams (`recs/aws/`) and checks the ElastiCache access
strings above. Those recordings come from a dispatch-only workflow,
`redis-aws-interop.yml`, which also runs the three client suites against
AWS and compares them with Kythira's, checks an ElastiCache IAM auth token,
reports the cost and deletes what it made; every run needs Clark's go
(`services/redis/aws-interop/README.md`).

## Cluster mode

Kythira does not need the Redis Cluster protocol to scale: it shards by
key range and any gateway answers any key. Some clients will not connect
to anything but a cluster endpoint (redis-py `RedisCluster`, go-redis
`ClusterClient`, Lettuce's cluster client, applications configured for
an ElastiCache cluster-mode endpoint). For them,
`KYTHIRA_REDIS_CLUSTER_MODE=on` makes each gateway answer as a cluster:

- `CLUSTER SLOTS`, `SHARDS` and `NODES` describe a one-node cluster that
  owns slots 0-16383, the node being the gateway the client asked: its
  advertised address (`KYTHIRA_REDIS_ADVERTISE`, else its
  listener) or `KYTHIRA_REDIS_CLUSTER_ANNOUNCE`. A cluster client then
  sends every command to that gateway, which routes it as it routes any
  command. Point the clients' seed list at a load balancer and announce
  that address, and every gateway serves them alike.
- `CLUSTER MYID` and `MYSHARDID` give a 40-hex id derived from the
  node's member id (stable across restarts; Kythira keeps no
  `nodes.conf`). `CLUSTER INFO` reports a healthy cluster, `CLUSTER
  KEYSLOT` Redis's slot (CRC16 of the `{hashtag}`, mod 16384). `INFO`'s
  `cluster_enabled` is 1, and `HELLO`'s `mode` and `INFO`'s `redis_mode`
  say `cluster` (only in this mode, since tools read `cluster` as a
  promise that `CLUSTER` works).
- `READONLY`, `READWRITE` and `ASKING` answer `OK`. Reads still follow
  `KYTHIRA_REDIS_READ_CONSISTENCY`: a client that sends `READONLY` gets
  the consistency the operator chose, never less.
- Multi-key commands keep Redis's rule: every key of a command, and of
  every command queued in one `MULTI`, in one slot, else `-CROSSSLOT`
  (and the `EXEC` aborts). Use `{hashtags}` as with Redis.
  `KYTHIRA_REDIS_CLUSTER_CROSS_SLOT=allow` drops the rule where the
  transaction build can run the command anyway.
- `CLUSTER ADDSLOTS`, `MEET`, `FAILOVER` and the other subcommands that
  change Redis's topology are refused: Kythira's groups, splits and
  leaders are its own. `CLUSTER COUNTKEYSINSLOT` and `GETKEYSINSLOT`
  need the slot keyspace (below), because the ordered keyspace spreads a
  slot's keys over every group.

Off, these commands answer Redis's `ERR This instance has cluster support
disabled`, which tells a cluster client to use its standalone mode.

To move a self-managed Redis Cluster into Kythira slot by slot, with its
clients still pointed at it, Kythira joins it as members instead; see
[redis-cluster-membership.md](redis-cluster-membership.md).

### The slot keyspace

`KYTHIRA_REDIS_KEYSPACE=slot` routes each key by `u16 BE slot || key`,
the slot being Redis's. A contiguous slot range is then a contiguous
shard range, so each group owns a slot range and `{tag}` keys share a
group. Keys are still stored, replied and logged exactly as the client
wrote them; only the order inside a group changes, and the host looks a
key up at its slot position. The slot keyspace's groups have their own
group ids (local ids from 2^40+1), so they are never read as the ordered
keyspace's.

- Splits cut only at slot boundaries. An automatic split rounds its cut
  to one, and a requested key that is not a boundary falls back to the
  group's own suggestion. Each slot therefore belongs to exactly one
  group. `KYTHIRA_SHARD_CUTS=4096,8192,12288` founds four groups.
- `CLUSTER SLOTS` gives one row per group: its slot range, the gateway
  of its leader's node as primary, and its followers' gateways as
  replicas. A node's gateway comes from the layer membership group, else
  its forwarding endpoint, which in the co-located layout is its gateway.
  A node whose gateway is unknown is shown as the gateway answering,
  which is still true, since any gateway answers any key. `CLUSTER
  NODES`, `SHARDS` and `INFO` list a gateway once, with every range it
  leads.
- `CLUSTER COUNTKEYSINSLOT` and `GETKEYSINSLOT` read the slot's range
  from its group.
- Every gateway still answers every key. With
  `KYTHIRA_REDIS_CLUSTER_REDIRECTS=on`, a single-slot command whose slot
  another node leads answers `-MOVED slot host:port`, naming that node's
  gateway, so a cluster client learns to send it there. Such a command is
  served where it arrived instead inside `MULTI`, after `ASKING` (once),
  for a read on a `READONLY` connection to a gateway whose node holds a
  replica, and when the leader's gateway is unknown.
- `SCAN`, `KEYS`, `DBSIZE` and `RANDOMKEY` walk every slot. A `MATCH` or
  `KEYS` prefix still filters but no longer narrows the walk, because a
  prefix's keys are spread over every slot.
- `KYTHIRA.DELPREFIX` and `FLUSHALL` ask every group in turn for the
  range's keys, and each group repeats until it holds no more.
  `KYTHIRA.USAGE` with a prefix is refused, because there is no prefix
  range to walk.
- Only the in-memory store keeps its keys in slot order, so the chunk
  store and the engine refuse the slot keyspace. A node without the data
  role refuses it too: its route cache looks keys up by key, not by slot
  position.

**Not yet built** (the rest of task 32): `-ASK` while a slot range moves
between groups, which a gateway does not need today because it serves a
moving range itself (the host retries across a split or merge), and the
cluster-mode client suites, which wait for the task 14 harness.

### Keyspace migration

`KYTHIRA.KEYSPACE MIGRATE TO slot` moves a running cluster's keys from
the ordered keyspace to the slot keyspace, and `MIGRATE TO ordered`
moves them back. Clients keep working throughout.

What it needs: every data node built with `CONFIG_REDIS_GATEWAY_CLUSTER`
on the in-memory store, with transactions on
(`KYTHIRA_REDIS_TRANSACTIONS=on`, not snapshot isolation), and the
cluster at format level 3 or above. Such a node runs both keyspaces'
hosts, each on its half of the group space; the one not in use holds no
group. A cluster without that answers `MIGRATE` with what is missing.

How it runs:

1. **Founding.** The catalog's `keyspace` section records the target and
   its groups (`GROUPS n` for the slot keyspace, which splits the 16384
   slots evenly; by default as many as the source has). Each node creates
   its replicas, and each group is gated at the cluster's format level
   once it has a leader.
2. **Switching.** Every gateway runs commands on the target. Before a
   command runs, each key it names that is still in the source is moved;
   so is each key of the commands an `EXEC` runs. The command itself is
   then an ordinary one on the target. A move is one transaction: read
   the key in the source, install its value (type, members, deadline) in
   the target, remove it from the source. The removal is refused if the
   key has already left, so two moves of one key never both commit.
3. **Copying.** Once every gateway has confirmed the switch, each node
   moves the keys of the source groups it leads, a sweep batch per
   maintenance pass, and drops the ones that expired.
4. **Cut-over.** When the source holds no keys, the catalog records the
   target as the active keyspace and every node destroys the source's
   groups.

A gateway switching hosts first waits for the commands running on the
old one, and no key moves until every gateway has switched: meanwhile a
command waits (up to its timeout) instead of moving keys. A command
forwarded to another node's gateway carries the keyspace it ran in, and
is answered `TRYAGAIN` there if that gateway has not switched the same
way. Each catalog step returns only after every gateway confirmed it. If one
did not, `MIGRATE` answers `TRYAGAIN`; running it again continues from
the recorded step.

- `KYTHIRA.KEYSPACE STATUS` reports `active`, `serving`, `target`,
  `state` (`idle`, `founding`, `switching`, `copying`, `paused`), the
  keys left in the source and this gateway's moves.
- `KYTHIRA.KEYSPACE ABORT` during founding forgets the target and
  destroys its groups. Later, it pauses the copier. Keys already moved
  stay in the target, and both keyspaces keep serving (a command still
  moves the keys it names) until a later `MIGRATE` to the same target
  finishes. `MIGRATE` to the other keyspace is refused until then.
- While keys move, `FLUSHDB`, `FLUSHALL` and `KYTHIRA.DELPREFIX` answer
  `TRYAGAIN`, because they walk one keyspace.
- `SCAN`, `KEYS`, `DBSIZE`, `RANDOMKEY` and `INFO keyspace` read both
  keyspaces while keys move: the source first, then the target. A key
  that moves during a `SCAN` walk lands in the part not yet walked, so
  every key present for the whole walk is returned at least once, as
  Redis promises. `KEYS` lists a key once. `DBSIZE` may count a key that
  moves between the two reads twice, or not at all. A `SCAN` cursor that
  outlives a cut-over carries on in the new keyspace and may repeat keys.
- Front ends without data (a split cluster) of the same build run both
  keyspaces' hosts too, empty, and reach each keyspace's groups on the
  data nodes by naming it in every call. They switch and move keys as a
  data node's gateway does. A catalog write does not wait for them, so
  each checks its copy of the catalog (at most 250 ms old) before each
  command. Until it has switched, the data nodes answer `TRYAGAIN` to its
  reads and writes of the keyspace keys are moving out of. Run `MIGRATE`
  on a data node.
- A front end that names no keyspace (one keyspace's host, or an older
  build) gets `TRYAGAIN` for every data-layer call from the switch until
  the cut-over. After the cut-over it keeps getting `TRYAGAIN` until it
  and the data nodes restart with `KYTHIRA_REDIS_KEYSPACE` set to the new
  keyspace, because its routes, keys and writes belong to the old one.
- A restarted node serves the keyspace it was started with until it has
  read the catalog. After a cut-over, set `KYTHIRA_REDIS_KEYSPACE` to the
  new keyspace on each node.
- `KYTHIRA.EVACUATE` moves only the serving keyspace's replicas, so
  finish or abort a migration before evacuating a node.

## Serializer

`KYTHIRA_WIRE_SERIALIZER` defaults to `cbor` and should stay there for this
workload. The tree's default JSON RPC serializer base64-encodes every log
entry's bytes, so an AppendEntries carrying an 8 MiB value is 10.7 MiB under
JSON and 8.0 MiB under CBOR — and takes 158 ms of leader CPU to serialize
against 5 ms. The measurement is in the design document's serializer section.

## Observability

### Server identity

The gateway names itself as Kythira, never as Redis, the way Valkey does
(`.kiro/specs/redis-general-data-types/` Requirement 1.5-1.6):

| Field | `HELLO` | `INFO server` | Value |
|---|---|---|---|
| vendor | `server` | `server_name` | `kythira` |
| Kythira's version | `kythira_version` | `kythira_version` | the build's: CMake project version plus `git describe`, e.g. `0.1.0+a746630` |
| compatibility level | `version` | `redis_version` | a plain `major.minor.patch`, the Redis release whose command set the build implements for its target clients (`7.0.0`); `KYTHIRA_REDIS_COMPAT_VERSION` overrides it |
| mode | `mode` | `redis_mode` | `standalone`; `cluster` only with `KYTHIRA_REDIS_CLUSTER_MODE=on` (see *Cluster mode*) |

Clients such as Lettuce and StackExchange.Redis parse `redis_version` to
decide which commands to send, so it never carries a vendor suffix (earlier
builds answered `7.0.0-kythira`). Earlier builds also reported `cluster`,
which cluster-aware tools take as a promise that `CLUSTER` commands work.

### Format level and the rolling upgrade

The commands of `.kiro/specs/redis-general-data-types/` write a newer log
and snapshot format (`0x03` records, the `KRV3` snapshot marker). A binary's
**format level** is the newest format it reads: level 2 is the earlier
records, level 3 adds the typed-value records, level 4 the catalog group
level 5 the `script` record, level 6 the stream fence and level 7 the
shared-chunk snapshot, level 8 sorted sets, level 9 streams, level 10
stream consumer groups, level 11 the bit and HyperLogLog commands, level 12
the `SORT … STORE` record, level 13 hash field deadlines and level 14
the `noeviction` budget (a build
without Lua stops at 4, and `UPGRADE 5` or higher names it as below the
level). Each node reports its level
as `kythira_format_level` in `INFO`, as the module's `format_level` health
metric, and to `KYTHIRA.FORMAT LEVEL`. A node whose store does not read the
newer formats (the disk-backed cache, and the multi-version store until its
task lands) reports level 2, as does a build with
`CONFIG_REDIS_GATEWAY_DATA_TYPES=n`.

A group writes the newer formats only after a **format gate** has applied
on it. To enable them on a running cluster:

1. Roll every node onto a build of level 3, one at a time, as for any
   upgrade. Nothing changes on disk yet.
2. `KYTHIRA.FORMAT UPGRADE 3` (admin) on any node. It asks every node that
   holds a replica of any group for its level and refuses, naming each node
   that is below 3 or does not answer; then it proposes the gate to every
   group, through each group's leader, until each has applied it, and
   waits (within four command timeouts) until every node reports every
   replica it holds at the level, so a node whose follower replica lags
   does not keep refusing typed commands after `OK`. A group that splits
   afterwards passes its level to its children. Repeating the command is
   harmless.
3. `KYTHIRA.FORMAT STATUS` (admin) shows this node's level and the gate each
   of its local groups has passed.

Until a group's gate, the new commands answer `-ERR this cluster has not
enabled typed values yet (KYTHIRA.FORMAT)`.

**The gate is one way.** After it, the log and snapshots may hold records
an older binary cannot read, so a downgrade needs a restore from a snapshot
taken before the gate. An older binary that meets a gate, a record or a
snapshot above its level does not skip it: the group stops applying its log
and logs `this log needs Redis format level N; run a newer build`.
A binary from before format levels existed stops with the error of whichever
reader meets the new data first: `persistent_kv_state_machine: meta record
has the wrong size` when the engine store opens, or `unknown redis kv
command format version 3` when a log entry replays. Either way it serves
nothing from the gated data, and the nodes still on level 3 carry on.

`docker-redis-rolling-upgrade-tests` runs this whole sequence in containers
(`services/redis/tests/docker/rolling_upgrade_test.cpp`): three engine nodes
start on the last build before the gate, are rolled one at a time onto this
tree's build, pass the gate, and then one node is rolled back to show the
refusal. CI builds the old binary from a pinned commit in the engine
storage job.

### Shared-chunk snapshots (level 7)

Under snapshot isolation a key keeps a version per write until garbage
collection, and a collection's versions share the chunks their writes did
not touch. Below level 7 a snapshot writes every version's whole body, so
a list of n elements written w times costs w times n in every snapshot,
split and `KYTHIRA.EVACUATE` move, and a replica that installs one holds
each version in full. From `KYTHIRA.FORMAT UPGRADE 7` a group's snapshots
write each chunk once per key and later versions refer to it, and a
restored replica shares the chunks as the leader does: in the test of
1,000 pushes of 100-byte elements, the snapshot falls from 52 MB to 6.6
MB. The level adds no log record and changes nothing for the stores that
keep one version per key. Snapshots written below it still load.

### The catalog group (level 4)

Level 4 adds the **catalog group**: one small Raft group on the data
nodes that holds the cluster-wide state of the Redis module that is not
keyed by a Redis key. Today that is cluster settings; the phase 2 features
keep their state there too (replicated ACL users, function libraries, the
keyspace-notification flags, the keyspace mode). `KYTHIRA.FORMAT UPGRADE 4`
creates it, and a cluster that never runs that command has no catalog: no
group, no heartbeat, no file.

`UPGRADE 4` does what `UPGRADE 3` does, with one step first: it picks the
catalog's voters, up to five data nodes (an odd number) from the voters of
the Redis groups, and founds a replica on each. It refuses, changing
nothing, unless a majority of them took one. A voter it could not reach
joins later, when the leader reaches it. Then it gates every group at 4
and records the cluster's level as the setting `format-level`. Repeating it
is harmless.

The group lives on a Raft host of its own beside the Redis groups, on the
node's listener, with the group id before the layer membership group's.
Its log is kept as the Redis groups' logs are: in memory for the memory
store, under `raft/<group>` for the engine store, with the founding voters
in `catalog-voters` in the data directory so a restart finds it. A
replica moves with `KYTHIRA.EVACUATE` like any group, and `STATUS` lists
it with the others.

Every node reads the catalog: a data node with a replica from it, any
other node (a front end or gateway without the data layer, or a data node
outside the voters) from a cached copy it refreshes from a replica when the
copy is older than a quarter of a second. Writes go to the leader, and
reply only once every other gateway the node knows has refreshed to the new
version, so the next read anywhere sees the change. A gateway that does not
confirm in time is named in a `-TRYAGAIN the change applied ... but these
nodes did not confirm it` answer: the change has applied, and that node
picks it up on its next refresh.

`KYTHIRA.CATALOG` (admin):

| Subcommand | Answer |
|---|---|
| `STATUS` | this node's replica (group, leadership, leader, voters), the version it holds and the number of settings |
| `VERSION` | the catalog version: a counter every change bumps |
| `GET <setting>` | the setting's value, or nil |
| `SET <setting> <value>` | `OK` once every node has it |
| `DEL <setting>` | 1 when the setting was there, else 0 |
| `LIST` | every setting and its value, in name order |

Before the upgrade each answers `-ERR this cluster has no catalog yet
(KYTHIRA.FORMAT UPGRADE 4)`. A binary below level 4 never holds a replica,
since the upgrade refuses while any node reports less, and one started on a
data directory with a catalog log stops on its first record as for any
newer format.

`INFO` (admin) reports the shards this node holds and leads, key and expiring
key counts, approximate bytes, and counters for writes, deletes, value
conflicts, oversize rejections, auth failures, authorization denials,
forwards, forward failures and shed connections. Transactions add metrics
`redis.txn.committed`, `redis.txn.aborted` and `redis.txn.unknown` (each
labelled with the isolation level) and `redis.txn.lock_resolves`; the host's
own `kythira.multiraft.txn.*` metrics count resolver work. `DBSIZE` counts keys in
this node's replicas — a follower may lag the leader by a few entries, so ask
the leader when the exact number matters.
