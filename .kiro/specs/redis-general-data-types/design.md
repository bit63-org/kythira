# Design Document — General Redis Data Types, in Splittable Layers

## Overview

This design grows the sccache-scoped Redis service into a general Redis
service in two phases, and splits it into three layers that can run
together (the default) or apart. It builds on, and does not change the
decisions of:

- `.kiro/specs/redis-compatible-kv/` — RESP codec, deterministic expiry
  (leader-stamped deadlines, lazy read-time expiry, compare-the-deadline
  sweep), immutable-value rule, ACL, one-hop forwarding;
- `.kiro/specs/multi-raft-transactions/` — the transaction wrapper, the
  timestamp oracle, the multi-version state machine and `MULTI`/`EXEC`;
- `.kiro/specs/redis-gateway-module/` — the module layout under
  `services/redis/` and its boundary check;
- `.kiro/specs/kinesis-independent-layers/` (PR #843) — the shared layer
  pieces: per-node roles, layer identities, route cache with epochs, layer
  membership group, authenticated calls, evacuation and migration rules.

```
                 clients (RESP2/RESP3, TLS, cluster-aware or not)
                                   │
            ┌──────────────────────▼───────────────────────┐
  gateway   │ RESP framing · TLS · AUTH/HELLO · limits      │
            │ connection state · MULTI queue · subscribers  │
            └──────────────────────┬───────────────────────┘
                 authenticated call │ (in-process when co-located)
            ┌──────────────────────▼───────────────────────┐
  front end │ authorize · plan (one group / fan-out / txn)  │
            │ txn coordinator · SCAN cursors · key watches  │
            │ cross-shard scripts · cluster topology        │
            └──────────────────────┬───────────────────────┘
                   data-layer API   │ (in-process when local)
            ┌──────────────────────▼───────────────────────┐
  data      │ multi-Raft host · redis KV state machines     │
            │ sweeps/evictions · single-shard scripts       │
            │ catalog group · notification emission         │
            └───────────────────────────────────────────────┘
```

Everything a command does to data happens in `apply()` on the data layer,
from a log entry carrying every input it needs, including the time.

## Command tables

The tables are the scope (Requirement 1). "Path" says how a command
reaches data: **R** a read served from applied state, **W** one log entry
on one group, **M** multi-key (one entry if single-group, else a
transaction or `-CROSSSLOT`), **F** a front-end fan-out across groups,
**A** an admin operation.

### Tier 1 — strings and keys

| Command | Path | Notes |
|---|---|---|
| `INCR` `DECR` `INCRBY` `DECRBY` | W | int64 in `apply()` |
| `INCRBYFLOAT` | W | binary128 + in-tree decimal conversion, Redis's print format (D1) |
| `SET … [NX\|XX] [GET] [EX\|PX\|EXAT\|PXAT\|KEEPTTL]` | W | today's plain `SET` keeps record `0x01` |
| `SETNX` `PSETEX` `GETSET` | W | aliases |
| `GETDEL` `GETEX` `APPEND` `SETRANGE` | W | |
| `EXPIRE` `PEXPIRE` `EXPIREAT` `PEXPIREAT` `[NX\|XX\|GT\|LT]` | W | |
| `PERSIST` | W | |
| `TTL` `PTTL` `EXPIRETIME` `PEXPIRETIME` `TYPE` `OBJECT ENCODING` | R | |
| `TOUCH` | R | leader-local recency only |
| `UNLINK` `DEL` (n keys) | M | |
| `RENAME` `RENAMENX` `COPY [REPLACE]` `MSETNX` | M | |

### Tier 2 — keyspace and admin

| Command | Path | Notes |
|---|---|---|
| `SCAN` | F | cursor in front end |
| `KEYS` | F | admin, bounded |
| `RANDOMKEY` | F | weighted by group key counts |
| `DBSIZE` | F | exact sum |
| `KYTHIRA.DELPREFIX` `FLUSHDB` `FLUSHALL` | A | range deletes per group |
| `KYTHIRA.USAGE` `MEMORY USAGE` | F/R | |
| `INFO keyspace\|commandstats\|errorstats` `SLOWLOG` | local | |

### Tier 3 — typed values

| Type | Commands |
|---|---|
| hash | `HSET` `HSETNX` `HMSET` `HGET` `HMGET` `HDEL` `HEXISTS` `HLEN` `HSTRLEN` `HKEYS` `HVALS` `HGETALL` `HINCRBY` `HINCRBYFLOAT` `HRANDFIELD` `HSCAN` |
| set | `SADD` `SREM` `SISMEMBER` `SMISMEMBER` `SMEMBERS` `SCARD` `SPOP` `SRANDMEMBER` `SMOVE` `SINTER` `SUNION` `SDIFF` `SINTERCARD` `SINTERSTORE` `SUNIONSTORE` `SDIFFSTORE` `SSCAN` |
| list | `LPUSH` `RPUSH` `LPUSHX` `RPUSHX` `LPOP` `RPOP` `LLEN` `LINDEX` `LRANGE` `LSET` `LINSERT` `LREM` `LTRIM` `LPOS` `LMOVE` `RPOPLPUSH` `LMPOP`; phase 2: `BLPOP` `BRPOP` `BLMOVE` `BRPOPLPUSH` `BLMPOP` |

### Differences from the reference servers

| Id | Difference | Why |
|---|---|---|
| D1 | `INCRBYFLOAT`/`HINCRBYFLOAT` compute in binary128 everywhere; amd64 Redis uses 80-bit `long double`, so in rare cases its 17th decimal differs (arm64 Redis matches exactly) | mixed amd64/arm64 groups must agree byte for byte |
| D2 | `HGETALL`, `HKEYS`, `SMEMBERS`, `SCAN` return byte order | determinism; Redis promises no order, so clients cannot depend on one |
| D3 | `SCAN` never returns a key twice and survives resharding | position is a key, not a hash-table bucket |
| D4 | `SCAN` cursors expire (`-ERR invalid cursor`) | cursor state lives on a front end |
| D5 | scripts may touch only declared keys, even without cluster mode | the gateway must know the groups before running |
| D6 | `FLUSHDB`/`FLUSHALL` need `KYTHIRA_REDIS_ALLOW_FLUSH=on`; prefix delete is atomic per group only | safety on shared clusters; groups commit independently |
| D7 | `KEYS` admin-only and bounded | a full listing of a large cluster is an outage |
| D8 | blocked clients are FIFO per front end, not globally | key watches are per front end |
| D9 | `#<sha256>` ACL secrets refused by default | weaker than the stored PBKDF2 format |
| D10 | `-MOVED` is off by default in cluster mode | every gateway can serve every key |
| D11 | the immutable-value rule refuses mutations outside mutable prefixes | compile-cache poisoning defence (redis-compatible-kv Req 11) |
| D12 | `GEOSEARCHSTORE` (and `GEORADIUS … STORE`) stores what the front end read, not a log-point result; scripts refuse the geo commands that measure distances; members at exactly the same distance may be ordered otherwise after `COUNT` | `libm` trigonometry is not bit-identical across platforms, so it cannot run in `apply()` (where scripts run too); Redis's partial quicksort leaves ties in its own order |
| D13 | approximate stream trimming (`~`) trims at Kythira's chunk boundaries, and `XINFO STREAM` reports those chunks as its `radix-tree-keys` and `radix-tree-nodes` | Redis trims at its radix-tree node boundaries; both are "at least N", and the differential harness ignores the two radix-tree counts |
| D14 | `PFCOUNT` never writes its cached cardinality back | a read that writes would need a log entry per count |
| D15 | `SORT … BY/GET` with patterns across groups needs transactions or answers `-CROSSSLOT` | undeclared keys on other groups |
| D16 | `OBJECT ENCODING` reports the encoding Redis would choose, not Kythira's layout | tools branch on Redis's names |
| D17 | client tracking flushes a group's tracked keys on a leader change | notifications are at most once; a flush is the safe answer to a possible gap |
| D18 | `WAIT`/`WAITAOF` count replicas of the write's group; a reply already implies a quorum | Raft commits before replying |
| D19 | `DEBUG` is off by default and refuses deliberate corruption or crashes | a replicated store cannot reload or crash one node "for testing" safely |
| D20 | `maxmemory` is a per-group share of a per-node budget; eviction is on the policy tick | eviction must be a leader-proposed entry |
| D21 | `SAVE`/`BGSAVE`/`BGREWRITEAOF` snapshot and compact Raft groups; no `dump.rdb`/AOF file | durability is the Raft log; RDB is an export format |
| D23 | vector-set search results match the reference up to ties and HNSW recall | approximate search; graphs are built deterministically but not with Redis's random choices |
| D24 | a hash field past its deadline is absent for every command at once, `HLEN` included, where Redis 7.4 counts one until its sweep or an access deletes it | a read must not depend on when a replica last swept |

## Component 1: Command time

The leader's proposal path (`redis_gateway_impl.hpp` write path today, the
data node's propose handler after the split) stamps `now_ms` from the
leader's wall clock into every format-`0x03` entry. Each group's state
gains `_applied_time_ms`. `apply()` computes

```
t = max(entry.now_ms, _applied_time_ms); _applied_time_ms = t
```

and uses `t` for every "is this key live?" question in that entry. The
value is part of `get_state()` (after the format marker) and is copied to
both halves by `split_state`; `absorb` takes the larger.

Why not have the gateway check expiry before proposing: the check would be
against applied state that does not yet include entries in flight, so two
`SET NX` on an expiring key could both pass. The log is the only place
every replica sees in the same order.

Reads keep using the serving node's clock (lazy expiry). A follower whose
clock is ahead may report a key absent that a write a moment later still
sees live (the write uses the leader's time). That is the skew window
redis-compatible-kv Requirement 8.3 already documents; it cannot make
replicas diverge, because only `apply()` changes state.

### Float increments

`INCRBYFLOAT` and `HINCRBYFLOAT` must print what Redis prints, and must
agree byte for byte on amd64 and arm64. Redis computes in `long double`,
which is an 80-bit x87 value (64-bit mantissa) on amd64 and IEEE binary128
(113-bit mantissa) on arm64 Linux, and prints `%.17Lf` with trailing zeros
removed. Plain binary64 would print `0.30000000000000004` for `0.1 + 0.2`
where Redis prints `0.3`, so it was rejected; `long double` itself differs
between the two architectures.

The design uses binary128 on both: `long double` on arm64, `__float128`
on amd64 (GCC and Clang both provide it; the arithmetic is libgcc's or
compiler-rt's soft-float, which is IEEE correctly rounded, so `a + b` is
the same bits on both). Parsing and printing do **not** use `strtold`,
`printf` or libquadmath, because that would be two implementations of
the conversion: `services/redis/include/kythira/redis/redis_float128.hpp`
holds one correctly rounded decimal-to-binary128 parser and one
binary128-to-`%.17f` formatter (exact big-integer arithmetic on the
113-bit significand, a few hundred lines), compiled on both. No new
dependency. Golden tests pin replies for a table of inputs, including the
reference server's own test vectors, and run on the amd64 and arm64 CI
legs.

Residual difference (D1): where amd64 Redis's 64-bit mantissa rounds the
17th decimal differently from binary128, Kythira matches arm64 Redis and
not amd64 Redis. The differential suite records which cases those are.

## Component 2: Log-entry format `0x03`

```
byte 0     0x03
byte 1     0x08 (exec)
u16 BE     command id        (stable registry: services/redis/tools/redis_commands.yaml,
                              generated header redis_command_ids.hpp, freshness-checked
                              in CI like kinesis_actions.hpp)
u64 BE     now_ms            (Component 1)
u8         policy bits       bit0 immutable-rule on; bit1 key in mutable prefix (per key, see below)
u32 BE     argc
argc ×     { u32 BE len, bytes }     — exactly the RESP arguments after normalisation:
                                       relative TTLs already absolute, aliases resolved
u32 BE     mutable-key bitmap length, bitmap  (one bit per key argument, Requirement 5)
```

Other `0x03` records:

| Opcode | Record | Used by |
|---|---|---|
| `0x09` | `range_delete { u32 lo len, lo, u32 hi len, hi, u32 max keys }` | prefix delete, flush |
| `0x0A` | `format_gate { u16 level }` | Component 8 |
| `0x0B` | `remove_members { key, u32 n, n × member }` | `SPOP` (leader-picked) |
| `0x0C` | `script { now_ms, u32 body len, body, keys, args, u64 seed }` | phase 2 |

Records `0x01`–`0x07` keep versions `0x01`/`0x02`. A plain `SET` without
options still writes `0x01`, so the sccache workload's log stays
byte-identical and the golden fixtures for it do not change.

The reply produced by `apply()` is encoded as a RESP value (the bytes the
client will see, minus RESP2/RESP3 differences, which are carried as a
small typed reply tree and rendered by the gateway per connection).

## Component 3: Typed value model

```cpp
struct redis_value {
    std::uint64_t _expire_at_ms;                  // 0 = never
    std::variant<shared_bytes,                    // string (today's representation)
                 redis_hash,                      // chunked ordered map field→bytes
                 redis_set,                       // chunked ordered set
                 redis_list> _v;                  // chunked deque
};
```

All three collections are **chunked**: a vector of `shared_ptr<const
chunk>`, each chunk holding up to 128 elements (lists) or a contiguous
byte-ordered run of up to 128 entries (hash, set), plus a small index of
chunk first-keys. This gives:

- O(log n) element lookup, O(1) list end operations;
- copy-on-write per chunk, used both by the MVCC store (Component 6) and by
  the read path: a reader takes a `shared_ptr` to the collection's chunk
  vector under the node lock and encodes after releasing it
  (redis-compatible-kv Requirement 7.3 extended), while a writer replaces
  only the chunks it touches;
- deterministic iteration (byte order; list order).

Size accounting adds each element's bytes plus a fixed per-element
overhead, maintained incrementally in `apply()`.

`WRONGTYPE` is decided in `apply()` for writes and on the serving node for
reads.

## Component 4: Mutability policy

The front end resolves, per key argument, whether the key is inside one of
the user's mutable prefixes, and sets the bitmap in the entry. `apply()`
refuses a mutation of an **existing** key when the immutable bit is on and
the key's mutable bit is off. Deciding in `apply()` closes the race in
which two writers both see "absent" at the gateway. A forged bitmap is not
a concern because only front ends and data nodes (mutual TLS, Component 9)
can propose.

## Component 5: Multi-key planning

The front end routes every key, then:

1. one group → one `exec` entry on that group (it carries every key);
2. several groups, transactions on → a multi-Raft transaction. Each
   participant's prepare evaluates its part against locked state:
   `RENAME a b` is `{read+delete a}` on a's group and `{write b := value}`
   on b's group, the value flowing through the coordinator; `SMOVE` and
   `LMOVE` likewise; `SINTERSTORE` reads its sources at the transaction's
   start timestamp (snapshot build) or under read locks (tier-1 build) and
   writes the destination;
3. several groups, transactions off → `-CROSSSLOT`.

If an `exec` entry reaches a group that, after a split, no longer owns all
its keys, `apply()` refuses it with the existing stale-epoch result and the
front end re-plans (it may become case 2).

**Transactions with typed commands.** Today's transaction intents carry a
replacement value or a tombstone. A typed command in a transaction is
evaluated at prepare against the locked value; the intent holds the
resulting whole value (for collections, the new chunk vector, sharing
unchanged chunks) and the reply. Commit installs the intent. Because the
key is locked from prepare to commit, evaluation at prepare equals
evaluation at commit.

## Component 6: Stores

| Store | Strings | Collections |
|---|---|---|
| `memory` (`redis_kv_state_machine`) | as today | Component 3 in memory |
| `engine` (`persistent_kv_state_machine`, RocksDB) | as today | header row `k\x00` (type, deadline, count, bytes) + element rows `k\x00\x01<field>` (hash/set) or `k\x00\x02<u64 seq>` (list, with head/tail seqs in the header) |
| `file` (`cache_kv_state_machine`) | as today | refused (Requirement 13.3) |
| MVCC (`redis_kv_mvcc_state_machine`) | versions as today | each version holds a chunk vector; unchanged chunks are shared between versions; GC drops versions, and chunks die with their last reference |

The engine's composite keys sort each collection's rows directly after its
header and before the next user key (`\x00` separator; user keys that
contain `\x00` are escaped by the engine key codec, which already has to
round-trip arbitrary bytes). `split_state` for the engine store moves
header and element rows together because the split cut is a user key, and
all of a key's rows sort between the key and its successor.

Snapshots gain a leading marker `KRV3` + `u16 level`. A reader without the
marker parses the old format.

## Component 7: SCAN cursors, prefix delete, usage

**Cursors.** A cursor is `u64 = (front-end index : 14) | (cursor id : 50)`.
The front-end index comes from the layer membership group (or the
configured front-end list); `0` is reserved for "start/done". The front end
keeps `{last key, pattern, type, user, expiry}`. Each call asks the group
owning the next key for one page: up to `COUNT` keys strictly after the
last key, filtered on the data node by pattern, type and the user's
prefixes, and stops at the group's range end; the front end moves on to
the next range only when the page came back short. Pages are read from a
replica at the connection's consistency mode, without a log entry.

A literal prefix in `MATCH` gives a key range `[prefix, prefix+1)`; the walk
starts and ends there.

A cursor presented to another front end is forwarded to its issuer over
the internal link. A dead issuer means `-ERR invalid cursor` (D4).

**Prefix delete.** For each group whose range meets `[prefix, prefix+1)`,
propose `range_delete` bounded to the intersection and `max keys`. `apply()`
deletes up to `max keys` keys in the range in key order and returns the
count and the last key; the front end proposes again from there until a
short count. Deadlines and types do not matter to a range delete. Under the
transaction wrapper, a locked key in the range makes the entry stop before
it and report it; the front end resolves the lock as a plain `DEL` does,
then continues.

**Usage.** A read-only data-layer call over a range returns
`{bucket → (keys, bytes)}` for buckets cut at the requested delimiter and
depth, bounded by a bucket limit (the rest reported as `other`).

## Component 8: Format gate and rolling upgrade

Each binary has a `redis_format_level` (today's level is 2: records
`0x01`–`0x07`; phase 1 is 3; each phase 2 feature with a new record or
field bumps it). Every node reports its level in its health answer and in
the layer membership group.

`KYTHIRA.FORMAT UPGRADE <level>` (admin) on a front end:

1. reads the level of every data node holding a replica of any Redis group
   (from the host's membership) and of every gateway and front end; refuses
   if any is lower, naming the nodes;
2. proposes `format_gate{level}` to every group (and the catalog group in
   phase 2), retrying until each applies;
3. records the level in a cluster setting that front ends read before
   accepting commands that need it.

`apply()` of a gate records the level in the group's state (and
snapshot). A group refuses an `0x03` entry before its gate, which can only
happen through a bug, and a binary whose level is below a gate or record
it meets **stops** with "this log needs Redis format level N; run a newer
build", so an old binary started on a new data directory fails loudly.

New groups created by split inherit the parent's level through
`split_state`.

## Component 9: Layers

### Roles and composition

`KYTHIRA_REDIS_ROLES` parses into a role set; `redis_serving.hpp`
(the daemon's composition root) builds:

- **data**: the multi-Raft host and state machines (today's code), plus a
  `redis_data_service` exposing the data-layer API on the internal listener;
- **front_end**: `redis_front_end` — today's dispatch, authorization,
  planning and transaction coordinator, moved out of `redis_gateway_impl`
  and parameterised on a `redis_data_access` with `local_data_access`
  (in-process host calls, today's code path) and `remote_data_access`
  (route cache + internal link) implementations, chosen per call;
- **gateway**: `redis_gateway` keeps RESP, TLS, auth and connection state,
  and calls a `redis_front_end_access` that is either the in-process front
  end or a pinned remote front end.

A co-located node wires all three in-process: no extra hop, no extra
serialisation. That is what Requirement 16.1 and the measurement of
Requirement 24.4 hold to.

### Internal protocol

The forward link (`redis_forward_link.hpp`) already carries RESP commands
between gateways with a pooled, authenticated connection and the one-hop
rule. The data-layer API and authenticated calls are new internal commands
on the same link:

| Command | Caller roles | What |
|---|---|---|
| `KYTHIRA.CALL <identity> <conn-state> <cmd…>` | gateway | authenticated call to a front end |
| `KYTHIRA.DATA PROPOSE <group> <epoch> <entry>` | front_end, data | propose; not-leader → `-KYTHIRA.MOVED <leader> <epoch>` |
| `KYTHIRA.DATA READ <key> <mode> <op…>` | front_end, data | key or element read |
| `KYTHIRA.DATA PAGE <lo> <hi> <after> <count> <filters>` | front_end, data | SCAN / usage / prefix-delete page |
| `KYTHIRA.DATA ROUTE <key>` / `ROUTES <lo> <hi>` | front_end, data | routes with epochs |
| `KYTHIRA.TXN …` (exists) | front_end, data | transaction participant messages |
| `KYTHIRA.CURSOR <cursor> …` | front_end | forwarded SCAN continuation |

The caller's roles come from its layer identity (mutual TLS SAN
`kythira://redis/<cluster>/<node>?roles=…`). Between co-located nodes
without TLS, today's internal user and secret remain valid and imply the
`data` role only, so they cannot make an authenticated call.

### Connection state on a split gateway

The gateway pins a connection to a front end chosen by affinity
(hash of connection id over live front ends). `MULTI` queues on the
gateway and is sent whole at `EXEC`; `WATCH` sends `KYTHIRA.CALL WATCH` and
keeps the returned watch token in the connection state, which accompanies
the `EXEC`. If the pinned front end fails, the gateway re-pins; a command
that was in flight answers `-ERR outcome unknown, front end lost; it may
have applied`, as the transaction path already does for lost commits.

### Membership and routing

Front ends without `data` use the shared route cache (route = group, key
range, replicas, leader, data-layer addresses, epoch). Data nodes are found
from `KYTHIRA_REDIS_DATA_NODES` (names resolved with `net_resolve`) or the
layer membership group. A stale epoch is answered with the current route.

### Split and merge procedures

| Step | Mechanism |
|---|---|
| split gateway off node N | start gateway-only nodes; drain N's gateway; restart N with `front_end,data` |
| merge gateway back | restart N with all roles; drain and stop gateway-only nodes |
| split front end | start front-end-only nodes (join membership group); drain N's front end; restart N without `front_end` (its gateway now uses remote front ends) |
| split data off node N | `KYTHIRA.EVACUATE N`: per replica add learner elsewhere, catch up, promote, transfer leadership, remove N; restart N without `data` |
| merge data onto node N | restart N with `data`; placement driver adds it as learner of assigned groups; promote |

Each row's reverse is the row read the other way, and every intermediate
state is a valid mixed deployment because the access objects choose local
or remote per call. A `SCAN` cursor survives a front-end drain only if the
drained front end stays reachable until its cursors expire; the drain
waits up to the cursor idle expiry (configurable bound) and then answers
`invalid cursor` for the rest (Requirement 21.5).

## Component 10: Observability

New metric names follow `redis.<thing>` with a `command` dimension where
it applies: `redis.wrongtype`, `redis.mutability_refusals`,
`redis.collection_limit_refusals`, `redis.cross_shard{outcome}`,
`redis.crossslot_refusals`, `redis.cursors_open`, `redis.cursors_expired`,
`redis.prefix_delete_keys`, `redis.format_level{group}`,
`redis.command_time_lag_ms`, `redis.layer_calls{from,to,op}` and their
latency histograms. `INFO commandstats`/`errorstats` are computed from the
same counters per node.

## Component 11: Error table (additions)

| Condition | Wire error |
|---|---|
| wrong type | `-WRONGTYPE Operation against a key holding the wrong kind of value` |
| not an integer / overflow | `-ERR value is not an integer or out of range` / `-ERR increment or decrement would overflow` |
| not a float | `-ERR value is not a valid float` |
| value would exceed max | `-ERR value exceeds the configured maximum of <n> bytes` (existing) |
| collection over limit | `-ERR collection exceeds the configured maximum of <n> <bytes\|elements>` |
| immutable rule | `-ERR value conflict for an existing key` (existing) |
| cross-shard without txn | `-CROSSSLOT Keys in request don't hash to the same slot` |
| cursor gone | `-ERR invalid cursor` |
| before format gate | `-ERR this cluster has not enabled typed values yet (KYTHIRA.FORMAT)` |
| file store | `-ERR this command needs KYTHIRA_CACHE_PERSISTENCE=memory or engine` |
| flush disabled | `-ERR FLUSHDB is disabled on this cluster (KYTHIRA_REDIS_ALLOW_FLUSH)` |
| front end lost mid-command | `-ERR outcome unknown, front end lost; it may have applied` |
| undeclared key in script | `-ERR Script attempted to access a non local key in a cluster node script` (phase 2, Redis's text) |
| missing script | `-NOSCRIPT No matching script. Please use EVAL.` |

## Phase 2

### Component 12: Blocking list commands

The gateway parks the connection (it already handles a connection whose
reply is pending). The front end registers `KYTHIRA.DATA WATCH <key>
<lease> <endpoint>` with the leader of each key's group; the leader keeps a
soft `key → {front end, lease}` table, not replicated. On committing any
entry that names a watched key (a push or not: a wake only leads to a pop
that reads the list), the leader sends `KYTHIRA.DATA WOKEN <key>...` to the
watching front ends. The front end proposes the pop for its oldest parked
client on that key; an empty result re-parks. Leader change: the new
leader has no table, so front ends renew watches on a route change and on
lease timer; after renewing they also re-try a pop once, so a push that
landed during the gap is not missed.

### Component 13: Scripts and functions

- Lua 5.1.5 vcpkg overlay port `vcpkg-overlays/lua51/` (Valkey's
  `deps/lua`, which has Redis's security fixes and read-only tables),
  built with `LUA_NUMBER` binary64, a replaced `lua_number2str` using
  `std::to_chars` (Redis's `%.14g` text, without the C library), saturating
  number-to-integer conversion, one NaN, and no floating-point
  contraction, plus Redis's `cjson`, `cmsgpack`, `bit` and `struct`
  libraries and Valkey's `fpconv_dtoa` for `redis.call` number arguments
  (shortest round trip). The overlay's README lists each difference it
  removes; `lua_sandbox_determinism_test` holds amd64 and arm64 to one
  golden. The sandbox itself is `kythira/redis/lua_sandbox.hpp`: one
  fresh interpreter per run, Valkey's global allow list minus
  `loadstring`/`load`, read-only globals and libraries, bytecode refused.
- **Single-shard** (`script` record, opcode `0x0C` under version byte
  `0x05`, so it needs format level 5 and a build without Lua stops at
  level 4): the front end resolves `EVALSHA`/`FCALL` to the body, checks
  all declared keys route to one group, and proposes the body, keys, args,
  `now_ms`, a seed the front end draws, the policy bits, the instruction
  budget, the memory cap and the value and collection limits, so every
  replica runs with the same inputs whatever its own configuration.
  `apply()` runs the script in a fresh sandbox with `redis.call` bound to
  the state machine's own command evaluator (the same code `exec` uses:
  argv is normalized into an `exec` record as the front end would),
  writes buffered in an overlay. As in Redis, the writes are committed
  when the script returns or raises an error, and discarded only when a
  budget stops it. Budget: `lua_sethook` count hook every 1000
  instructions against a fixed instruction budget, and a counting
  allocator with a fixed cap; both deterministic. Read-only and keyless
  scripts run on the front end, read-only ones reading each key from the
  group's current state as they call it, and a script inside `MULTI` runs
  against the transaction's view.
- **Cross-shard**: the front end opens a transaction, runs the script with
  `redis.call` bound to the transaction's view (the same `redis_txn_view`
  `EXEC` uses): reads go through the transaction, writes are buffered in
  the view; at script end the coordinator commits each changed key's
  resulting value. Retries re-run from scratch. As built (task 27) the
  reads are validated rather than locked: where the build offers it the
  transaction is `serializable`, so a key the script read that changes
  before the commit aborts it (the optimistic form of a locked read, same
  outcome), and the coordinator's own retry is off because it would
  resend writes computed from stale reads. A build without snapshot
  isolation runs at the connection's isolation, like `EXEC`. `SCRIPT KILL`
  sets a kill flag on every script running on the front end; all of them
  buffer their writes, so none is unkillable.
- Function libraries live in the catalog group (Component 15), section
  `library`, keyed by library name with the code the client loaded as the
  value. Each front end rebuilds its library index once per catalog
  version that changes it (loading each library in a sandbox to learn its
  functions and flags), and a `FUNCTION` write replies only once every
  peer has refreshed to the new version. As built (task 28) a single-shard
  `FCALL` entry is the `script` record with a trailing function name: it
  carries the library body (without its `#!lua` header) and the function
  to call, so `apply()` loads the library, then calls the function with
  `KEYS` and `ARGV`, never touching catalog state. The catalog version is
  not carried: the body is self-contained, so the version would add
  nothing replicas could disagree on. `FCALL` takes the same split as
  `EVAL` (one group logged, several in a transaction, read-only and
  keyless on the front end); `allow-cross-slot-keys` is accepted and
  several groups take the cross-shard path with or without it;
  `no-cluster` is refused, as Redis Cluster refuses it. Function names
  match without case, as in Redis. `FUNCTION DUMP` is Kythira's own
  payload (`KYFN`, a version byte, the library codes, a checksum), not
  Redis's RDB encoding, so it restores into Kythira only.

### Component 14: Pub/sub and keyspace notifications

- Classic channels: each gateway publishes its channel and pattern
  interest (bloom filter + exact set when small) into the layer membership
  group as soft state; `PUBLISH` on any gateway sends the message over the
  internal link to gateways whose interest matches (or to all gateways
  without the group). No Raft.
- As built (task 29): subscriptions are a per-gateway registry
  (`redis_pubsub.hpp`), and `PUBLISH` uses the broadcast form even when the
  membership group exists: the message goes, batched and in order, as
  `KYTHIRA.PUBLISH <origin> <channel> <message>...` on the internal link to
  every gateway the node knows (membership gateways, catalog peers, the
  gateways of its groups' members), and each receiver delivers to its own
  subscribers or drops it. The interest table is not built: the member
  record in the shared layer membership group has no field for it, and
  adding one changes that group's encoding for every module. A message no
  subscriber wants therefore costs each other gateway one internal
  message, batched with the rest; the interest filter can come later
  without changing what clients see. The origin token lets a gateway drop
  its own message reaching it under another of its addresses. The outbound
  queue is bounded (64 MiB) and drops past it, so delivery stays at most
  once. Channel grants follow Redis 7 (`resetchannels` by default,
  `PSUBSCRIBE` needs the literal pattern); a sweep on every ACL change
  disconnects subscribers that lost a channel. A pub/sub command inside
  `MULTI` is refused rather than queued.
- Sharded channels: the channel name routes like a key. Gateways register
  `KYTHIRA.DATA SUBSCRIBE <channel> <lease>` with the group leader; the
  leader keeps a soft table and fans `SPUBLISH` out to registered gateways.
- As built (task 30, sharded half): the registration is
  `KYTHIRA.DATA SSUBSCRIBE <channel> <lease-ms> <endpoint> <count>`, where
  `count` is the gateway's subscriber count for the channel and 0
  withdraws; `SPUBLISH` from a gateway that does not lead the group is
  `KYTHIRA.DATA SPUBLISH <channel> <message>` to the leader, which
  answers with the summed counts so the reply matches a Redis Cluster
  shard's. The leader's own subscribers get the message at once; other
  gateways get it as `KYTHIRA.SPUBLISH <channel> <message>` through the
  same bounded outbox and sender thread as classic messages, addressed to
  the one gateway. The first registration is synchronous, before the
  `SSUBSCRIBE` confirmation, so a publish that follows it is not missed;
  the sender thread renews at a third of the lease (30 s), re-registers on
  a leader change it observes, retries failed registrations and withdraws
  channels no longer held. A gateway's `SSUBSCRIBE` naming channels of
  two groups is refused with `CROSSSLOT`.
- As built (task 30, notifications): the setting is the catalog's
  `notify-keyspace-events` entry, written by `CONFIG SET` (shipped with
  this one parameter; the parameter table is task 45) and read by each
  front end's pub/sub sender thread whenever the catalog version moves,
  into one atomic flag word the write path checks. Emission is not in the
  state machine's apply loop: the front end that committed a write on its
  group's leader (`submit`, and `KYTHIRA.DATA PROPOSE` on a data node)
  derives the events from the log record and the reply `apply()`
  returned (`redis_notify.hpp`), the same point the blocking commands use
  to wake watchers, so followers never emit and apply stays free of
  front-end state. A `del` after an emptying pop is decided by a lookup on
  the leader's replica, and the sweep and eviction passes name the keys
  that are gone after their entry commits. Keyspace channels go both as
  classic messages (the broadcast path, so `SUBSCRIBE`/`PSUBSCRIBE`
  clients see them, as Redis clients expect) and through the leader's
  shard table; `__keyspace@<db>__:<key>` routes as `<key>` for
  `SSUBSCRIBE`, so a shard subscriber of one key's events gets them with
  no broadcast. Keyevent channels are classic only. Script and
  cross-shard transaction writes, `m` and `n` are not emitted yet.
- Keyspace notifications: when enabled (setting in the catalog group,
  read into each data node), the leader's apply loop enqueues events after
  applying each entry, and a sender thread publishes them as sharded
  messages on `__keyspace@0__:<key>` / `__keyevent@0__:<event>`; the
  latter are classic channels and go through the classic path.

### Component 15: Catalog group and replicated ACL

One Raft group of the Redis module (fixed id inside the module's group
range, service-colocation Requirement 4) on data nodes, created by the
format gate that enables it. State: users (Requirement 33), function
libraries, notification flags, keyspace mode and migration state, cluster
settings. Front ends and gateways watch it through a versioned
`KYTHIRA.DATA CATALOG SINCE <version>` long poll. The file-based ACL
loader becomes the bootstrap importer.

As built (task 31): users are the catalog's `user` section, one record per
user holding its ACL file line (`redis_acl_admin::user_line`, which
`redis_acl::parse` reads back), so the stored form and the file form are
the same text and `ACL SAVE`/`LOAD` are a join and a split. `ACL SETUSER`
reads the user's line, applies the rules (`redis_acl_admin::setuser`,
hashing `>password` with PBKDF2 there), checks that the whole table still
parses, and writes it with the catalog's compare-and-set version,
retrying on a conflict; the catalog write already waits for every peer's
`KYTHIRA.DATA CATALOG REFRESH`, whose handler installs the new table
before answering, so the reply follows every node's install. Installing
bumps a generation counter; a session whose generation is older re-reads
its identity at its next command, so `off` and `DELUSER` reach
connections already logged in. The import marker is the setting
`kythira-acl-imported`, written in the same batch as the file's users
(with the version expected, so two nodes starting at once import once);
the internal user is never stored, each node adding its own from the
secret. `off` is stored as the word `kythira:off`, keeping the secret. The
`ACL LOG` is a per-front-end ring of 128 entries fed where `audit()` and
`authorize()` refuse. Tested on a co-located cluster (each node its own
table) in both directions; the split-cluster case reuses the same catalog
refresh path the split catalog tests (task 23) already cover.

### Component 16: Slot keyspace and the Cluster protocol compatibility mode

The Cluster protocol exists for clients that will not connect without it
and for optional client-side routing; Kythira's scaling does not depend on
it (Requirement 34).

As built (task 32, first half): the protocol over the ordered keyspace.
The gateway the client reached answers `CLUSTER` itself (it is the one
that knows its own address, so a split layout's front end is not asked)
as a one-node cluster owning slots 0-16383, naming its advertised address
or `KYTHIRA_REDIS_CLUSTER_ANNOUNCE`; node ids are SHA-1 of the member id.
This is correct rather than a stopgap: any gateway answers any key, so
"everything to the gateway you reached" is a true topology, and a client
seeded with a load balancer's address spreads over all gateways. The
one-slot rule is checked once per command at the front end's dispatch
(`cluster_slot_refusal`, keys from the registry's key triple or a
movable command's `numkeys`), and again in `authorize()` for the keys a
script's `redis.call` names; a session remembers its MULTI's slot. What
follows (the slot keyspace, per-range topology, `-MOVED`, `-ASK`) is the
second half.

As built (task 32, second half): the slot keyspace keeps every key as the
client wrote it everywhere above the shard map. `multi_raft_config`
gains `routing_key`, a key's shard-map position, applied only where a key
meets the map (resolve, routing, transaction-key admission, the
partitioner's range check, the load sampler and buckets). Commands,
transaction envelopes and intents, the `KYTHIRA.DATA` wire and replies
are unchanged. Each state machine orders its map by `redis_key_order`
(slot, then bytes), so a split at a slot boundary cuts the map where the
range is cut, and the transaction layer slices its maps by the
partitioner's `position_of`. Scans walk positions (a page's `_last` is a
position). A range delete visits every group by a locator key of its
first slot and repeats until short, since a byte range is spread over
every slot. `CLUSTER SLOTS` maps each group to its leader's gateway,
taken from the membership directory, else the forwarding endpoint.
`-MOVED` comes from the gateway the client reached
(`KYTHIRA_REDIS_CLUSTER_REDIRECTS`). The slot keyspace's initial groups
use local ids from 2^40+1. Only the in-memory store, on data-role nodes,
supports it. `-ASK` is not built: a gateway serves a moving range
itself.

A second multi-Raft host of the Redis module (its own sub-range of the
module's group ids), whose routing key is `u16 BE slot || key`. Its
split policy rounds every cut down to a slot boundary. The front end
answers `CLUSTER SLOTS`/`SHARDS`/`NODES` by mapping each group's slot range
to gateways: in a co-located layout, the gateway on the leader's node is
primary and gateways on follower nodes are replicas; in a split layout,
the gateways in the leader's placement group. Node ids in `CLUSTER NODES`
are stable 40-hex ids derived from Kythira node ids.

Keyspace migration (`KYTHIRA.KEYSPACE MIGRATE TO slot|ordered`): the
catalog records `migrating`; front ends read from the target first, then
the source; writes go to the target and delete from the source in one
transaction; a background copier moves keys in batches in transactions;
when the source is empty the catalog records the cut-over. The reverse is
the same procedure with the roles swapped.

Task 33 design (Clark, 2026-12-03: one transaction per move, as above):

- **Two hosts.** A data node built with the slot keyspace runs the
  ordered host (its existing group ids) and the slot host (local ids from
  2^40+1, its own transport view), whichever is active. The idle one has
  no groups until a migration founds them.
- **The move.** Every move of a key is one transaction: read the
  source's value, put it in the target, delete it from the source. It
  runs only if the key is still in the source. The copier moves keys in
  batches. A front end moves a key before it writes it ("promote, then
  write"), so the write itself is an ordinary command on the target, and
  the source only ever loses keys. Reads go to the target, then to the
  source. A key is in at most one of them once its move commits, so the
  two reads never disagree.
- **Transactions across hosts.** The coordinator's keys carry a
  keyspace tag byte (`0` ordered, `1` slot). The gateway's participant
  client strips the tag and sends to that keyspace's host. Each host's
  transaction layer stores keys without the tag (so a plain write still
  conflicts with an intent on its key), except a record's primary, which
  keeps its tag. A host's resolver sends a check for a primary of the
  other keyspace through `multi_raft_config::foreign_txn_send`.
- **Catalog.** The `keyspace` section holds `active` (ordered | slot)
  and, during a migration, `target` and `state` (copying | cut-over).
  Front ends follow it by catalog version. They refuse to route with a
  version older than one they have seen, and they move to promote-then-
  write only after the catalog says `copying`, which waits until every
  front end has reported that version (the layer membership's loads), so
  no plain write lands in the source once copying starts.
- **Cut-over.** When the source holds no keys, the catalog records
  `active = target`, front ends stop reading the source, and the source's
  groups are removed. `KYTHIRA.KEYSPACE MIGRATE TO ordered` runs the same
  procedure back. `KYTHIRA.KEYSPACE STATUS` reports the state and the
  copier's progress, and `ABORT` before cut-over stops the copier. The
  keys already moved stay in the target, and both keyspaces keep serving
  reads until a later migration finishes.

As built (task 33): a key of the other keyspace travels as
`"\xff\xffkythira-keyspace:" || u8 keyspace || key`
(redis_txn_keyspace.hpp) rather than a tag byte on every key, so each
host's own keys, intents and records keep exactly the bytes they had.
Reads move their keys too ("promote" covers every command), which gives
the target-then-source read with one code path. The source's removal is a
`KYTHIRA.KEYSPACE MOVEOUT` exec record that the store refuses at prepare
once the key has left. The plan has four states (`founding` before any
node serves the target, then `switching`, `copying`, `paused`), and the
cut-over runs on whichever node's copier first counts the source empty.
Whole-keyspace reads (SCAN, KEYS, DBSIZE, RANDOMKEY, INFO) walk the source
and then the target: keys only move source to target, so a key moved
mid-walk lands where the walk has not been. A SCAN cursor records its
keyspace and the ones it finished; `KYTHIRA.DATA PAGE` gains an 11th
argument naming the keyspace when the node runs both hosts. A front end
without data runs both hosts too, empty, and names the keyspace in each
`KYTHIRA.DATA` call (a last argument). Catalog writes do not wait for
it, so it checks its catalog copy before each command, and once moves
start the data nodes refuse any source read or write that is not a
move's own `MOVEOUT` (a front end that has not switched yet). Calls
naming no keyspace (older or one-host front ends) are refused while keys
move or after a cut-over to the keyspace the node was not started with.

## Phase 3

### Component 17: New value types

`zset`, `stream`, and the Redis 8 types join `redis_value`'s variant, each
chunked and copy-on-write like Component 3:

- **zset**: chunks ordered by (score, member) plus a member→score index
  (an ordered map of member to chunk position), so `ZSCORE` is O(log n) and
  rank queries walk chunk counts kept in the chunk index.
- **stream**: chunks of up to 128 entries in ID order with tombstones;
  consumer groups hold `last_delivered_id`, a PEL ordered by ID
  (`{id → consumer, delivery time, delivery count}`) and per-consumer
  PEL views; delivery times are command times.
- **HyperLogLog** and **bitmaps** stay `string` values in Redis's own byte
  formats; their commands are string commands.
- **JSON**: a tree with copy-on-write nodes; **Bloom/Cuckoo/CMS/Top-K/t-digest**:
  fixed layouts as strings-with-type; **vector sets**: HNSW graph with a
  per-insert seed; **time series**: chunks of (timestamp, value) with
  labels in a per-group label index, compaction rules as series metadata.

The engine store gets a row layout per type (header row + element rows, as
Component 6), and each type adds a format gate level.

### Component 18: Databases and key spaces

The Redis module's group range is divided into key spaces: ordered db 0
(today's), ordered dbs 1-15 created on first `SELECT`, and the slot keyspace
(Component 16). The catalog group holds `db index → key space id`.
`SWAPDB a b` swaps two catalog entries in one catalog entry; front ends
read the mapping by catalog version and refuse to route a command with a
mapping older than one they have seen. `MOVE` is a transaction across two
key spaces' groups.

As built (task 44, first part): `SELECT` and a key space per database on
the in-memory store's data nodes.

- **Hosts and ids.** Each key space is a multi-Raft host of its own,
  made on a node the first time the catalog lists groups for it
  (`redis_gateway_config::_database_host`, which the daemon implements
  and ticks). Key space `k` (1-15) takes local group ids `[2^39 + k *
  2^34, 2^39 + (k + 1) * 2^34)` through a mux view of its own; the
  ordered keyspace's view now stops at local `2^39 - 1`, below them, and
  the slot keyspace keeps `2^40` up (`redis_databases.hpp`).
- **Catalog.** The `keyspace` section's `db.<n>` entries map a database
  to a key space (absent: `n` itself) and `space.<k>` lists key space
  `k`'s groups in the migration plan's line format. The first `SELECT`
  of a database whose key space has none writes one group over the whole
  key range on database 0's first group's voters (a race between two
  gateways founding at once leaves the first write standing), waits for
  it to elect, and gates it at the cluster's format level. Every node's
  `database_sync` (each maintenance pass and each catalog refresh) makes
  the host, founds its replicas, and teaches a node outside the group
  the route.
- **Format level 15** (`k_redis_database_level`) guards it: it adds no
  record, but a node below it knows neither the catalog entries nor
  `KYTHIRA.INDB`, so `SELECT` of any database but 0 waits for every node.
- **Routing a command.** The session keeps its database; the gateway sets
  a thread-local scope (`redis_gateway_detail::t_database`) for the
  command, and `data()` and `data_of()` answer that key space's data
  layer while it is set, so no handler changes. A forward to another
  gateway is wrapped in `KYTHIRA.INDB <space> …`, which sets the same
  scope there; naming the key space rather than the database keeps a
  forward exact across a later `SWAPDB`.
- **Left for the later parts:** `MOVE`, `COPY … DB`, `SWAPDB`, `SELECT`
  in `MULTI` and scripts, front ends without data and the engine store
  (one database directory per node).

As built (task 44, second part): every database maintained and
transactional.

- **Transactions.** A key space's host gets a transaction forwarder that
  sets the key space's scope before `txn_send`, since its resolver
  thread has none; the coordinator runs on the command's thread, so its
  reads, routes and sends already honour the scope. The timestamp
  oracle stays key space 0's: `txn_allocate_timestamps` clears the scope,
  and snapshot-isolation hosts forward to it.
- **Maintenance.** `run_maintenance` runs the per-group work
  (`maintain_groups`: sweeps, eviction, the `noeviction` budget) once per
  key space under its scope, with the led bytes summed over all of them
  first, since `maxmemory` is the node's. Follower touch advisories stay
  key space 0's.
- **`FLUSHALL`** deletes the connection's key space, then each other one
  this node has a host of (every founded key space has one on every data
  node). **`INFO`** runs outside any scope and walks each database's key
  space for its `dbN` line. **Notifications** publish on the channel of
  the database mapped to the scope's key space (`current_database`).
- `KYTHIRA.KEYSPACE MIGRATE TO slot` is refused once any `space.<k>`
  entry exists (Requirement 43.3).

As built (task 44, third part):

- A transaction names a key of another database's key space with the
  foreign-key prefix of task 33 and a tag byte `0x10 + k` for key space
  `k` (`redis_space_keyspace`). A transaction begun in database `d` runs
  in the frame of its key space's tag, so its own keys stay bare; a peer
  is always told the key space (`KYTHIRA.TXN SENDTO space<k>`), which
  names a host whatever database the peer's thread is in. Key space 0
  has two names, `ordered` (its host's own frame) and the tag of space 0;
  `redis_txn_keyspace::same_host` treats them as one, and in a tag's
  frame a key prefixed `ordered` means key space 0, never the thread's.
- Every database's host checks a primary of another key space through
  the gateway (`set_foreign_txn`), and key space 0's host too once any
  other database exists.
- `MOVE` and `COPY … DB` read the source and the destination in one
  transaction and write the source's whole entry (`redis_txn_write_record`)
  under the destination's tag, deleting the source for `MOVE`.
  `move_from`/`move_to`/`copy_to` notify in each key's database.
- `SWAPDB` founds both key spaces, then swaps `db.<a>` and `db.<b>` in one
  catalog batch conditional on the version it read. A command runs in the
  key space its database mapped to when it started, so one in flight
  across a swap completes in the database it began in.

As built (task 44, fourth part):

- `EXEC` keeps one transaction view per key space it touches, all over
  one coordinator: the view of the database `EXEC` began in names keys
  bare, the others name them under their tag. A queued `SELECT` moves
  the later commands to another view and database scope; `MOVE` and
  `COPY … DB` put the source's entry in the other view. The connection's
  database changes only once the transaction commits.
- A peer's command (internal session) is never mapped through this
  node's database numbering: without `KYTHIRA.INDB` it is key space 0's,
  since after `SWAPDB` the two nodes may map numbers differently for a
  catalog refresh.
- Catalog syncs and founding run under a cleared database scope: under a
  database's scope `ordered` names that database's host, which a node
  with both keyspaces would otherwise have made its serving host.
- Scripts stay in database 0's numbering of their own key space (no
  `SELECT`), and front ends without data, engine nodes and the
  disk-backed cache serve database 0 only.

### Component 19: RDB value codec

`redis_rdb.hpp` reads and writes the RDB value encodings of RDB versions
9-12 (Redis 7.0-7.4, Valkey 8): strings (raw, int-encoded, LZF), listpack,
quicklist 2, intset, hash/zset/set listpacks, stream listpacks v3, and
refuses module type `0x07` except Requirement 48's types. `DUMP` and
`RESTORE` wrap one value with the 2-byte RDB version and CRC64 footer, and
`MIGRATE` sends `RESTORE` to the target. Whole-file RDB reading and
writing, `REPLICAOF` and serving `PSYNC` are built on this codec by
`.kiro/specs/redis-migration-tooling/`.

### Component 20: Memory policies

Each data node divides `maxmemory` among the groups it leads by their
`approximate_size_bytes()`. `noeviction` is evaluated in `apply()`: an
entry that would grow its group past the group's budget, recorded in the
group state by a leader-proposed `budget` entry when it changes, applies
as `-OOM` with no change. The other policies run on the leader's policy
tick: victims come from leader-local LRU clocks and LFU counters (Redis's
logarithmic counter and decay), fed by the leader's own reads and by
followers' batched `touch` reports, and are proposed as `evict` entries.

As built (task 47, first part): the eviction policies. `maxmemory` and
the policy parameters are catalog settings every node reads when the
catalog moves on. The leader's statistics (redis_memory_policy.hpp) keep,
per group, the existing exact LRU order, Redis's 8-bit LFU counter with
its decay, and the keys again in a vector for random draws; reads and,
while `maxmemory` is set, writes update them, and a new leader seeds the
keys nobody touched behind the ones touched. The LRU policies walk the
order from its cold end; LFU, random and TTL take the best of
`maxmemory-samples` random keys per victim (keys a volatile policy cannot
take are drawn again, within a bound). A group's budget is
`min(KYTHIRA_REDIS_MAX_SHARD_BYTES, its share of maxmemory)`, so the old
shard budget keeps working alongside.

As built (task 47, second part): `noeviction` is format level 14
(`k_redis_memory_level`). The leader proposes an internal exec record
`KYTHIRA.MAXMEMORY <budget>` (id 325, never served) carrying the group's
share of `maxmemory`, or 0 for none, when the share starts or stops
refusing or moves by more than a sixteenth (`redis_memory::budget_moved`),
so shares that move with every write do not flood the log. Each store
keeps the budget in its snapshot head (memory and multi-version stores
after the fences, engine store in its meta record), each split child
keeps it, and a merge takes the larger one until the leader proposes
anew. `apply()` refuses a growing record (plain `set`, `put_chunk`, a
script, an exec record of a `denyoom` command) while the store's counted
bytes are over the budget: a plain record answers the marker byte `O`,
which the front end turns into `-OOM`, an exec or script record the
`-OOM` reply itself. Because the decision is in `apply()` from replicated
state, every replica refuses the same entries. Cross-group transactions
are not refused.

As built (task 47, third part): followers queue the keys of the reads
they serve and send them to each leader with the existing `touch` batch
(`KYTHIRA.ADVISE`) whenever an eviction policy is set, not only when the
build cache's advisory hooks are; an advisory without hooks carries an
empty payload, which a receiver's hooks ignore. A batch holds each key
once, so a follower's reads count at most one access per key per tick.
`OBJECT FREQ`/`IDLETIME` on a follower forward to the leader. `CLIENT
NO-TOUCH` is a thread-local flag set for the duration of each command of
such a connection, `TOUCH` excepted, which every statistics update checks.

### Component 21a: Persistence commands

As built (task 48): `SAVE`, `BGSAVE` and `BGREWRITEAOF` call each local
replica's `create_snapshot()`, which snapshots and compacts the log (or,
for a persistent store, compacts behind the durable index), on this node
and, through `KYTHIRA.CLIENTS SNAPSHOT`, on every peer the pub/sub fan-out
reaches (every gateway and every node holding a replica). The Raft node
records the wall-clock time of each snapshot (`last_snapshot_unix_ms`,
its construction time before any), and `LASTSAVE` is the minimum over
every replica (`KYTHIRA.CLIENTS LASTSAVE`). One background job runs at a
time per gateway, as Redis forks one child; `BGSAVE SCHEDULE` and a
`BGREWRITEAOF` during a `BGSAVE` run after it.

### Component 21: Server surface

`CONFIG` parameters live in a generated table
(`services/redis/tools/redis_config_params.yaml`: name, class
mapped/emulated/inert, type, default, Kythira setting); `CONFIG SET` of a
mapped or emulated parameter is a catalog entry. `CLIENT LIST|KILL|PAUSE`
fan out to gateways through the layer membership group. Tracking: the
front end keeps `key → {gateway, client ids}` for default mode and prefix
lists for `BCAST`, subscribes to sharded notifications for tracked keys,
and pushes invalidations through the client's gateway; on a route change
for a group it sends a flush (`null` invalidation) to every client tracking
keys of that group. `MONITOR` connections register with every front end,
which stream redacted command lines.

As built (task 45, first part): `TIME`, `LOLWUT` (Redis 5's and 6's
pictures, ported by algorithm and checked against fingerprints of Redis's
own drawing code), `LATENCY` (a per-front-end monitor with Redis's 160
one-second slots, events `command` and `fast-command`, threshold
`KYTHIRA_REDIS_LATENCY_MONITOR_THRESHOLD_MS` until the parameter table
maps `latency-monitor-threshold`), `MEMORY STATS|DOCTOR|MALLOC-STATS|PURGE`
and every `INFO` section, whose missing fields are filled from a table of
Redis 7.4's (`redis_info_fields.hpp`). `WAITAOF` answers at once with the
followers a quorum holds in the smallest group this node routes to, not
the connection's last write's group (D18's per-group count): a front end
does not track which group a connection last wrote, and a write is on a
quorum of every group it touched before its reply, so the smallest
group's quorum is what any write is guaranteed.

As built (task 45, second part): `CONFIG` over Redis 7.4's 188 parameters,
generated from `redis_config_params.yaml` (taken from config.c's
`static_configs` and `CONFIG GET *` on a fresh server) by
`tools/gen_redis_config.py`. A value is checked by Redis's rules
(`memtoull`, `string2ll`, the percent and octal forms, enums, and the
special setters of `save`, `client-output-buffer-limit`,
`oom-score-adj-values`, `latency-tracking-info-percentiles` and
`notify-keyspace-events`), which 2,563 recorded `CONFIG SET` answers of
Redis 7.4 confirm (`golden/redis/config_vectors.txt`). The catalog stores
the printed form under the parameter's name in the `setting` section;
every node reads it with the notification flags when the catalog version
moves, into run-time settings that the slow log, the latency monitor, the
connection limit and the idle timer read. Parameters a node cannot change
at run time (its listeners, its files, limits fixed at start) are marked
`set: no` and refused as immutable.

As built (task 45, third part): `CLIENT LIST` and `KILL` fan out to the
gateways a node knows (its peers, the layer membership group's gateways
and those of the nodes holding its groups, as pub/sub's broadcast does)
with `KYTHIRA.CLIENTS LIST|KILL`, which a gateway answers from its own
connections. Client ids are `counter << 12 | node`, unique across the
cluster, so an id names one connection. Each connection keeps a record
of what its last command left (name, user, protocol, `MULTI` and `WATCH`
counts, flags), refreshed around each command, which any thread reads.

As built (task 45, fourth part): `MONITOR` lines are made at the
connection's gateway, where every client command ends, rather than at
each front end, so a command forwarded to a front end on another node is
shown once, with the client's own address. Each gateway writes its lines
to its own monitors at once and keeps a bounded backlog (16 MiB, oldest
dropped) per monitoring gateway, which collects it with `KYTHIRA.CLIENTS
MONITOR <token>` ten times a second while it has monitors; a backlog
nobody collected for 5 seconds is dropped, so a gateway that stops
monitoring or goes away costs the others nothing. Pulling needs no
address for the monitoring gateway and no registration protocol; the
price is up to a tenth of a second of delay for other gateways' lines,
and time order only within one collection. The commands a script calls
run at the data node's applier, not at a gateway, and are not shown
(Redis shows them as `[0 lua]`).

As built (task 45, fifth part): `SHUTDOWN` calls a hook the node's
`main` sets to its stop signal, so it stops exactly as `SIGTERM` stops
it; where the Redis module runs inside another host process the hook is
unset and `SHUTDOWN` is refused. `FAILOVER` asks the host for a
leadership transfer of each group the node leads (Raft's `TimeoutNow`),
to the voters in turn, and waits for each within the timeout. `DEBUG`
follows D19 with a table of Redis 7.4's subcommands, each served, inert
or refused (redis_debug.hpp); `OBJECT` builds Redis's line from
`OBJECT ENCODING`, `OBJECT IDLETIME` and `DUMP`'s length.

As built (task 45, last part): the three client libraries' own tests of
these commands run in the client-suite job, and what they found is
fixed. `SLOWLOG` logs itself and keeps a container command's subcommand
(`CONFIG SET`), as Redis does; values stay redacted. `COMMAND LIST`
takes `FILTERBY`. `INFO`, `TIME`, `COMMAND`, `LOLWUT` and `CONFIG GET`
read only the node's own state, so they queue in `MULTI` and answer at
`EXEC`. Left out, with reasons in the lists: `CLIENT TRACKING` (task
46), `LASTSAVE` (task 48), tests that create users (the run reads an
ACL file), `WAITAOF` with no replicas (D18 counts Raft followers), and
`COMMAND GETKEYSANDFLAGS`'s per-key flags, which follow the command's
read or write access rather than Redis's key specifications.

As built (task 46): tracking registers before it reads rather than
subscribing to notifications. Before a tracking connection's read-only
command (a transaction's at `EXEC`, a script's declared keys) runs, its
gateway registers each key it has not registered yet with the key's
group leader (`KYTHIRA.DATA TRACK <lease> <gateway> <keys>`, answered
per key with the group and the leader's term); a write the read did not
see is then one the leader will report. The leader keeps a soft,
unreplicated table of `gateway -> group -> (term, keys)` and `BCAST`
prefixes with a 10-second lease, and after each commit (writes, the
expiry and field sweeps, evictions, range deletes as a flush) sends
`KYTHIRA.CLIENTS INVALIDATE KEYS|FLUSH` to each gateway that registered
a written key, in one batch per gateway per round, or calls its own
gateway directly. A registration lasts until its lease rather than until
the first invalidation, so a key read again needs no new call. The
gateway keeps Redis's table of which connections hold which keys and
forgets a key once it sent the invalidation, as Redis does, so a
connection hears of a key once per read. Every second it renews with
each leader, naming each group's term; a leader that no longer leads the
group under that term, or does not answer, makes the gateway invalidate
every key it tracked on the group (D17), and so does a new leader in its
routes, checked ten times a second. This sends the group's keys rather
than a `null` flush, which would also drop keys of other groups. `BCAST`
prefixes go to every node the gateway knows, since any of them may lead
a group with a key under one. A key whose registration failed, or that
was invalidated or flushed while the read ran (the read may have seen
either value), is invalidated right after the reply. The cost of the
design is a synchronous call to the leader on a connection's first read
of a key on another node, against the stale entries a subscription
could not rule out.

### Component 22: Redis 8 types

Each type is a command family registered in the command registry with its
own record arguments, so all go through `exec`. Vector set inserts carry
`seed = H(group, index)` and use a scalar distance kernel compiled with
`-ffp-contract=off`; the graph's level draws use the seed. Time series
retention is applied by the leader's sweep with the compare-the-deadline
rule per chunk.

## Testing strategy

| Layer | Tests |
|---|---|
| codec | golden bytes for every record and snapshot format; fuzzing the `exec` decoder |
| state machine | per-command `apply()` tests; command-time floor; determinism (two replicas, random streams, identical `get_state()`); split/absorb with collections; MVCC chunk sharing and GC |
| gateway/front end | in-process cluster tests for each command; multi-key single/cross group; CROSSSLOT; cursors across splits; prefix delete with locks |
| differential | seeded command generator → Redis 7.2 and Valkey 8 containers and Kythira; compare replies (RESP2/RESP3) modulo D1–D11 |
| clients | redis-py, go-redis, ioredis test subsets in containers |
| linearizability | history checker on counters, locks, lists, hashes under kills and partitions |
| upgrade | mixed-version cluster; format gate; old binary refusal |
| layers | migration path tests (Requirement 24), docker-chaos full path, co-located measurement |
| AWS | recorded ElastiCache/MemoryDB transcripts in CI; dispatch-only real-cloud bundle |
| migration in/out | in `.kiro/specs/redis-migration-tooling/` |

The command generator is shared by the differential suite, the
linearizability check and the AWS recordings, so one recording format
(`services/redis/tests/differential/recs/*.json`, command, RESP2 reply,
RESP3 reply, server, version, date) serves all three.

## Decisions and trade-offs

- **Verbatim replication with command time**, rather than effects
  replication. Effects would need the leader to evaluate against state
  that includes in-flight entries, which Kythira's apply model does not
  expose. Command time keeps `apply()` pure at the cost of one u64 per
  entry.
- **One general `exec` record** rather than a record per command: one
  decoder, one golden format, and new commands need only a registry entry.
  The cost is a few bytes of argc/lengths per entry.
- **Chunked collections** rather than plain `std::map`: one structure
  serves copy-free reads under the node lock, MVCC sharing and transaction
  intents.
- **Cursor state on the front end** rather than encoding the position in
  the cursor: clients parse cursors as integers, and a key does not fit in
  64 bits. The price is D4.
- **Layers over the forward link** rather than a new RPC stack: the link
  already has pooling, limits, auth and the one-hop rule, and keeping one
  transport is what lets co-located and split nodes mix.
- **Lua 5.1 overlay** rather than vcpkg's `lua` (5.4) or LuaJIT: Redis
  scripts depend on 5.1 semantics, and LuaJIT's JIT makes the instruction
  budget non-deterministic.
