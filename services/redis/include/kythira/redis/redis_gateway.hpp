// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0
#pragma once

/// @file redis_gateway.hpp
/// @brief The Redis-compatible front end over `multi_raft`
///        (.kiro/specs/redis-compatible-kv/ design Components 5-9).
///
/// A `redis_gateway` owns the listening sockets, the per-connection RESP
/// state, authentication/authorization, the read and write paths onto a
/// `multi_raft<Types, std::string, std::uint64_t>` host, expiry and
/// eviction proposals, and one-hop forwarding to the shard leader's gateway.
/// It changes nothing in the consensus core: every write is a
/// `submit_command`, every read is a `with_state_machine`.
///
/// Threading model. Boost.Asio drives the sockets on `_io_threads` threads.
/// Command execution blocks — a write waits for commit, a forward waits for
/// the peer — so it never runs on an I/O thread: each connection hands its
/// queued commands to a worker pool, one job per connection at a time, which
/// keeps replies in command order and lets an I/O thread keep reading other
/// connections while a worker waits on Raft. Backpressure is the queue depth:
/// past `_max_inflight_per_connection` the connection simply stops reading.
///
/// Definitions live in redis_gateway_impl.hpp, this tree's convention.

#include <kythira/redis/redis_acl.hpp>
#include <kythira/redis/redis_acl_admin.hpp>
#include <kythira/redis/redis_client_pause.hpp>
#include <kythira/redis/redis_notify.hpp>
#include <kythira/redis/redis_pubsub.hpp>
#include <kythira/redis/redis_memory_policy.hpp>
#include <kythira/redis/redis_tracking.hpp>
#include <kythira/redis/redis_admin_answer.hpp>
#include <kythira/redis/redis_auth_limiter.hpp>
#include <kythira/redis/redis_call_wire.hpp>
#include <kythira/redis/redis_blocking.hpp>
#include <kythira/redis/redis_script_exec.hpp>
#include <kythira/redis/redis_catalog_access.hpp>
#include <kythira/redis/redis_endpoint_tls.hpp>
#include <kythira/redis/redis_cluster.hpp>
#include <kythira/redis/redis_cluster_member_view_order.hpp>
#include <kythira/redis/redis_format_level.hpp>
#include <kythira/redis/redis_forward_link.hpp>
#include <kythira/redis/redis_kv_commands.hpp>
#include <kythira/redis/redis_command_ids.hpp>
#include <kythira/redis/redis_data_access.hpp>
#include <kythira/redis/redis_data_wire.hpp>
#include <kythira/redis/redis_gateway_value_access.hpp>
#include <kythira/redis/redis_kv_state_machine.hpp>
#include <kythira/redis/redis_multi_key_exec.hpp>
#include <kythira/redis/redis_reply.hpp>
#include <kythira/redis/redis_scan.hpp>
#include <kythira/redis/redis_expiry_exec.hpp>
#include <kythira/redis/redis_stream_group_exec.hpp>
#include <kythira/redis/redis_string_exec.hpp>
#include <kythira/redis/redis_string_read.hpp>
#include <kythira/redis/redis_txn_view.hpp>
#include <kythira/redis/redis_verify.hpp>
#include <kythira/redis/redis_peer.hpp>
#include <kythira/redis/redis_server_identity.hpp>
#include <kythira/redis/redis_layer_membership.hpp>
#include <kythira/redis/redis_key_writer.hpp>
#include <kythira/redis/redis_layer_roles.hpp>
#include <kythira/redis/redis_migration_catalog_store.hpp>
#include <kythira/redis/redis_migration_job.hpp>
#include <kythira/redis/redis_bulk_copy.hpp>
#include <kythira/redis/redis_psync.hpp>
#include <kythira/redis/redis_client_info.hpp>
#include <kythira/redis/redis_debug.hpp>
#include <kythira/redis/redis_monitor.hpp>
#include <kythira/redis/redis_config_params.hpp>
#include <kythira/redis/redis_latency.hpp>
#include <kythira/redis/redis_lolwut.hpp>
#include <kythira/redis/redis_change_feed.hpp>
#include <kythira/redis/redis_feed_server.hpp>
#include <kythira/redis/redis_databases.hpp>
#include <kythira/redis/redis_rdb_export.hpp>
#include <kythira/redis/redis_rdb_import.hpp>
#include <kythira/redis/resp_protocol.hpp>
#include <raft/credential_verifier.hpp>
#include <raft/future_default.hpp>
#include <raft/layer_identity_uri.hpp>
#include <raft/raft_timestamp_oracle.hpp>
#include <raft/shard_exceptions.hpp>
#include <raft/txn_coordinator.hpp>
#include <raft/txn_envelope.hpp>
#include <raft/txn_state_machine.hpp>

#include <boost/asio.hpp>
#include <boost/asio/ssl.hpp>

#include <algorithm>
#include <atomic>
#include <array>
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <deque>
#include <exception>
#include <functional>
#include <shared_mutex>
#include <limits>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <random>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <thread>
#include <type_traits>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <variant>
#include <vector>

namespace kythira {

enum class redis_read_consistency : std::uint8_t {
    /// Serve from the shard leader's applied state; forward otherwise.
    leader,
    /// Serve from whichever local replica has the shard, leader or not.
    any_replica,
    /// Propose a no-op through the log first, then read the leader's state.
    linearizable,
};

[[nodiscard]] inline auto parse_redis_read_consistency(std::string_view s)
    -> std::optional<redis_read_consistency> {
    if (s == "leader") {
        return redis_read_consistency::leader;
    }
    if (s == "any_replica" || s == "any-replica") {
        return redis_read_consistency::any_replica;
    }
    if (s == "linearizable") {
        return redis_read_consistency::linearizable;
    }
    return std::nullopt;
}

/// `--txn-isolation` and `KYTHIRA.ISOLATION` spellings: the level names of
/// `to_string(txn_isolation)`, with `-` accepted for `_`.
[[nodiscard]] inline auto parse_txn_isolation(std::string_view s) -> std::optional<txn_isolation> {
    std::string norm(s);
    for (auto& c : norm) {
        c = c == '-' ? '_' : static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    for (auto level : {txn_isolation::read_committed, txn_isolation::read_committed_wait,
                       txn_isolation::snapshot, txn_isolation::serializable}) {
        if (norm == to_string(level)) {
            return level;
        }
    }
    return std::nullopt;
}

/// The cluster as a Kythira member sees it (redis_cluster_member_view.hpp).
struct redis_member_view;
class redis_cluster_member_service;
/// A member's slot imports in progress (redis_front_end_cluster_member_impl.hpp).
struct redis_member_import_state;
/// A slot a member here is exporting (task 14b): clients asking for a key
/// no longer here are sent to `_ask` (`-ASK`), and commands on keys being
/// moved wait for the move. `_serving` holds the keys of commands let
/// through and still running: a batch is moved only once none of its keys
/// is among them, so no command applies after its key has gone.
struct redis_member_export_slot {
    std::string _ask;  ///< the target's ip:port
    std::set<std::string> _in_flight;
    std::multiset<std::string> _serving;
};

/// What a command served for a member holds while it runs here: its keys
/// in a slot being exported, or (`_counted`) its slot, so an export that
/// starts meanwhile waits for it.
struct redis_member_export_hold {
    std::uint16_t _slot = 0;
    std::vector<std::string> _keys;
    bool _counted = false;
};

/// Everything the daemon's `from_env()` fills in (design Component 9).
struct redis_gateway_config {
    /// Plaintext listener, `host:port`. Empty disables it.
    std::string _listen = "0.0.0.0:6379";
    /// TLS listener, `host:port`. Empty disables it.
    std::string _tls_listen;
    std::string _tls_cert_path;
    std::string _tls_key_path;
    std::string _tls_ca_path;
    bool _require_client_cert = false;

    /// Only honoured when the ACL is empty; warns at every startup.
    bool _allow_anonymous = false;
    redis_read_consistency _read_consistency = redis_read_consistency::leader;
    std::size_t _max_value_bytes = 8u * 1024u * 1024u;
    /// Bounds on one collection (redis-general-data-types Requirement 9.4):
    /// its total bytes (each element's bytes plus a fixed overhead) and its
    /// element count. Carried in each collection write's record, so every
    /// replica refuses the same write.
    std::size_t _max_collection_bytes = 64u * 1024u * 1024u;
    std::size_t _max_collection_elements = 4u * 1024u * 1024u;
    /// SCAN cursors (task 12, Requirement 7.5): how long one may sit idle
    /// before it answers `-ERR invalid cursor`, and how many one front end
    /// keeps (the oldest goes first past it).
    std::chrono::milliseconds _cursor_idle{600000};
    std::size_t _max_cursors = 100000;
    /// `KEYS` refuses past this many keys (Requirement 7.7).
    std::size_t _keys_limit = 10000;
    /// `SLOWLOG` (task 13, Requirement 22.3): commands slower than this many
    /// microseconds are recorded (negative: none, 0: all), up to
    /// `_slowlog_max_len` of them.
    std::int64_t _slowlog_slower_than_us = 10000;
    std::size_t _slowlog_max_len = 128;
    /// `LATENCY` (task 45, Requirement 45.6): commands slower than this
    /// many milliseconds are latency samples; 0, as Redis's default
    /// `latency-monitor-threshold`, records none.
    std::uint64_t _latency_monitor_threshold_ms = 0;
    /// `DEBUG` (task 45, Requirement 45.8, D19): Redis 7's
    /// `enable-debug-command`, `no` (the default), `yes`, or `local` for
    /// loopback connections only (KYTHIRA_REDIS_ENABLE_DEBUG).
    std::string _enable_debug_command = "no";
    /// `SHUTDOWN` (task 45, Requirement 45.7): stops the process this
    /// gateway runs in the way its stop signal does (the node drains,
    /// then stops); unset where the host process owns the stop, in which
    /// case SHUTDOWN answers an error.
    std::function<void()> _shutdown;
    /// `FLUSHDB` and `FLUSHALL` refuse unless this is on (task 13,
    /// Requirement 8.3): a typed accident on a shared cache is an outage.
    bool _allow_flush = false;
    /// Keys one range-delete entry removes at most (Requirement 8.2); a
    /// larger range takes several entries, proposed in order.
    std::uint32_t _range_delete_keys = 1000;
    std::size_t _max_clients = 1024;
    std::chrono::milliseconds _idle_timeout{300000};
    std::chrono::milliseconds _command_timeout{5000};
    std::size_t _max_shard_bytes = 1024u * 1024u * 1024u;
    std::size_t _sweep_batch = 1024;
    bool _immutable_values = true;
    bool _forwarding = true;
    /// The migration tooling (redis-migration-tooling, `CONFIG_REDIS_MIGRATION`):
    /// `KYTHIRA.RDB`, `KYTHIRA.MIGRATE`, `REPLICAOF`/`SLAVEOF`, `SYNC`,
    /// `PSYNC` and `REPLCONF`. Off, they answer as unknown commands and no
    /// job worker starts. On here so library users and tests have it;
    /// `redis_gateway_node` turns it off unless the build has the option.
    bool _migration = true;
    /// The directory `KYTHIRA.RDB IMPORT` reads from and `EXPORT` writes to
    /// (redis-migration-tooling tasks 3-4). Paths are taken relative to it
    /// and may not leave it. Empty: both are refused.
    std::string _migration_dir;
    /// Seals `KYTHIRA.MIGRATE SECRET` values in the catalog
    /// (redis-migration-tooling task 11e): the cluster's KMS provider and
    /// the key that wraps each secret's data key. Empty: `SECRET` is
    /// refused. `redis_gateway_node` reads `KYTHIRA_REDIS_MIGRATION_KMS*`,
    /// else the Raft log's `KYTHIRA_RAFT_LOG_KMS*` settings.
    kms_provider::key_provider _migration_kms;
    std::string _migration_kms_key_id;
    /// Outbound replication (redis-migration-tooling task 6): each group's
    /// change feed keeps at most this many bytes of effects
    /// (`KYTHIRA_REDIS_REPL_BACKLOG_BYTES`); a replica further behind takes
    /// a full sync.
    std::size_t _repl_backlog_bytes = 64U * 1024U * 1024U;
    /// The RDB version of an external replica's full sync and of its
    /// `RESTORE` payloads (`KYTHIRA_REDIS_REPL_RDB_VERSION`): 11 by default,
    /// which Redis 7.2 and later and every Valkey load; 10 for Redis 7.0.
    std::uint16_t _repl_rdb_version = 11;

    /// Identity forwarded commands authenticate as on the peer gateway. A
    /// command arriving on a connection authenticated as this user is never
    /// forwarded again (one hop). The user must exist in the ACL with a role
    /// of at least read_write and scope `*`; the daemon creates it.
    std::string _internal_user = "kythira-internal";
    std::string _internal_secret;

    /// Forward over TLS, to the peers' TLS listeners. Forwarding sends
    /// `AUTH <_internal_user> <_internal_secret>` to the peer, and that
    /// identity can read and write every key, so the internal connection is
    /// TLS unless `_allow_plaintext_forwarding` says otherwise. The peer's
    /// certificate must chain to the forwarding CA and name the host its
    /// endpoint is dialled by (a DNS SAN, or an IP SAN for an address).
    bool _forward_tls = false;
    /// CA bundle peer gateways' certificates must chain to. Empty means
    /// `_tls_ca_path`; forwarding over TLS with neither set refuses to start.
    std::string _forward_tls_ca_path;
    /// Client certificate and key presented to peers whose TLS listener asks
    /// for one. Empty means the listener's own `_tls_cert_path` and
    /// `_tls_key_path`, which then need the clientAuth key usage (or none).
    std::string _forward_tls_cert_path;
    std::string _forward_tls_key_path;
    /// Forward over plaintext TCP, sending the internal secret in the clear.
    /// Off by default: with neither this nor `_forward_tls`, a command for a
    /// shard led elsewhere is answered with the retry error instead.
    bool _allow_plaintext_forwarding = false;

    std::size_t _io_threads = 2;
    std::size_t _worker_threads = 8;
    std::size_t _max_inflight_per_connection = 128;
    /// Bytes of queued-but-unexecuted command arguments across all
    /// connections; past this, new commands are answered with a retryable
    /// error instead of being queued.
    std::size_t _max_inflight_bytes = 256u * 1024u * 1024u;
    /// Auth failures per source (IPv4 address or IPv6 /64) per window before
    /// AUTH is refused without running the KDF. An attempt counts against
    /// this from the moment it starts, so concurrent guesses cannot exceed it.
    std::size_t _auth_failure_limit = 10;
    std::chrono::seconds _auth_failure_window{60};
    /// PBKDF2 derivations allowed in flight across the gateway; AUTH past it
    /// is refused with a retryable error. 0 means half the worker pool (at
    /// least one), which keeps the rest free for authenticated commands.
    std::size_t _max_concurrent_auth = 0;
    /// Reply bytes a connection may have queued for its socket before the
    /// gateway stops executing its commands (and so, via the in-flight queue,
    /// stops reading from it) until the client drains them. Redis's
    /// client-output-buffer-limit, but as backpressure rather than a
    /// disconnect. One reply may overshoot it; the next waits.
    std::size_t _max_output_buffer_bytes = 32u * 1024u * 1024u;
    /// The same before the connection has authenticated. Pre-auth replies are
    /// a few bytes each, so this only ever stops a client that pipelines
    /// junk and never reads.
    std::size_t _pre_auth_output_buffer_bytes = 64u * 1024u;
    /// Log every command at debug level. Off by default: at sccache rates it
    /// is a firehose.
    bool _log_commands = false;

    /// The layers this node runs (`KYTHIRA_REDIS_ROLES`,
    /// .kiro/specs/redis-general-data-types/ Requirement 16), reported as
    /// `INFO`'s `kythira_roles:` (Requirement 16.7). Every role, the default,
    /// is the gateway as it has always been.
    layers::role_set _layer_roles = k_redis_all_roles;
    /// Data nodes a front end without the `data` role asks for routes
    /// (`KYTHIRA_REDIS_DATA_NODES`, `host:port` each, names resolved when
    /// used; task 16). Commands then reach the data layer over
    /// `KYTHIRA.DATA` on the forward link, which therefore needs the
    /// internal secret and TLS (or plaintext forwarding allowed). Ignored by
    /// a node with `data`; required, non-empty, by one without.
    std::vector<std::string> _data_nodes;
    /// Front ends a gateway without the `front_end` role sends commands to
    /// (`KYTHIRA_REDIS_FRONT_ENDS`, `host:port` each, names resolved when
    /// used; task 17), as authenticated calls (`KYTHIRA.CALL`,
    /// redis_call_wire.hpp) over the forward link. Each connection is
    /// pinned to one, chosen by affinity, and moves to another when it
    /// fails. Ignored by a node with `front_end`; required by one without
    /// that has `gateway`.
    std::vector<std::string> _front_ends;
    /// The cluster named in layer identities,
    /// `kythira://redis/<cluster>/<node>?roles=...`
    /// (`KYTHIRA_REDIS_CLUSTER`; Requirement 19.1). A peer certificate
    /// naming another cluster carries no identity here.
    std::string _layer_cluster = "default";
    /// `KYTHIRA_NODE_INSECURE_PLAINTEXT=1`: a node that is not co-located
    /// may run without layer identities, and the internal secret then
    /// stands in for every role (Requirement 19.4). Also allows plaintext
    /// forwarding. For tests and isolated networks only.
    bool _insecure_plaintext = false;
    /// How long `drain()` lets commands already received finish before it
    /// closes the connections (`KYTHIRA_REDIS_DRAIN_TIMEOUT_MS`;
    /// Requirement 17.4).
    std::chrono::milliseconds _drain_timeout{10000};
    /// `KYTHIRA.EVACUATE` (task 19): set by a node with `data`, which runs
    /// the job. A node without it relays the command to its next layer (a
    /// gateway apart to a front end, a front end without data to a data
    /// node). `internal` is whether the caller is another node.
    std::function<redis_admin_answer(const std::vector<std::string>&, bool internal)> _evacuate;
    /// This data node's replica of the catalog group (task 23, design
    /// Component 15): set on a node with `data`, holding no group until
    /// `KYTHIRA.FORMAT UPGRADE 4` founds it here or a peer's message brings
    /// it. Unset, the node reads and writes the catalog through the data
    /// nodes that hold it.
    std::shared_ptr<redis_catalog::catalog_group> _catalog;
    /// Every other gateway and front end (the `host:port` of each one's
    /// gateway) that a catalog write waits for before it replies
    /// (Requirements 29.2, 33.1). Unset: the data nodes this node knows.
    std::function<std::vector<std::string>()> _catalog_peers;
    /// How old a cached copy of the catalog may be before a read asks a
    /// replica again.
    std::chrono::milliseconds _catalog_max_age{250};
    /// The `SCAN` cursors this front end issued that are still open. A
    /// front end the layer membership group drains keeps answering their
    /// continuations until none is left or `_cursor_drain_bound` has passed
    /// (`KYTHIRA_REDIS_CURSOR_DRAIN_MS`; Requirement 21.5); a continuation
    /// that comes later gets `-ERR invalid cursor` from whoever takes it.
    /// Unset counts none.
    std::function<std::size_t()> _cursors_open;
    std::chrono::milliseconds _cursor_drain_bound{60000};
    /// How often the TLS certificate, key and CA files are checked for a
    /// change. A change is picked up for new connections without a restart
    /// (Requirement 19.5); 0 checks on every new connection.
    std::chrono::milliseconds _tls_reload_interval{1000};

    // ---- layer membership (task 18, Requirement 20) ------------------------
    /// Front ends found by DNS (`KYTHIRA_REDIS_FRONT_ENDS_DNS`, one
    /// `name:port`): every address the name resolves to is a front end,
    /// re-resolved every `_discovery_interval`. Used instead of
    /// `_front_ends` when set.
    std::string _front_ends_dns;
    std::chrono::milliseconds _discovery_interval{5000};
    /// The layer membership group's voters (`KYTHIRA_REDIS_MEMBERSHIP`, the
    /// `host:port` each one's gateway listens on). With voters, or with
    /// `_membership_local`, this node announces itself to the group,
    /// reports its load, follows its drain state, and a gateway without
    /// `front_end` calls the group's serving front ends (falling back to
    /// `_front_ends` while the group names none).
    std::vector<std::string> _membership_voters;
    /// Set on a node that holds a replica of the group: proposes a
    /// membership command and returns the state machine's one-byte answer,
    /// or nullopt when it could not commit here (not the leader, no
    /// quorum); and reads this replica's member list. This node then
    /// answers `KYTHIRA.MEMBERS` for the others.
    struct membership_replica {
        std::function<std::optional<std::vector<std::byte>>(std::vector<std::byte>)> _propose;
        std::function<std::vector<layers::layer_member>()> _read;
    };
    std::optional<membership_replica> _membership_local;
    /// How often a member refreshes the list, re-announces when the group
    /// lost it, and reports its load. Members silent for three intervals
    /// are not called.
    std::chrono::milliseconds _membership_interval{1000};
    /// This node in the group: its id (default: the Raft node id), the
    /// address other layers reach it on (`KYTHIRA_REDIS_ADVERTISE`;
    /// default: the host name and the TLS port, else the plaintext one) and
    /// its placement group (`KYTHIRA_REDIS_PLACEMENT_GROUP`).
    std::string _member_id;
    std::string _advertise_address;
    std::string _placement_group;
    /// The 14-bit number in the `SCAN` cursors this front end issues
    /// (`KYTHIRA_REDIS_FRONT_END_INDEX`, 1-16383; default: the node id when
    /// it is such a number), published in the group so a cursor can find
    /// its issuer.
    std::uint32_t _front_end_index = 0;

    resp_parser_limits _parser_limits{};

    /// Multi-key commands as cross-shard transactions
    /// (.kiro/specs/multi-raft-transactions/ task 9): `MSET`, multi-key
    /// `DEL`, `MGET` and `MULTI`/`EXEC`/`DISCARD`. Off by default, and
    /// refused at `start()` unless the host's state machine is wrapped in
    /// `transactional_state_machine` (Requirement 11.1). Off, those commands
    /// keep today's behaviour (Requirement 11.2).
    bool _transactions = false;
    /// A connection's isolation until it sends `KYTHIRA.ISOLATION`. A level
    /// the build cannot give is refused at `start()`, never downgraded.
    txn_isolation _txn_isolation = txn_isolation::read_committed;
    /// How long a prepared intent lives without a heartbeat before any party
    /// may abort its transaction.
    std::chrono::milliseconds _txn_lock_ttl{3000};
    /// Automatic retries of a transaction that met a conflict.
    std::size_t _txn_max_retries = 2;

    /// The authentication seam (.kiro/specs/redis-gateway-module/
    /// Requirement 6): something outside the gateway that can vouch for a
    /// credential a password check cannot, such as an IAM token. `AUTH` and
    /// `HELLO ... AUTH` for a user `_credential_verifier_users` selects go to
    /// it instead of the ACL's password check; every other user, and every
    /// user while either field is empty, authenticates exactly as without
    /// them. An accepted credential takes the ACL user's role and key
    /// prefixes, and its expiry closes the connection.
    ///
    /// redis_gateway_node sets both when built with
    /// `CONFIG_REDIS_GATEWAY_IAM` (IAM task 21): the verifier is IAM's, and
    /// the predicate selects the ACL's `auth=iam` and `auth=both` users. A
    /// `both` user the verifier refuses is then checked against its
    /// password in the same admission slot.
    credential_verifier_fn _credential_verifier;
    std::function<bool(std::string_view user)> _credential_verifier_users;

    /// Server identity (.kiro/specs/redis-general-data-types/ Requirement
    /// 1.5-1.6, kythira/redis/redis_server_identity.hpp). `HELLO`'s
    /// `kythira_version` and `INFO`'s `kythira_version:`.
    /// The build's version (kythira::build_version(), linked through
    /// kythira_redis); tests that pin reply bytes set a fixed one.
    std::string _kythira_version{kythira::build_version()};
    /// `HELLO`'s `version` and `INFO`'s `redis_version:`: a plain
    /// `major.minor.patch`, checked at `start()`.
    std::string _redis_compat_version{k_redis_compat_version};
    /// The Redis Cluster protocol compatibility mode (Requirement 34, task
    /// 32, `KYTHIRA_REDIS_CLUSTER_MODE=on`, `CONFIG_REDIS_GATEWAY_CLUSTER`):
    /// `CLUSTER`, `READONLY`, `READWRITE` and `ASKING` answer, multi-key
    /// commands keep to one hash slot, and `HELLO` and `INFO` report
    /// `cluster`. Off, the commands answer Redis's "cluster support
    /// disabled" and the mode is `standalone`, because cluster-aware tools
    /// treat `cluster` as a promise that `CLUSTER` commands work.
    bool _cluster_compat_mode = false;
    /// The phase 1 data types (redis-general-data-types Requirement 37.1,
    /// `CONFIG_REDIS_GATEWAY_DATA_TYPES`). Off, every command a phase 1
    /// task shipped (registry `task` above 0) answers unknown command, as
    /// on a build from before the spec, and this node reports format level
    /// 2, so no cluster it belongs to can pass the typed-values gate.
    bool _data_types = true;
    /// The Redis format level this node reports to `KYTHIRA.FORMAT`
    /// (redis-general-data-types task 2). 0, the default, is the build's
    /// own; the in-process rolling-upgrade tests set a lower one to stand
    /// for a node still running an older binary.
    std::uint16_t _reported_format_level = 0;

    /// The blocking commands (redis-general-data-types tasks 24 and 37,
    /// `CONFIG_REDIS_GATEWAY_BLOCKING`): `BLPOP`, `BRPOP`, `BLMOVE`,
    /// `BRPOPLPUSH`, `BLMPOP`, `BZPOPMIN`, `BZPOPMAX` and `BZMPOP`. Off,
    /// they answer as unknown commands.
    bool _blocking = false;
    /// How long a group leader keeps a front end's key watch; the front end
    /// renews every third of it (redis_blocking.hpp).
    std::chrono::milliseconds _block_watch_lease{redis_blocking::k_default_lease};
    /// How often a parked client is tried without a wake: on a gateway
    /// without a front end (task 24b), which has no watches, and for a key
    /// whose watch could not be registered. A try reads the list's length
    /// first and pops only when it is not empty.
    std::chrono::milliseconds _block_poll_interval{100};

    /// Scripts (redis-general-data-types task 26,
    /// `CONFIG_REDIS_GATEWAY_SCRIPTING`): `EVAL`, `EVALSHA`, `EVAL_RO`,
    /// `EVALSHA_RO` and `SCRIPT`. Off, or in a build without Lua, they
    /// answer as unknown commands.
    bool _scripting = false;
    /// A script's Lua instruction budget and allocation cap. Carried in
    /// each `script` record, so changing them never makes replicas differ.
    std::uint64_t _script_instruction_budget = k_redis_script_instruction_budget;
    std::uint64_t _script_memory_cap = k_redis_script_memory_cap;
    /// Wall time a script run on the front end may take (a read-only
    /// script, one without keys, one inside `MULTI`); 0 is no limit. A
    /// script in the log has only its deterministic budgets.
    std::chrono::milliseconds _script_time_limit{5000};

    /// Classic pub/sub (redis-general-data-types task 29,
    /// `CONFIG_REDIS_GATEWAY_PUBSUB`): `SUBSCRIBE`, `PSUBSCRIBE`, their
    /// `UN` forms, `PUBLISH` and `PUBSUB`. Off, they answer as unknown.
    bool _pubsub = false;
    /// JSON documents (redis-general-data-types task 49,
    /// `CONFIG_REDIS_GATEWAY_JSON`): the `JSON.*` commands. Off, they
    /// answer as unknown.
    bool _json = false;
    /// The probabilistic types (task 50, `CONFIG_REDIS_GATEWAY_PROBABILISTIC`):
    /// the `BF.*`, `CF.*`, `CMS.*`, `TOPK.*` and `TDIGEST.*` commands. Off,
    /// they answer as unknown.
    bool _probabilistic = false;
    /// Bytes of messages waiting to go to the other gateways; past it a
    /// message reaches only this gateway's subscribers (at most once).
    std::size_t _pubsub_outbox_bytes = 64U * 1024U * 1024U;
    /// The other gateways a `PUBLISH` goes to, in addition to the gateways
    /// this node knows from `_catalog_peers` and from its groups' members.
    std::function<std::vector<std::string>()> _pubsub_peers;
    /// How long a channel's group leader keeps a gateway's shard
    /// subscription (task 30); the gateway renews every third of it.
    std::chrono::milliseconds _shard_subscription_lease{30000};
    /// `notify-keyspace-events` until the catalog holds the setting
    /// (`KYTHIRA_REDIS_NOTIFY_KEYSPACE_EVENTS`, task 30); empty is off.
    std::string _notify_keyspace_events;
    /// The replicated ACL (task 31, `KYTHIRA_REDIS_ACL_MODE=catalog`,
    /// `CONFIG_REDIS_GATEWAY_REPLICATED_ACL`): users live in the catalog
    /// group and `ACL SETUSER`/`DELUSER`/`LOAD` change them. Off, the ACL
    /// file is the table, as before.
    bool _replicated_acl = false;
    /// The ACL file: the bootstrap import of an empty catalog, and what
    /// `ACL SAVE` writes and `ACL LOAD` reads.
    std::string _acl_file;
    /// `KYTHIRA_REDIS_ACL_ALLOW_SHA256`: accept Redis's `#<sha256>` secrets.
    bool _acl_allow_sha256 = false;
    /// PBKDF2 iterations for a secret `ACL SETUSER` hashes.
    std::uint32_t _acl_hash_iterations = redis_acl_default_iterations;
    /// The address `CLUSTER SLOTS` names for this gateway
    /// (`KYTHIRA_REDIS_CLUSTER_ANNOUNCE`, `host:port`); empty is the
    /// address the gateway announces to the other layers.
    std::string _cluster_announce;
    /// `KYTHIRA_REDIS_CLUSTER_CROSS_SLOT=allow`: multi-key commands may
    /// span slots, as they span groups outside cluster mode (needs
    /// transactions); otherwise they answer `-CROSSSLOT`, as Redis does.
    bool _cluster_cross_slot = false;
    /// The key space the data groups route in (`KYTHIRA_REDIS_KEYSPACE`,
    /// task 32): every key is still the key the client wrote, but scans,
    /// range deletes and `CLUSTER` topology walk positions, which in the
    /// slot key space are `u16 BE slot || key`. The host must be built for
    /// the same one (`multi_raft_config::routing_key`).
    redis_keyspace _keyspace = redis_keyspace::ordered;
    /// `KYTHIRA_REDIS_CLUSTER_REDIRECTS=on` (slot keyspace): a command for
    /// a slot another gateway's node leads answers `-MOVED` with that
    /// gateway, so a cluster client learns to skip the forwarding hop.
    /// Off, every gateway serves every key, as outside cluster mode.
    bool _cluster_redirects = false;
    /// Redis Cluster members (redis-migration-tooling task 13,
    /// `CONFIG_REDIS_CLUSTER_MEMBER`): the first cluster bus port this
    /// gateway runs members on (`KYTHIRA_REDIS_CLUSTER_BUS_PORT`; 0, the
    /// default, runs none and refuses `KYTHIRA.CLUSTER JOIN`) and how many
    /// ports from it (`KYTHIRA_REDIS_CLUSTER_BUS_PORTS`), one per member.
    std::uint16_t _cluster_bus_port = 0;
    std::uint16_t _cluster_bus_ports = 4;
    /// A key space's own group number as this node's host names it (task
    /// 33: `KYTHIRA.KEYSPACE MIGRATE` founds the target's groups). The
    /// daemon maps it into the Redis module's group space; unset, the
    /// numbers are the ids.
    std::function<std::uint64_t(std::uint64_t)> _keyspace_group_id;
    /// Databases 1-15 (task 44): the host of key space `space` (1 to
    /// `redis_databases::k_max_databases - 1`) on this node, made and
    /// started on its first call and ticked by the daemon from then on;
    /// the same host on every later call. Unset, only database 0 exists.
    /// Its group numbers are `_keyspace_group_id` of the key space's local
    /// ids (`redis_databases::local_group_id`).
    std::function<void*(std::uint32_t space)> _database_host;
    /// `databases` (CONFIG): how many a client may select.
    std::uint32_t _databases = 16;
};

/// Counters the gateway keeps for INFO and for the metrics back-end.
struct redis_gateway_stats {
    std::atomic<std::uint64_t> _hits{0};
    std::atomic<std::uint64_t> _misses{0};
    std::atomic<std::uint64_t> _writes{0};
    std::atomic<std::uint64_t> _deletes{0};
    std::atomic<std::uint64_t> _bytes_in{0};
    std::atomic<std::uint64_t> _bytes_out{0};
    std::atomic<std::uint64_t> _oversize_rejections{0};
    std::atomic<std::uint64_t> _value_conflicts{0};
    std::atomic<std::uint64_t> _evictions{0};
    std::atomic<std::uint64_t> _expirations{0};
    std::atomic<std::uint64_t> _auth_failures{0};
    /// AUTHs refused because too many KDFs were already running.
    std::atomic<std::uint64_t> _auth_busy{0};
    /// Connections closed, or commands refused, because the credential the
    /// connection authenticated with had expired.
    std::atomic<std::uint64_t> _credential_expiries{0};
    std::atomic<std::uint64_t> _authz_denials{0};
    std::atomic<std::uint64_t> _forwards{0};
    std::atomic<std::uint64_t> _forward_failures{0};
    /// A gateway without `front_end` (task 17): calls sent, connections
    /// moved to another front end, and calls whose front end was lost
    /// after the request left (answered with the ambiguity error).
    std::atomic<std::uint64_t> _front_end_calls{0};
    std::atomic<std::uint64_t> _front_end_repins{0};
    std::atomic<std::uint64_t> _front_end_lost{0};
    /// Layer membership (task 18): announcements and load reports the group
    /// committed, and refreshes or proposals that failed.
    std::atomic<std::uint64_t> _membership_announces{0};
    std::atomic<std::uint64_t> _membership_reports{0};
    std::atomic<std::uint64_t> _membership_failures{0};
    /// `KYTHIRA.CALL`s this front end is running now, and has run.
    std::atomic<std::uint64_t> _calls_in_flight{0};
    std::atomic<std::uint64_t> _front_end_calls_served{0};
    std::atomic<std::uint64_t> _connections_accepted{0};
    std::atomic<std::uint64_t> _connections_rejected{0};
    std::atomic<std::uint64_t> _connections_current{0};
    std::atomic<std::uint64_t> _commands{0};
    std::atomic<std::uint64_t> _shed{0};
    /// Times a connection stopped executing because its client was not
    /// reading replies (`_max_output_buffer_bytes`).
    std::atomic<std::uint64_t> _output_stalls{0};
    std::atomic<std::uint64_t> _over_budget_ticks{0};
    /// Writes refused because this node or a voter of the shard is below a
    /// free-space or free-inode floor (cache hooks, Requirement 6.6).
    std::atomic<std::uint64_t> _space_refusals{0};
    /// `KYTHIRA.ADVISE` batches sent to shard leaders, and received.
    std::atomic<std::uint64_t> _advisories_sent{0};
    std::atomic<std::uint64_t> _advisory_failures{0};
    std::atomic<std::uint64_t> _advisories_received{0};
    /// Follower-served reads dropped because a shard's touch queue was full.
    std::atomic<std::uint64_t> _touches_dropped{0};
    /// Transactions by outcome (task 9).
    std::atomic<std::uint64_t> _txn_committed{0};
    std::atomic<std::uint64_t> _txn_aborted{0};
    std::atomic<std::uint64_t> _txn_unknown{0};
    /// Plain writes that met a transaction's lock and resolved it.
    std::atomic<std::uint64_t> _txn_lock_resolves{0};
    /// Keys moved between keyspaces by this front end (task 33): by a
    /// command touching them, and by the copier.
    std::atomic<std::uint64_t> _keyspace_moves{0};
    /// Blocking list commands (task 24): clients parked now and ever, those
    /// whose timeout answered them, and wakes this front end received from
    /// group leaders and sent as one.
    std::atomic<std::uint64_t> _blocked_clients{0};
    std::atomic<std::uint64_t> _blocked_total{0};
    std::atomic<std::uint64_t> _block_timeouts{0};
    std::atomic<std::uint64_t> _block_wakes_received{0};
    std::atomic<std::uint64_t> _block_wakes_sent{0};
    /// Scripts (task 26): runs by where they ran, and `EVALSHA` misses.
    std::atomic<std::uint64_t> _scripts_logged{0};
    std::atomic<std::uint64_t> _scripts_local{0};
    std::atomic<std::uint64_t> _script_cache_misses{0};
    /// Cross-shard scripts (task 27): runs, and re-runs after a conflict.
    std::atomic<std::uint64_t> _scripts_cross_shard{0};
    std::atomic<std::uint64_t> _script_retries{0};
    /// Front-end scripts stopped by `SCRIPT KILL`.
    std::atomic<std::uint64_t> _scripts_killed{0};
    /// `FCALL`s (task 28).
    std::atomic<std::uint64_t> _functions_called{0};
    /// Pub/sub (task 29): `PUBLISH`es here, message batches sent to and
    /// received from other gateways, sends that failed, sends tried again
    /// after they never left, and subscribers disconnected for a full
    /// output buffer or a revoked permission.
    std::atomic<std::uint64_t> _pubsub_published{0};
    std::atomic<std::uint64_t> _pubsub_forwarded{0};
    std::atomic<std::uint64_t> _pubsub_received{0};
    std::atomic<std::uint64_t> _pubsub_forward_failures{0};
    std::atomic<std::uint64_t> _pubsub_forward_retries{0};
    std::atomic<std::uint64_t> _pubsub_slow_disconnects{0};
    std::atomic<std::uint64_t> _pubsub_revoked{0};
    /// Keyspace notification events published (task 30).
    std::atomic<std::uint64_t> _notify_events{0};
    /// Client-side caching (task 46): this gateway's tracking connections,
    /// its tracked keys and (key, connection) pairs, its BCAST prefixes,
    /// invalidation messages a leader here sent, and pushes delivered.
    std::atomic<std::uint64_t> _tracking_clients{0};
    std::atomic<std::uint64_t> _tracking_keys{0};
    std::atomic<std::uint64_t> _tracking_items{0};
    std::atomic<std::uint64_t> _tracking_prefixes{0};
    std::atomic<std::uint64_t> _tracking_invalidations_sent{0};
    std::atomic<std::uint64_t> _tracking_invalidations_pushed{0};
};

/// What a disk-backed node adds to the gateway
/// (.kiro/specs/disk-backed-build-cache/ task 7). Every hook is optional;
/// with none set the gateway behaves as it always has.
///
/// Reads a follower serves are queued per shard and sent to the shard's
/// leader once per `run_maintenance()`, as a `KYTHIRA.ADVISE` command on the
/// forwarding link, so eviction is not blind to traffic that never reached
/// the leader (Requirement 6.2). The same message carries `_advisory()`'s
/// payload, which in the daemon is this node's free space (Requirement 6.6).
/// It is sent to every leader of a shard this node follows, even with no
/// reads to report, and only internal connections may send it.
template<typename NodeId, typename GroupId> struct redis_gateway_cache_hooks {
    /// Why a write to `group`, whose voters are given, must be refused with
    /// a retryable error; `nullopt` lets it go ahead. Asked on the leader,
    /// just before it proposes a `SET`. `DEL` is never refused: it frees
    /// space.
    std::function<std::optional<std::string>(const GroupId&, const std::vector<NodeId>&)>
        _write_refusal;
    /// Bytes to free for `group`'s voters to fit the node disk budget. A
    /// non-zero answer makes the leader evict that much from the shard's
    /// least-recently-read keys, as an over-budget shard does.
    std::function<std::uint64_t(const GroupId&, const std::vector<NodeId>&)> _excess_bytes;
    /// The payload this node sends with each advisory.
    std::function<std::string()> _advisory;
    /// A payload a peer sent.
    std::function<void(std::string_view)> _on_advisory;
    /// Appended to `INFO`: whole `# Section\r\n` blocks.
    std::function<std::string()> _info;
};

/// Resolves a peer node id to the `host:port` of that node's gateway for
/// forwarding. Supplied by the daemon from its membership/peer-discovery
/// view; the in-process tests supply a map.
template<typename NodeId>
using redis_endpoint_resolver = std::function<std::optional<std::string>(const NodeId&)>;

namespace redis_gateway_detail {
/// `CLIENT NO-TOUCH` (task 47): set while a command of a connection that
/// turned it on runs on this thread, except `TOUCH` itself, so its reads
/// and writes leave the memory policies' statistics alone, as Redis's
/// `LOOKUP_NOTOUCH`. Commands run to completion on their thread, so the
/// flag needs no session to be passed down to every access.
inline thread_local bool t_no_touch = false;
struct no_touch_scope {
    explicit no_touch_scope(bool on) noexcept : _saved(t_no_touch) { t_no_touch = on; }
    ~no_touch_scope() { t_no_touch = _saved; }
    no_touch_scope(const no_touch_scope&) = delete;
    auto operator=(const no_touch_scope&) -> no_touch_scope& = delete;
    bool _saved;
};
/// The database a command runs in (task 44): set by the gateway while a
/// command of a connection that selected a database other than key space
/// 0's runs on this thread, so `data()` answers that key space's data
/// layer with no session passed down. `_owner` is the front end that set
/// it: the in-process test clusters run several on one process, and a
/// front end reads only its own.
struct database_context {
    const void* _owner = nullptr;
    void* _access = nullptr;
    std::uint32_t _space = 0;
};
inline thread_local database_context t_database{};
struct database_scope {
    database_scope(const void* owner, void* access, std::uint32_t space) noexcept
        : _saved(t_database) {
        t_database = database_context{._owner = owner, ._access = access, ._space = space};
    }
    ~database_scope() { t_database = _saved; }
    database_scope(const database_scope&) = delete;
    auto operator=(const database_scope&) -> database_scope& = delete;
    database_context _saved;
};
template<typename SM, bool = is_transactional_state_machine_v<SM>>
struct is_mvcc : std::false_type {};
template<typename SM> struct is_mvcc<SM, true> : std::bool_constant<SM::k_mvcc == mvcc::on> {};
template<typename SM> inline constexpr bool is_mvcc_v = is_mvcc<SM>::value;
/// A transactional read and, for a live key, the entry behind it
/// (redis-general-data-types task 11): a typed command in a transaction is
/// evaluated against the whole value, its type and its deadline, not only
/// the string bytes the coordinator sees.
struct txn_typed_read {
    txn_read_result<std::string> _read;
    std::shared_ptr<const redis_kv_value_entry> _entry;
};

}  // namespace redis_gateway_detail

/// A connection's client-side caching state (task 46): shared with its
/// gateway's table so an invalidation reaches the connection from any
/// thread. `_mu` guards `_mode`.
struct redis_tracking_client {
    std::uint64_t _id = 0;
    std::shared_ptr<redis_session_link> _link;
    std::shared_ptr<redis_pubsub::subscriber> _subscriber;
    mutable std::mutex _mu;
    redis_tracking::mode _mode;
    /// While a command runs on the connection its own invalidations wait
    /// here and follow the reply, as Redis's pending keys do.
    bool _busy = false;
    std::string _pending;
    [[nodiscard]] auto mode() const -> redis_tracking::mode {
        std::lock_guard lock(_mu);
        return _mode;
    }
};

/// The front-end layer (.kiro/specs/redis-general-data-types/ design
/// Component 9): authorization, planning (one group, a fan-out, or a
/// transaction), the transaction coordinator, and every command handler
/// past authentication, reaching data through `redis_data_access`. Its
/// definitions are in redis_front_end_impl.hpp.
///
/// `redis_gateway` (below) is the gateway layer on top of it: listeners,
/// TLS, connection state, `AUTH`/`HELLO`/`CLIENT`/`QUIT`/`RESET`. A
/// co-located node runs both in one object, with no hop or copy between
/// them; a gateway without the `front_end` role sends its commands to a
/// remote front end instead (task 17).
///
/// `Host` is a `multi_raft<Types, std::string, std::uint64_t>` whose state
/// machine is `redis_kv_state_machine` (values in RAM) or
/// `cache_kv_state_machine` (values in the node's chunk store); the front
/// end reads it through `redis_gateway_value_access`. `Logger` and `Metrics`
/// satisfy the project's `logger` and `metrics` concepts.
template<typename Host, typename Logger, typename Metrics> class redis_front_end {
public:
    using node_id_type = typename Host::node_id_type;
    using group_id_type = typename Host::group_id_type;
    using group_node_type = typename Host::group_node_type;
    using endpoint_resolver = redis_endpoint_resolver<node_id_type>;
    using state_machine_type = typename Host::types::state_machine_type;
    using value_access = redis_gateway_value_access<state_machine_type>;
    using entry_handle = typename value_access::entry_handle;
    using entry_type = typename value_access::entry_type;
    using value_context = typename value_access::context;
    using cache_hooks = redis_gateway_cache_hooks<node_id_type, group_id_type>;

    /// Whether the host's state machine takes part in transactions; decided
    /// by the build, as the snapshot format follows it.
    static constexpr bool k_transactional = is_transactional_state_machine_v<state_machine_type>;
    /// Whether the wrapped state machine keeps versions (`mvcc::on`,
    /// CONFIG_REDIS_GATEWAY_SNAPSHOT_ISOLATION): then the gateway offers
    /// `snapshot`, and every write takes an oracle timestamp.
    static constexpr bool k_snapshot = redis_gateway_detail::is_mvcc_v<state_machine_type>;
    /// The store under the transaction wrapper, if any.
    using kv_store_type = std::remove_cvref_t<decltype(redis_gateway_detail::kv_of(
        std::declval<state_machine_type&>()))>;
    /// The Redis format level this node reports (redis-general-data-types
    /// Requirement 14.3): the binary's level when its store reads the newer
    /// formats, else the base level, so a cluster whose store does not
    /// (the disk-backed cache, and the multi-version store until task 11)
    /// can never pass the gate.
    static constexpr std::uint16_t k_node_format_level = requires(const kv_store_type& kv) {
        kv.format_level();
    } ? k_redis_format_level : k_redis_base_format_level;

    /// Whether the store holds only strings: the disk-backed build cache,
    /// whose entries are chunk manifests. Every command that needs the
    /// typed-values level answers `k_redis_string_only_store_error` there
    /// instead of the format-gate error, since no upgrade will change it
    /// (redis-general-data-types Requirement 13.3).
    static constexpr bool k_string_only_store = !std::is_same_v<entry_type, redis_kv_value_entry>;

    redis_front_end(Host& host, redis_acl& acl, Logger& logger, Metrics& metrics,
                    redis_gateway_config config, endpoint_resolver resolver);

    /// Where migration jobs live (redis-migration-tooling task 2): the
    /// catalog group's migration section (redis_migration_catalog_store.hpp),
    /// so `KYTHIRA.MIGRATE` answers the same on every front end and any
    /// front end can take over a job; memory on this front end until the
    /// cluster has a catalog. Tests may put another store in.
    auto set_migration_store(std::shared_ptr<redis_migration_store> store) -> void {
        std::lock_guard lock(_migration_mutex);
        _migration_jobs = std::move(store);
    }
    [[nodiscard]] auto migration_store() -> std::shared_ptr<redis_migration_store> {
        std::lock_guard lock(_migration_mutex);
        return _migration_jobs;
    }
    /// Stop this front end's migration workers: each gives its job back
    /// (pending, checkpoint kept) for the next worker. The gateway's
    /// `stop()` calls it.
    auto stop_migration_workers() -> void;
    /// Hand this node's jobs to other workers (`false`: every worker gives
    /// its job back and no new one is claimed) or take jobs again (`true`).
    /// A drain through the layer membership group turns workers off and a
    /// return to serving turns them on, which is how a job moves between a
    /// front end and a migration node (redis-migration-tooling
    /// Requirement 8.3).
    auto set_migration_workers(bool on) -> void;

    redis_front_end(const redis_front_end&) = delete;
    auto operator=(const redis_front_end&) -> redis_front_end& = delete;
    redis_front_end(redis_front_end&&) = delete;
    auto operator=(redis_front_end&&) -> redis_front_end& = delete;

    /// Leader-side maintenance: propose a bounded `sweep` of expired keys and,
    /// when a shard is over budget, a bounded `evict`. Meant to be called from
    /// the host's driver thread after a `tick()` whose policy phase ran, so
    /// the gateway adds no thread of its own (Requirement 6.3). Returns the
    /// number of proposals made.
    auto run_maintenance() -> std::size_t;

    /// Install the disk-backed node's hooks. Call before `start()`.
    auto set_cache_hooks(cache_hooks hooks) -> void { _cache_hooks = std::move(hooks); }

    /// Gives this front end the other keyspace's host on this node (task
    /// 33). Call before `start()`; `keyspace` differs from the node's own.
    /// Both hosts' resolvers then reach a primary in the other host, and
    /// any shard leader elsewhere, through this front end.
    auto attach_keyspace(Host& host, redis_keyspace keyspace) -> void;

    /// The keyspace commands run on, and the one keys still move out of
    /// while a migration copies (task 33).
    [[nodiscard]] auto serving_keyspace() const noexcept -> redis_keyspace {
        return data().keyspace();
    }
    [[nodiscard]] auto moving_from() const noexcept -> std::optional<redis_keyspace>;
    /// Run commands on `serving`'s host from now on; with `source` set,
    /// move each key out of it before a command touches the key.
    /// @throws std::invalid_argument when this node has no host for either.
    auto serve_keyspace(redis_keyspace serving, std::optional<redis_keyspace> source) -> void;
    /// Moves `key` from the source keyspace to the serving one in one
    /// transaction, if it is still in the source. True when it moved.
    /// @throws std::runtime_error when the move could not commit.
    auto move_key(const std::string& key) -> bool;
    /// Follows the catalog's keyspace plan (redis_keyspace_plan.hpp) when
    /// it moved on, or `force`: founds this node's replicas of the target's
    /// groups, switches the serving host, destroys retired groups. Only a
    /// node with both hosts follows it.
    auto keyspace_sync(bool force) -> void;
    /// Follows the catalog's databases (redis_databases.hpp, task 44) when
    /// they moved on, or `force`: the database-to-key-space mapping, and
    /// this node's replicas of each founded key space's groups, on that
    /// key space's host (made here on first need).
    auto database_sync(bool force) -> void;
    /// Key space 0's data layer (the serving one) and each other key space
    /// this node has a host of, with its number.
    auto local_spaces() -> std::vector<std::pair<std::uint32_t, redis_data_access<Host>*>>;
    /// `run_maintenance`'s work on `data()`'s groups: the expiry and field
    /// sweeps, eviction and the noeviction budget, `led_bytes` being what
    /// every group this node leads holds.
    auto maintain_groups(std::uint64_t now, std::uint64_t led_bytes) -> std::size_t;
    /// How many databases a client may select here: `databases` (at most
    /// 16) on a data node of a cluster at `k_redis_database_level`, else 1.
    [[nodiscard]] auto databases_served() -> std::uint32_t;
    /// The database the command on this thread runs in (task 44): the one
    /// mapped to the scope's key space, 0 outside any.
    [[nodiscard]] auto current_database() const noexcept -> std::uint32_t;
    /// The frame a transaction begun on this thread names keys in: the
    /// serving keyspace, or in another database (task 44) its key space's
    /// tag, so keys of other databases can be named against it.
    [[nodiscard]] auto txn_frame() const noexcept -> redis_keyspace {
        if (const auto& db = redis_gateway_detail::t_database;
            db._owner == static_cast<const void*>(this) && db._space != 0) {
            return redis_space_keyspace(db._space);
        }
        return data().keyspace();
    }
    /// Key space `space`'s data layer here, or null when it has none yet.
    [[nodiscard]] auto space_data(std::uint32_t space) noexcept -> redis_data_access<Host>*;
    /// The key space database `db` is in, as last read from the catalog.
    [[nodiscard]] auto database_space(std::uint32_t db) const noexcept -> std::uint32_t {
        return _db_space.at(db).load(std::memory_order_acquire);
    }

    /// A read or write of `key` that reached its shard without this gateway
    /// (the cache HTTP front end): it moves the key in the least-recently-
    /// read order as a RESP access would, and on a follower is queued for
    /// the leader's. Without it a key only HTTP clients touch would never
    /// enter the order and never be evicted.
    auto note_access(const std::string& key) -> void;
    /// `key` was deleted without this gateway: drop it from the order.
    auto note_removed(const std::string& key) -> void;

    /// Most keys a shard's follower-read queue holds between advisories.
    static constexpr std::size_t max_queued_touches = 4096;
    /// One eviction pass looks at most this many times `_sweep_batch` keys,
    /// passing over those whose eviction would free nothing on disk.
    static constexpr std::size_t evict_scan_factor = 16;

    [[nodiscard]] auto stats() const noexcept -> const redis_gateway_stats& { return _stats; }
    [[nodiscard]] auto config() const noexcept -> const redis_gateway_config& { return _config; }
    /// The Redis format level this node reports to `KYTHIRA.FORMAT`, `INFO`
    /// and the health metrics (redis-general-data-types Requirement 14.3).
    [[nodiscard]] auto format_level() const noexcept -> std::uint16_t {
        return reported_format_level();
    }

    /// Sends `argv` to the gateway listening at `endpoint` (`host:port`)
    /// over the forward link, authenticated as the internal identity, and
    /// returns its whole RESP reply; `nullopt` when forwarding is not set up
    /// or the peer could not be reached in time. The `call_fn` of a
    /// `redis_remote_data_access` (task 16).
    auto data_call(const std::string& endpoint, const std::vector<std::string>& argv)
        -> std::optional<std::string>;

protected:
    ~redis_front_end() = default;

    struct blocked_client;
    /// Per-connection protocol state that is independent of the socket.
    struct session {
        resp_parser _parser;
        resp_writer _writer{2};
        std::optional<redis_identity> _identity;
        /// The replicated ACL's generation `_identity` was read at; a newer
        /// one re-reads it before the next command (task 31).
        std::uint64_t _acl_generation = 0;
        /// Authenticated as `_internal_user`: never forward again.
        bool _internal = false;
        /// `READONLY` (task 32): the client accepts replica reads. Kept for
        /// `CLIENT INFO`'s flags; reads still follow
        /// `KYTHIRA_REDIS_READ_CONSISTENCY`.
        bool _cluster_readonly = false;
        /// `ASKING` (task 32): the next command is served here even when
        /// another gateway leads its slot, as Redis serves an importing
        /// slot after it.
        bool _cluster_asking = false;
        std::string _source;
        /// Remote IPv4 address or IPv6 /64 — the AUTH rate-limit key
        /// (redis_auth_limiter::rate_key). `_source` keeps the port for logs,
        /// but keying the limit on ip:port made it a no-op: every reconnect
        /// gets a fresh source port, so a guesser just opened a new
        /// connection per attempt.
        std::string _rate_key;
        /// When the credential this session authenticated with stops being
        /// good: set only by a credential verifier's acceptance, cleared by
        /// a password AUTH and by RESET. The connection's idle timer closes
        /// the connection at this time, and a command after it is refused.
        std::optional<std::chrono::system_clock::time_point> _expires;
        std::string _client_name;
        /// `CLIENT ID`: unique per connection on this node and never
        /// reused while it runs, like Redis's; 0 only for sessions that
        /// have no connection (internal replays).
        std::uint64_t _client_id{0};
        std::string _lib_name;
        std::string _lib_version;
        /// `CLIENT NO-EVICT` and `NO-TOUCH` (task 45): reported in the
        /// client's flags; no connection is evicted here, and NO-TOUCH does
        /// not touch the LRU (task 47).
        bool _no_evict = false;
        bool _no_touch = false;
        /// The database `SELECT` chose (task 44).
        std::uint32_t _db = 0;
        /// `CLIENT REPLY OFF|SKIP` (task 45): replies are dropped while
        /// off; SKIP drops the next command's.
        bool _reply_off = false;
        bool _reply_skip = false;
        bool _reply_skip_next = false;
        /// `MONITOR` (task 45): the connection streams every command.
        bool _monitor = false;
        /// This connection's own command's monitor line, written after its
        /// reply, as Redis writes it.
        std::string _monitor_echo;
        bool _closing = false;
        /// `KYTHIRA.ISOLATION`; unset means the configured default.
        std::optional<txn_isolation> _isolation;
        /// Inside `MULTI`: commands queued for `EXEC`.
        bool _in_multi = false;
        /// Cluster mode: the slot the commands queued in this MULTI use.
        std::optional<std::uint16_t> _multi_slot;
        /// A command was refused while queuing, so `EXEC` aborts (Redis's
        /// EXECABORT).
        bool _multi_failed = false;
        std::vector<resp_command> _queued;
        /// `WATCH` (snapshot build): the keys, and the oracle timestamp the
        /// first `WATCH` took. `EXEC` validates them from that timestamp;
        /// `EXEC`, `DISCARD` and `UNWATCH` clear them.
        std::set<std::string> _watched;
        std::uint64_t _watch_ts{0};
        /// Set by inbound replication for the command it is applying: the
        /// stream and the command's place in it. `submit` wraps each
        /// proposal in a fence there (redis_stream_fence.hpp), numbering a
        /// command's proposals in `_stream_fence_part`, so a copy that
        /// commits after a retry changes nothing.
        std::optional<redis_stream_fence> _stream_fence;
        std::uint32_t _stream_fence_part{0};
        /// The roles of the node on the other end of an internal session:
        /// from its layer identity (mutual TLS), or implied by the
        /// internal secret. Unset on a client session.
        std::optional<layers::role_set> _peer_roles;
        /// A gateway without `front_end`: the connection's number, which
        /// its front-end affinity hashes, and the front end it is pinned
        /// to (empty until the first call).
        std::uint64_t _conn_id = 0;
        std::string _pinned;
        /// While `EXEC` (or a cross-group write) evaluates commands inside
        /// a transaction (task 11): the transaction's view. Reads come from
        /// it and `exec` records apply to it, nothing is proposed.
        redis_txn_view* _txn_view = nullptr;
        /// While `EXEC` runs: the same transaction's view of another
        /// database's key space (task 44), for `SELECT`, `MOVE` and
        /// `COPY … DB` inside `MULTI`. Null outside `EXEC`.
        std::function<redis_txn_view*(std::uint32_t space)> _txn_space_view;
        /// A client connection, which the gateway can park (task 24); a
        /// `KYTHIRA.CALL`'s session or a test's cannot.
        bool _can_block = false;
        /// Set by a blocking command that found nothing: the gateway parks
        /// the connection and hands this to `park()`.
        std::shared_ptr<blocked_client> _block;
        /// A client connection's pub/sub handle (task 29), set once when
        /// the connection is made and never replaced; null where no
        /// message can be pushed (a `KYTHIRA.CALL`'s session, a test's).
        std::shared_ptr<redis_pubsub::subscriber> _subscriber;
        /// The inbound replication stream's session (task 5): its writes
        /// pass the read-only mode that refuses clients'.
        bool _replication = false;
        /// A client connection's output, for a stream the front end
        /// writes from its own thread (outbound replication, task 6); null
        /// where nothing can be pushed (a `KYTHIRA.CALL`'s session, a
        /// test's).
        std::shared_ptr<redis_session_link> _link;
        /// An external replica's handshake (`REPLCONF listening-port`,
        /// `capa eof`), and once it sent `PSYNC`, its stream's record.
        std::uint16_t _repl_listening_port = 0;
        bool _repl_capa_eof = false;
        std::shared_ptr<redis_feed_replica> _feed_replica;
        /// `CLIENT TRACKING` (task 46): set by the first `TRACKING on`.
        std::shared_ptr<redis_tracking_client> _tracking;
    };

    /// A parked client (task 24). The gateway sets `_resume` before it
    /// parks; the front end calls it once, with the reply, from its
    /// blocking thread, and the connection runs its next command.
    struct blocked_client {
        session* _session = nullptr;
        redis_blocking::request _request;
        std::function<void(std::string)> _resume;
        /// The connection closed: drop the client unanswered.
        std::atomic<bool> _gone{false};
    };

    /// The migration key writer's sink (redis_key_writer.hpp,
    /// redis-migration-tooling task 2): each batch is one `KYTHIRA.LOAD`
    /// record through `propose_exec`, so it takes the normal write path
    /// (forwarding to a leader elsewhere, the format gate, the space
    /// hooks, and a cross-group batch as one transaction). Keys are judged
    /// mutable or not by the operator's identity, as the immutable-value
    /// rule wants (Requirement 3.5). A batch refused as a whole with a
    /// "retry" error is tried again a few times before it fails.
    class migration_sink {
    public:
        migration_sink(redis_front_end& front_end, const session& operator_session)
            : _front_end(front_end) {
            _session._identity = operator_session._identity;
            _session._source = operator_session._source;
            _session._isolation = operator_session._isolation;
            _cmd._argv = {"KYTHIRA.LOAD"};
        }

        auto group_of(const std::string& key) -> std::optional<std::uint64_t> {
            auto desc = _front_end._data.route(key);
            if (!desc) {
                return std::nullopt;
            }
            auto [it, fresh] = _groups.try_emplace(desc->group_id(), _groups.size());
            return it->second;
        }

        auto write(redis_load_mode mode, std::vector<redis_load_item>& items)
            -> std::vector<redis_reply> {
            if (items.empty()) {
                return {};
            }
            // A group below the sorted-set level refuses a batch carrying
            // one whole; answer those keys here and send the rest.
            return redis_load_write_at_level(
                _front_end.group_format_level(items.front()._key), items,
                [&](const std::vector<redis_load_item>& batch) { return send(mode, batch); });
        }

    private:
        auto send(redis_load_mode mode, const std::vector<redis_load_item>& items)
            -> std::vector<redis_reply> {
            auto args = make_redis_load_args(mode, items);
            std::string bits;
            for (const auto& it : items) {
                bits +=
                    _session._identity && redis_acl::key_is_mutable(*_session._identity, it._key)
                        ? '1'
                        : '0';
            }
            std::string last;
            for (int attempt = 0; attempt < 8; ++attempt) {
                if (attempt > 0) {
                    std::this_thread::sleep_for(
                        std::chrono::milliseconds{50 << std::min(attempt, 5)});
                }
                const auto reply =
                    _front_end.propose_exec(_session, _cmd, items.front()._key,
                                            redis_command_id::kythira_load, args, true, bits);
                auto tree = parse_resp2_reply(reply);
                if (!tree) {
                    throw std::runtime_error("unreadable KYTHIRA.LOAD reply");
                }
                if (tree->_kind == redis_reply_kind::array) {
                    return std::move(tree->_elements);
                }
                last = tree->_text;
                if (!tree->is_error() || last.find("retry") == std::string::npos) {
                    break;
                }
            }
            throw std::runtime_error(last.empty() ? "KYTHIRA.LOAD failed" : last);
        }

        redis_front_end& _front_end;
        session _session;
        resp_command _cmd;
        std::map<group_id_type, std::uint64_t> _groups;
    };

    /// The coordinator's view of the shards (`txn_participant_client`):
    /// sends go to the local replica when it leads, and otherwise over the
    /// forward link to the leader's gateway as `KYTHIRA.TXN`. Every send
    /// blocks on the calling worker thread and returns a ready future, so
    /// a multi-shard prepare runs shard by shard; the protocol does not
    /// depend on the prepares overlapping.
    class txn_client {
    public:
        using group_id_type = typename Host::group_id_type;
        using send_future = future_default<std::vector<std::byte>>;

        /// The transaction names keys relative to the keyspace serving when
        /// it begins, for its whole life (task 33).
        explicit txn_client(redis_front_end& front_end)
            : _front_end(front_end), _frame(front_end.txn_frame()) {}

        [[nodiscard]] auto resolve(const std::string& key) -> std::optional<group_id_type>;
        [[nodiscard]] auto send(const std::vector<std::string>& keys,
                                const std::vector<std::byte>& envelope,
                                std::chrono::milliseconds timeout) -> send_future;
        [[nodiscard]] auto refresh(std::exception_ptr error) -> bool;
        [[nodiscard]] auto read(const std::string& key, std::chrono::milliseconds timeout)
            -> txn_read_result<std::string>;
        /// Every key's read, one `KYTHIRA.TXN READMANY` per shard leader
        /// for the keys no local leader serves (`txn_batch_read_client`).
        [[nodiscard]] auto read_many(const std::vector<std::string>& keys,
                                     std::chrono::milliseconds timeout)
            -> std::vector<txn_read_result<std::string>>;
        [[nodiscard]] auto now_ms() const -> std::uint64_t;
        [[nodiscard]] auto frame() const noexcept -> redis_keyspace { return _frame; }
        /// Tier 2 (task 14): the oracle, and a read at a timestamp, through
        /// this gateway or the leader's over `KYTHIRA.TXN TS` / `READAT`.
        [[nodiscard]] auto allocate_timestamps(std::size_t n, std::chrono::milliseconds timeout)
            -> timestamp_range
        requires k_snapshot;
        [[nodiscard]] auto read_at(const std::string& key, std::uint64_t ts,
                                   std::chrono::milliseconds timeout)
            -> txn_read_result<std::string>
        requires k_snapshot;

        /// The entry the last read of `key` found (task 11): null when it
        /// was absent, or when the shard answered without the typed
        /// extension (a gateway from before it).
        [[nodiscard]] auto entry_of(const std::string& key) const
            -> std::shared_ptr<const redis_kv_value_entry>;

    private:
        auto keep(const std::string& key, redis_gateway_detail::txn_typed_read r)
            -> txn_read_result<std::string>;

        redis_front_end& _front_end;
        redis_keyspace _frame;
        std::map<std::string, std::shared_ptr<const redis_kv_value_entry>> _entries;
    };
    friend class txn_client;
    using coordinator_type = transaction_coordinator<txn_client, std::string>;

    // ---- command dispatch ----------------------------------------------------
    /// Every command past the gateway's authentication checks: the
    /// transaction surface, then the per-command handlers. `upper` is the
    /// command name in upper case. Returns the encoded reply.
    auto execute_command(session& s, std::string_view upper, const resp_command& cmd)
        -> std::string;
    /// Before a client's command runs while keys move (task 33): each key
    /// it names (for `EXEC`, each queued command's) is moved into the
    /// serving keyspace first, so the command itself is an ordinary one on
    /// that host. A refusal reply, or nullopt to go on.
    auto promote_keys(session& s, std::string_view upper, const resp_command& cmd)
        -> std::optional<std::string>;
    auto handle_get(session& s, const resp_command& cmd) -> std::string;
    auto handle_exists(session& s, const resp_command& cmd) -> std::string;
    auto handle_strlen(session& s, const resp_command& cmd) -> std::string;
    /// `authorized`: the caller already checked ACL under another name
    /// (`SUBSTR`, which runs as `GETRANGE`).
    auto handle_getrange(session& s, const resp_command& cmd, bool authorized = false)
        -> std::string;
    /// `LCS key1 key2 [options]` (task 42): both keys read where they
    /// are, the answer computed here.
    auto handle_lcs(session& s, const resp_command& cmd) -> std::string;
    auto handle_sort(session& s, const redis_command_info& info, const resp_command& cmd)
        -> std::string;

    // ---- the SCAN family (redis-general-data-types task 12) ---------------

    /// `SCAN cursor [MATCH p] [COUNT n] [TYPE t]`: one call of a walk over
    /// the keyspace in key order, group by group (Requirement 7.1-7.6).
    auto handle_scan(session& s, const resp_command& cmd) -> std::string;
    /// `HSCAN` / `SSCAN key cursor [MATCH p] [COUNT n]`.
    auto handle_member_scan(session& s, std::string_view upper, const resp_command& cmd)
        -> std::string;
    /// `KEYS pattern` (admin, bounded) and `RANDOMKEY`.
    auto handle_keys(session& s, const resp_command& cmd) -> std::string;
    auto handle_randomkey(session& s) -> std::string;
    /// `KYTHIRA.DATA PAGE from has_to to count skip pattern type user
    /// [keyspace]`: a page of the group owning `from` on this node
    /// (internal only); `keyspace` picks the host when the node runs both.
    auto handle_internal_page(session& s, const resp_command& cmd) -> std::string;
    /// `KYTHIRA.CURSOR user command...`: a SCAN-family call forwarded to
    /// the front end that issued its cursor (internal only, one hop).
    auto handle_internal_cursor(session& s, const resp_command& cmd) -> std::string;
    /// One page of the group owning `from`, here or from a node that holds
    /// it; `error` holds the reply when none answered.
    auto fetch_page(session& s, const std::string& from, const std::optional<std::string>& to,
                    std::size_t count, std::size_t skip, const redis_scan_filter& filter,
                    std::string& error, std::optional<redis_keyspace> keyspace = std::nullopt)
        -> std::optional<redis_scan_page>;
    /// The keyspaces a walk of the whole keyspace reads, in order: the one
    /// a migration moves keys out of, then the one commands run on. A key
    /// moving mid-walk goes to the second, which the walk has not reached,
    /// so a key present throughout is seen at least once (task 33).
    [[nodiscard]] auto walked_keyspaces() const -> std::vector<redis_keyspace> {
        const auto serving = serving_keyspace();
        const auto source = moving_from();
        if (source && *source != serving) {
            return {*source, serving};
        }
        return {serving};
    }
    /// The 14-bit index this front end puts in its cursors, and the node a
    /// cursor's index names (Requirement 7.5).
    [[nodiscard]] auto cursor_index_of(const node_id_type& node) const -> std::uint16_t;
    auto node_of_cursor_index(std::uint16_t index) -> std::optional<node_id_type>;
    /// Sends a call with a cursor this front end did not issue to the one
    /// that did; `-ERR invalid cursor` when it cannot be reached.
    auto forward_cursor(session& s, std::uint64_t cursor, const resp_command& cmd) -> std::string;

    // ---- admin tools (redis-general-data-types task 13) -------------------

    /// `KYTHIRA.DELPREFIX prefix`, `FLUSHDB` and `FLUSHALL`: range deletes
    /// per group (Requirement 8.1-8.3).
    auto handle_delprefix(session& s, const resp_command& cmd) -> std::string;
    auto handle_flush(session& s, std::string_view upper, const resp_command& cmd) -> std::string;
    /// `KYTHIRA.RANGEDEL lo has_hi hi`: one range-delete entry proposed on
    /// this node, which leads the group owning `lo` (internal only).
    auto handle_internal_rangedel(session& s, const resp_command& cmd) -> std::string;
    struct range_delete_result {
        std::uint64_t _count = 0;
        std::optional<std::string> _last;
    };
    /// One range-delete entry for the group owning key `at` (in the
    /// ordered key space, `lo` itself), deleting keys of `[lo, hi)` up to
    /// `_range_delete_keys`; `error` holds the reply when it failed.
    auto range_delete_page(session& s, const std::string& at, const std::string& lo,
                           const std::optional<std::string>& hi, std::string& error)
        -> std::optional<range_delete_result>;
    /// The slot key space's `range_delete`: the keys of a byte range are
    /// spread over every slot, so each group in turn repeats its entry
    /// until a short one says it holds no more.
    auto range_delete_slots(session& s, const std::string& lo, const std::optional<std::string>& hi,
                            std::uint64_t& deleted, std::string& error) -> bool;
    /// Every key in `[lo, hi)`, group by group; adds what it removed to
    /// `deleted` even when it fails part way.
    auto range_delete(session& s, const std::string& lo, const std::optional<std::string>& hi,
                      std::uint64_t& deleted, std::string& error) -> bool;
    /// `KYTHIRA.USAGE [prefix] [DEPTH d] [DELIM c]` and its internal page
    /// (`KYTHIRA.DATA USAGE`), and `MEMORY USAGE key` (Requirement 8.4-8.5).
    auto handle_usage(session& s, const resp_command& cmd) -> std::string;
    auto handle_internal_usage(session& s, const resp_command& cmd) -> std::string;
    auto handle_memory(session& s, const resp_command& cmd) -> std::string;
    /// `DEBUG` (task 45): see redis_debug.hpp.
    auto handle_debug(session& s, const resp_command& cmd) -> std::string;
    /// `MEMORY STATS|DOCTOR|MALLOC-STATS|PURGE|HELP` (task 45).
    auto memory_report(session& s, const std::string& sub) -> std::string;
    /// This node's replicas' keys, keys with a deadline and value bytes.
    [[nodiscard]] auto local_data_totals() -> std::tuple<std::size_t, std::size_t, std::size_t>;
    auto fetch_usage(session& s, const std::string& from, const std::optional<std::string>& to,
                     std::size_t depth, const std::string& delim, std::string& error)
        -> std::optional<redis_usage_page>;
    /// Live keys one usage page reads, and the buckets one reply holds.
    static constexpr std::size_t k_usage_page_keys = 10000;
    static constexpr std::size_t k_usage_max_buckets = 1000;

    // ---- tier 1 strings (redis-general-data-types task 3) ------------------

    /// Proposes an `exec` record for `key` (design Component 2) on its
    /// group's leader and renders the reply `apply()` decided. `args` are
    /// the record's arguments in normal form (redis_string_exec.hpp). When
    /// the leader is elsewhere the record goes there as `KYTHIRA.EXEC`, so
    /// the normal form and the user's mutable bit (Requirement 5) travel
    /// with it; `mutable_key` is that bit as the hop carries it.
    ///
    /// A record that names several keys (redis_multi_key_exec.hpp) is
    /// planned first: keys in one group make one record; keys in several
    /// go to `cross_group_exec`. `mutable_bits` is the hop's bitmap, one
    /// `0` or `1` per key in record order.
    auto propose_exec(session& s, const resp_command& cmd, const std::string& key,
                      redis_command_id id, std::vector<std::string> args, bool may_grow,
                      std::optional<std::string> mutable_bits = std::nullopt, int replans = 0)
        -> std::string;
    /// A multi-key write whose keys route to several groups: a multi-Raft
    /// transaction on a transactional build, else `-CROSSSLOT`
    /// (Requirement 6.2, 6.3).
    auto cross_group_exec(session& s, redis_command_id id, const std::vector<std::string>& args,
                          const std::string& mutable_bits) -> std::string;
    /// `DEL`, `UNLINK`, `RENAME`, `RENAMENX`, `COPY`, `MSETNX` with several
    /// keys: syntax checks and normal form (task 6).
    /// Every shipped hash and set command (tasks 7 and 8): writes as `exec`
    /// records with the configured collection limits, reads evaluated on
    /// the entry handle after the node lock is released
    /// (redis_typed_read.hpp).
    auto handle_collection(session& s, const redis_command_info& info, const resp_command& cmd)
        -> std::string;
    /// Every shipped single-key sorted-set command (task 37): arguments
    /// checked in Redis's order, writes as `exec` records in the normal
    /// form of redis_zset_exec.hpp, reads evaluated on the entry handle.
    auto handle_zset(session& s, const redis_command_info& info, const resp_command& cmd)
        -> std::string;
    /// The single-key stream commands (task 39, Requirement 40): writes as
    /// `exec` records in the normal form of redis_stream_exec.hpp, reads
    /// evaluated on the entry handle.
    auto handle_stream(session& s, const redis_command_info& info, const resp_command& cmd)
        -> std::string;
    /// The JSON commands (task 49, Requirement 48.1): writes as `exec`
    /// records of redis_json_exec.hpp, reads on the entry handle, JSON.MGET
    /// one key at a time where each lives.
    auto handle_json(session& s, const redis_command_info& info, const resp_command& cmd)
        -> std::string;
    /// The probabilistic types' commands (task 50, Requirement 48.2):
    /// writes as `exec` records (redis_bloom_exec.hpp), reads on the entry
    /// handle or where the key lives.
    auto handle_probabilistic(session& s, const redis_command_info& info, const resp_command& cmd)
        -> std::string;
    /// `XREAD` (task 39): each stream read where it lives, and with
    /// `BLOCK` parked as the blocking pops are, its `$` resolved first.
    auto handle_xread(session& s, const resp_command& cmd) -> std::string;
    /// The consumer-group writes (task 40): `XGROUP`, `XREADGROUP`, `XACK`,
    /// `XCLAIM` and `XAUTOCLAIM`.
    auto handle_stream_group(session& s, const redis_command_info& info, const resp_command& cmd)
        -> std::string;
    /// One single-key stream read (`argv`), here or at the key's node, as
    /// a reply tree; the string is an error reply already rendered.
    auto stream_read(session& s, const std::vector<std::string>& argv)
        -> std::variant<redis_reply, std::string>;
    /// The geo commands (task 38, Requirement 39): `GEOADD` as the `ZADD`
    /// of its geohash scores; reads and searches computed here on the set
    /// as this front end reads it; the stores proposed as an explicit store
    /// of what the search found (deviation D12).
    auto handle_geo(session& s, const redis_command_info& info, const resp_command& cmd)
        -> std::string;
    /// The bit commands on strings (task 41, Requirement 41.1): `SETBIT`
    /// and `BITOP` proposed in redis_bitmap.hpp's normal form, the reads
    /// answered where the key lives.
    auto handle_bitmap(session& s, const redis_command_info& info, const resp_command& cmd)
        -> std::string;
    /// The HyperLogLog commands (task 41, Requirements 41.2 and 41.3):
    /// `PFADD` and `PFMERGE` proposed as `exec` records, `PFCOUNT` read
    /// where each key lives and counted here.
    auto handle_hll(session& s, const redis_command_info& info, const resp_command& cmd)
        -> std::string;
    /// The sorted-set commands naming several keys: `ZUNION`, `ZINTER`,
    /// `ZDIFF` and `ZINTERCARD` read each key where it lives and combine
    /// here; their `STORE` forms, `ZRANGESTORE` and `ZMPOP` are `exec`
    /// records planned over every key they name.
    auto handle_zset_multi_key(session& s, const redis_command_info& info, const resp_command& cmd)
        -> std::string;
    /// The members and scores of `key` for a set operation: a sorted set,
    /// a set (scored 1), or nothing; or the encoded error that stops it.
    struct zset_input {
        std::shared_ptr<const redis_zset> _zset;
        std::shared_ptr<const redis_set> _set;
    };
    auto zset_input_of(session& s, const std::string& key) -> std::variant<zset_input, std::string>;
    /// The list writes (task 9) in normal form; `nullopt` for any other
    /// command.
    auto handle_list_command(session& s, const redis_command_info& info, const resp_command& cmd)
        -> std::optional<std::string>;
    /// `SPOP`: the members picked here, on the group's leader, and proposed
    /// as an explicit removal (Requirement 9.5).
    auto handle_spop(session& s, const resp_command& cmd) -> std::string;
    /// `SINTER`, `SUNION`, `SDIFF`, `SINTERCARD`: each key read where it
    /// lives, the algebra done here.
    auto handle_set_algebra(session& s, redis_command_id id, const resp_command& cmd)
        -> std::string;
    /// The members of `key` for `handle_set_algebra`, in byte order, or the
    /// encoded error that stops the command.
    auto set_members_of(session& s, const std::string& key)
        -> std::variant<std::vector<std::string>, std::string>;
    auto handle_multi_key_write(session& s, std::string_view upper, const resp_command& cmd)
        -> std::string;
    /// Whether a plain `SET` or `SETEX` of `key` goes as an `exec` record:
    /// the key is in one of the user's mutable prefixes under the
    /// immutable-value rule, and its group has the typed-values gate. The
    /// record carries the mutable bit to the leader; the original record
    /// would reach it as the internal user, who has no mutable prefix.
    auto mutable_exec(const session& s, const std::string& key) -> bool;
    /// Whether `key`'s group has the typed-values gate (or no replica here
    /// says otherwise): the multi-key commands plan as `exec` records.
    auto typed_ready(const std::string& key) -> bool;
    /// Whether `reply` is a data node's refusal before its gate for a group
    /// with no replica here, whose gate typed_ready() could only guess.
    auto refused_by_remote_gate(const std::string& key, std::string_view reply) -> bool;
    /// The `KYTHIRA.FORMAT STATUS` reply (RESP2): this node's level and
    /// each local replica's gate.
    auto format_status_text() -> std::string;
    /// `KYTHIRA.EXEC <command id> <mutable bits> <may grow 0|1> <args...>`:
    /// the internal hop of an `exec` record whose leader is on this node.
    auto handle_internal_exec(session& s, const resp_command& cmd) -> std::string;
    /// SET with options, SETNX, PSETEX, GETSET, the INCR family, GETDEL,
    /// GETEX, APPEND and SETRANGE: syntax checks and normal form.
    auto handle_string_write(session& s, std::string_view upper, const resp_command& cmd)
        -> std::string;
    /// TYPE, TOUCH and OBJECT ENCODING.
    auto handle_key_read(session& s, std::string_view upper, const resp_command& cmd)
        -> std::string;
    /// `DUMP`, `RESTORE`, `MIGRATE` and `OBJECT IDLETIME|FREQ|REFCOUNT|HELP`
    /// (task 43, redis_dump_restore.hpp).
    auto handle_dump(session& s, const resp_command& cmd) -> std::string;
    auto handle_restore(session& s, const resp_command& cmd) -> std::string;
    auto handle_migrate(session& s, const resp_command& cmd) -> std::string;
    auto handle_object(session& s, const resp_command& cmd) -> std::string;
    /// `KYTHIRA.MIGRATE STATUS|PAUSE|RESUME|CANCEL` (redis-migration-tooling
    /// task 2).
    auto handle_migration_job(session& s, const resp_command& cmd) -> std::string;
    /// A job record as `KYTHIRA.MIGRATE STATUS` answers it.
    auto migration_job_reply(session& s, const redis_migration_job& j) -> std::string;
    /// Loads one function library for a migration job, as the job's
    /// operator would with `FUNCTION LOAD REPLACE` (redis-migration-tooling
    /// task 11b): nullopt when it loaded, else why not (a build without
    /// scripts, the cluster's format level, the operator's ACL, bad code).
    auto job_load_library(session& op, const std::string& code) -> std::optional<std::string>;
    /// The function libraries' code from the catalog, for an RDB file or a
    /// replica's sync; empty without a catalog.
    auto catalog_libraries() -> std::vector<std::string>;
    /// A job command's `WAIT`: the job's status once it ends or pauses.
    /// Polls the job store with a growing interval (20 ms up to 1 s): with
    /// the catalog-backed store each poll is a linearizable read of the
    /// catalog group, and a fixed 20 ms poll from a few waiters starved
    /// the group's leader of the time its lease renewals needed.
    auto wait_for_migration_job(session& s, redis_migration_store& store, const std::string& id)
        -> std::string;
    /// `KYTHIRA.RDB IMPORT` (redis-migration-tooling task 3).
    auto handle_rdb(session& s, const resp_command& cmd) -> std::string;
    /// This front end as a job lease owner.
    [[nodiscard]] auto migration_owner() const -> std::string;
    /// `source` inside `_migration_dir`, or the error answer's text.
    [[nodiscard]] auto migration_path(const std::string& source) const
        -> std::variant<std::filesystem::path, std::string>;
    /// Check a command's endpoint options (task 8): files into the
    /// migration directory, the TLS context, and the password reference
    /// readable now; the error answer's text otherwise.
    [[nodiscard]] auto prepare_migration_endpoint(redis_replicaof_options& e) const
        -> std::optional<std::string>;
    /// A job's other side, from this front end's memory (an inline
    /// password) or its credentials reference, with the password read.
    /// nullopt with `error` set when a reference cannot be used, or empty
    /// when the job has neither.
    [[nodiscard]] auto migration_endpoint(const redis_migration_job& job, std::string& error) const
        -> std::optional<redis_replicaof_options>;
    /// `redis_resolve_password` that also opens a `SECRET` from the
    /// catalog (task 11e); the error text when it cannot.
    [[nodiscard]] auto resolve_migration_password(redis_replicaof_options& e) const
        -> std::optional<std::string>;
    /// `KYTHIRA.MIGRATE SECRET SET|DEL|LIST|ROTATE` (task 11e).
    auto migration_secret_command(session& s, const resp_command& cmd) -> std::string;
    /// Log a connection that does not verify the server (`INSECURE`).
    auto note_insecure(const std::string& job, const redis_replicaof_options& e) const -> void;
    /// Run a claimed job on a thread of its own.
    auto start_migration_worker(redis_migration_job job) -> void;
    auto run_rdb_import_job(redis_migration_job job) -> void;
    /// `KYTHIRA.RDB EXPORT` (task 4): create the job.
    auto rdb_export_command(session& s, const resp_command& cmd) -> std::string;
    auto run_rdb_export_job(redis_migration_job job) -> void;
    /// `REPLICAOF`/`SLAVEOF` (task 5): start or stop inbound replication.
    auto handle_replicaof(session& s, const resp_command& cmd) -> std::string;
    /// `ROLE`: `master`, or this cluster as a primary's replica.
    auto handle_role(session& s, const resp_command& cmd) -> std::string;
    /// Outbound replication (task 6, redis_feed_server.hpp). `SYNC` and
    /// `PSYNC` from an external replica start its stream on a thread of
    /// its own and answer nothing themselves: the stream does.
    auto handle_psync(session& s, const resp_command& cmd) -> std::string;
    /// `REPLCONF`: a replica's handshake options, and its `ACK`s (which
    /// get no answer).
    auto handle_replconf(session& s, const resp_command& cmd) -> std::string;
    /// `WAIT numreplicas timeout` (Requirement 6.6): how many external
    /// replicas acknowledged every write applied before it.
    auto handle_wait(session& s, const resp_command& cmd) -> std::string;
    auto run_feed_stream(std::shared_ptr<redis_feed_replica> replica,
                         std::shared_ptr<redis_session_link> link, redis_psync_request request,
                         bool capa_eof) -> void;
    /// One group a stream reads: its feed, and the tap that fills it.
    struct feed_group {
        std::string _name;
        group_id_type _group{};
        std::shared_ptr<redis_feed_tap> _tap;
    };
    /// Under the group's lock: this stream's use of the group's feed,
    /// installing the tap when none is (or another replaced ours).
    auto feed_take_locked(const group_id_type& group, kv_store_type& kv, std::uint64_t applied)
        -> std::shared_ptr<redis_feed_tap>;
    /// The end of a stream's use of `groups`; the last user removes the
    /// tap, so the store pays nothing again (Requirement 6.7).
    auto feed_release(const std::vector<feed_group>& groups) -> void;
    /// The groups as the stream took them are still every group, each
    /// with this stream's tap in place.
    [[nodiscard]] auto feed_groups_intact(const std::vector<feed_group>& groups) -> bool;
    auto stop_feed_streams() -> void;
    [[nodiscard]] auto feed_replica_views() -> std::vector<redis_feed_replica_view>;
    /// One inbound replication job: sync, then apply the stream until
    /// `REPLICAOF NO ONE`, a pause or a cancel.
    auto run_replicate_in_job(redis_migration_job job) -> void;
    /// End the active inbound replication: the worker stops after the
    /// command it is applying, or the job is cancelled when no worker runs
    /// it. Answers once the cluster is writable again.
    auto stop_replication(session& s, const std::string& why) -> void;
    /// `KYTHIRA.MIGRATE FROM` (task 7): create the bulk copy job.
    auto copy_from_command(session& s, const resp_command& cmd) -> std::string;
    /// One bulk copy into the cluster: SCAN + PTTL + DUMP on the source,
    /// the key writer here, then the final pass.
    auto run_copy_in_job(redis_migration_job job) -> void;
    auto run_copy_out_job(redis_migration_job job) -> void;
    /// `KYTHIRA.MIGRATE VERIFY` (task 8): create the verification job.
    auto verify_command(session& s, const resp_command& cmd) -> std::string;
    /// A job just created: its id, or the error answer's text.
    struct started_job {
        std::string _id;
        std::string _error;
    };
    auto start_verify_job(const redis_verify_options& o, const std::string& operator_name,
                          const std::string& credentials_ref) -> started_job;
    /// A copy's `VERIFY`: start the verification job when it is done.
    auto verify_after_copy(const redis_migration_job& job, const redis_replicaof_options& endpoint)
        -> void;
    /// One verification: this cluster's keys read on both sides and
    /// compared, then the other side's keys looked for here.
    auto run_verify_job(redis_migration_job job) -> void;
    /// `KYTHIRA.CLUSTER JOIN|LEAVE|MEMBERS` (task 13,
    /// redis_front_end_cluster_member_impl.hpp).
    auto handle_kythira_cluster(session& s, const resp_command& cmd) -> std::string;
    auto cluster_join(session& s, const resp_command& cmd) -> std::string;
    auto cluster_leave(session& s) -> std::string;
    /// One Redis Cluster member, until `LEAVE`, a lost lease or a stop.
    auto run_cluster_member_job(redis_migration_job job) -> void;
    /// A member's lease: a third of its node timeout, within 1-10 s.
    [[nodiscard]] auto member_lease_ms(const redis_migration_job& j) const -> std::uint64_t;
    /// Bus ports for members here: reserve one (0: none free), give it
    /// back, and whether one is free.
    auto take_member_bus_port() -> std::uint16_t;
    auto give_member_bus_port(std::uint16_t port) -> void;
    [[nodiscard]] auto member_bus_port_free() -> bool;
    /// The cluster as a member running here sees it (task 13c): the view
    /// of the member with the smallest node id, or none when no member
    /// runs here. `CLUSTER` answers and `-MOVED` come from it.
    [[nodiscard]] auto cluster_member_view() const -> std::shared_ptr<const redis_member_view>;
    /// Read the view of the member `svc` runs and store it for clients,
    /// unless a view read after it is stored already
    /// (redis_member_view_order says why).
    auto publish_member_view(redis_cluster_member_service& svc) -> void;
    /// The client address ("ip:port") of the gateway holding a member
    /// when this gateway runs none (task 15b): a cluster client still
    /// connected here after the member moved on is sent there, never
    /// served as if this were a plain node. Read from the catalog at most
    /// once a second. None: no member (or no bus here); empty: a member
    /// whose holder cannot be named yet (taking over, or this gateway's
    /// lease from before a restart), so clients wait.
    [[nodiscard]] auto cluster_member_elsewhere() -> std::optional<std::string>;
    /// Whether a member running here is importing `slot` (task 14).
    [[nodiscard]] auto cluster_member_importing(std::uint16_t slot) const -> bool;
    /// `KYTHIRA.CLUSTER IMPORT` (task 14): ask a member to import slots.
    auto cluster_import(session& s, const resp_command& cmd) -> std::string;
    /// One member's slot imports, on a thread of the member's worker.
    auto run_member_import(const redis_migration_job& job, redis_member_import_state& state)
        -> void;
    /// `KYTHIRA.CLUSTER EXPORT` (task 14b): ask a member to give slots to
    /// a Redis node.
    auto cluster_export(session& s, const resp_command& cmd) -> std::string;
    /// One member's slot exports, after its imports, on the same thread.
    auto run_member_export(const redis_migration_job& job, redis_member_import_state& state)
        -> void;
    /// For a command on `slot` while a member here exports it: `-TRYAGAIN`
    /// for keys being moved or a mix of moved and present keys, `-ASK` when
    /// none is here any more; none when the command runs here.
    auto member_export_redirect(session& s, std::uint16_t slot,
                                const std::vector<std::string_view>& keys,
                                std::optional<redis_member_export_hold>& hold)
        -> std::optional<std::string>;
    /// How many of `keys` hold a value, as `s` (none when that could not be
    /// read). With transactions the keys are read through one, so a key a
    /// committed transaction deleted counts as gone even while that delete
    /// still waits as an intent on its shard, invisible to plain reads.
    auto member_keys_present(const session& s, const std::set<std::string_view>& keys)
        -> std::optional<std::size_t>;
    /// The command `hold` let through has finished.
    auto member_export_release(const redis_member_export_hold& hold) -> void;
    /// Every key of `slots`: a range per slot in the slot keyspace, one
    /// walk of the keyspace in the ordered one. None, with `error` set,
    /// when a group did not answer.
    auto keys_in_slots(session& s, const std::vector<std::uint16_t>& slots, std::string& error)
        -> std::optional<std::vector<std::string>>;
    /// Claim jobs nobody runs (pending, or a lease left to expire) and
    /// reap finished workers; from `run_maintenance`, every few seconds.
    auto run_migration_jobs() -> void;
    /// The `DUMP` body of `key`'s value, `nullopt` when it holds none; on a
    /// read failure `error` gets the encoded reply (and `forward_to` a
    /// leader to ask, when one is known).
    /// Its second member is the value's deadline (0: none).
    auto dump_of(session& s, const std::string& key, std::string& error,
                 std::optional<node_id_type>& forward_to)
        -> std::optional<std::pair<std::string, std::uint64_t>>;
    /// Whether `host:port` is a gateway of this cluster (MIGRATE refuses a
    /// target sharing this keyspace, Requirement 44.2).
    auto is_own_endpoint(const std::string& host, std::uint16_t port) -> bool;
    /// Seconds since this leader last saw `key` touched, 0 when unknown.
    auto idle_seconds(const std::string& key) -> std::int64_t;
    /// `OBJECT FREQ`: the key's decayed LFU counter, on this node's
    /// statistics (task 47).
    auto access_frequency(const std::string& key) -> std::int64_t;
    auto handle_ttl(session& s, const resp_command& cmd) -> std::string;
    auto handle_set(session& s, const resp_command& cmd, bool with_expiry) -> std::string;
    auto handle_del(session& s, const resp_command& cmd) -> std::string;
    /// `INFO [section ...]`: the default sections, `all`/`everything`, or
    /// named ones, `keyspace`, `commandstats` and `errorstats` among them
    /// (task 13, Requirement 22.2).
    auto handle_info(session& s, const resp_command& cmd) -> std::string;
    /// `SLOWLOG GET [n] | LEN | RESET | HELP` (Requirement 22.3).
    auto handle_slowlog(session& s, const resp_command& cmd) -> std::string;
    /// Counts one finished command for `INFO commandstats` and `errorstats`
    /// and, past the threshold, records it in the slow log.
    auto record_command(const session& s, std::string_view upper, const resp_command& cmd,
                        const std::string& reply, std::chrono::steady_clock::duration elapsed)
        -> void;
    [[nodiscard]] auto commandstats_text() const -> std::string;
    /// `LATENCY ...` (task 45, redis_latency.hpp).
    auto handle_latency(session& s, const resp_command& cmd) -> std::string;
    /// `LOLWUT [VERSION v] [args...]` (task 45, redis_lolwut.hpp).
    auto handle_lolwut(session& s, const resp_command& cmd) -> std::string;
    /// `WAITAOF numlocal numreplicas timeout` (task 45, D18).
    auto handle_waitaof(session& s, const resp_command& cmd) -> std::string;
    /// `INFO latencystats` lines (task 45).
    [[nodiscard]] auto latencystats_text() const -> std::string;
    [[nodiscard]] auto errorstats_text() const -> std::string;
    /// `HELLO`'s `mode` and `INFO`'s `redis_mode`: `cluster` only in the
    /// Cluster protocol compatibility mode (redis-general-data-types
    /// Requirement 1.6).
    [[nodiscard]] auto server_mode() const noexcept -> const char* {
        return _config._cluster_compat_mode ? "cluster" : "standalone";
    }
    /// `INFO`'s `kythira_membership`: where front ends come from.
    [[nodiscard]] auto membership_mode_name() const noexcept -> const char* {
        switch (_membership_mode.load()) {
            case membership_mode::dns:
                return "dns";
            case membership_mode::group:
                return "group";
            case membership_mode::config:
                break;
        }
        return "config";
    }
    auto handle_command(session& s, const resp_command& cmd) -> std::string;
    auto handle_dbsize(session& s) -> std::string;

    // ---- transactions (multi-raft-transactions task 9) -------------------------
    /// Whether a command is one the transaction surface owns. Off, they fall
    /// through to today's dispatch (unknown command, or single-key only).
    [[nodiscard]] auto is_txn_command(std::string_view upper, const resp_command& cmd) const
        -> bool;
    auto execute_txn_command(session& s, std::string_view upper, const resp_command& cmd)
        -> std::string;
    auto handle_mset(session& s, const resp_command& cmd) -> std::string;
    auto handle_mget(session& s, const resp_command& cmd) -> std::string;
    auto handle_multi_del(session& s, const resp_command& cmd) -> std::string;
    auto handle_exec(session& s) -> std::string;
    /// Inside a transaction (`s._txn_view` set): `exec` record `id` with
    /// `args` evaluated against the view, and its reply rendered.
    auto txn_view_exec(session& s, std::string_view name, const std::string& key,
                       redis_command_id id, const std::vector<std::string>& args,
                       const std::string& mutable_bits) -> std::string;
    /// `MSET` and `MGET` inside a transaction, against the view.
    auto txn_view_mset_mget(session& s, std::string_view upper, const resp_command& cmd)
        -> std::string;
    /// The view over `coordinator`'s reads, with each read's entry from
    /// `client` (task 11).
    auto make_txn_view(coordinator_type& coordinator, txn_client& client) -> redis_txn_view;
    /// Puts each write the view holds into `coordinator`, as its record.
    /// The refusal reply when a collection's group lacks the gate.
    auto stage_txn_writes(session& s, coordinator_type& coordinator, const redis_txn_view& view,
                          std::optional<redis_keyspace> foreign_space = std::nullopt)
        -> std::optional<std::string>;
    /// `MOVE` and `COPY … DB` against the views of `EXEC` (task 44).
    auto txn_view_copy_between(session& s, const std::string& src, const std::string& dst,
                               std::uint32_t db, bool replace, bool move) -> std::string;
    auto handle_isolation(session& s, const resp_command& cmd) -> std::string;
    auto handle_watch(session& s, const resp_command& cmd) -> std::string;
    auto handle_internal_txn(session& s, const resp_command& cmd) -> std::string;
    /// `KYTHIRA.DATA ROUTE|ROUTES|PROPOSE`: the data-layer API a front end
    /// without a replica of a key's group calls (redis_data_wire.hpp).
    auto handle_data(session& s, const resp_command& cmd) -> std::string;
    /// `KYTHIRA.DATA PROPOSE`'s answer bytes, from `d`'s host.
    auto data_propose(redis_data_access<Host>& d, const resp_command& cmd) -> std::string;
    /// `KYTHIRA.DATA READ`'s answer bytes, from this node's own replica in
    /// `d`'s host.
    auto data_read(redis_data_access<Host>& d, redis_data_wire::read_mode mode,
                   const std::string& key) -> std::string;
    /// Why this front end cannot serve with its layer roles and store, or
    /// `nullopt`; checked at `start()`.
    [[nodiscard]] auto layer_refusal() const -> std::optional<std::string>;
    /// Whether this node runs no gateway: client sessions are refused,
    /// internal ones served.
    [[nodiscard]] auto serves_no_clients() const noexcept -> bool {
        return !_config._layer_roles.has(layers::role::gateway);
    }
    /// Whether commands go to remote front ends (a gateway without
    /// `front_end`, task 17).
    [[nodiscard]] auto remote_front_ends() const noexcept -> bool {
        return _config._layer_roles.has(layers::role::gateway) &&
               !_config._layer_roles.has(layers::role::front_end);
    }
    /// Whether calls between this node and others need layer identities:
    /// it is not co-located, or it holds a layer identity of its own.
    [[nodiscard]] auto layer_tls_required() const noexcept -> bool {
        return !redis_roles_colocated(_config._layer_roles) && !_config._insecure_plaintext;
    }
    /// Whether the forward link can reach other nodes at all: something to
    /// authenticate with (the internal secret, or a layer identity) over
    /// TLS, or plaintext explicitly allowed.
    [[nodiscard]] auto can_call_peers() const -> bool;
    /// `KYTHIRA.CALL <state> <command> <arg>...` from a gateway: runs the
    /// command as the connection the state describes and answers with
    /// what the call wire says (redis_call_wire.hpp).
    auto handle_call(session& s, const resp_command& cmd) -> std::string;
    /// The roles an internal session's caller has, checked against what
    /// `upper` needs (Requirement 19.2); the refusal, or nullopt.
    auto peer_role_refusal(session& s, std::string_view upper) -> std::optional<std::string>;
    /// This node's layer identity: the URI SAN of its forwarding client
    /// certificate naming this cluster, if it has one.
    [[nodiscard]] auto own_identity() const -> std::optional<layers::identity>;
    /// The client TLS context for the forward link, rebuilt when its files
    /// change (Requirement 19.5); null when forwarding is plaintext.
    auto forward_tls_context() -> std::shared_ptr<boost::asio::ssl::context>;

    /// One request/reply on the forward link, telling apart a request that
    /// never left from one whose answer was lost (Requirement 17.2).
    struct exchange_result {
        enum class kind : std::uint8_t {
            not_sent,
            lost,
            answered
        };
        kind _kind = kind::not_sent;
        std::string _reply;
        std::string _error;
    };
    /// `budget` bounds the whole exchange; zero means the command timeout.
    auto exchange(const std::vector<std::string>& argv, const std::string& endpoint,
                  std::chrono::milliseconds budget = std::chrono::milliseconds{0})
        -> exchange_result;
    /// `routes` with the addresses of every node they name.
    auto data_routes_payload(std::vector<typename Host::descriptor_type> routes)
        -> redis_data_wire::routes_payload<group_id_type, node_id_type>;
    /// Queue one command inside `MULTI`, or refuse it (and doom the `EXEC`).
    auto queue_in_multi(session& s, std::string_view upper, const resp_command& cmd) -> std::string;
    [[nodiscard]] auto isolation_of(const session& s) const -> txn_isolation;
    [[nodiscard]] auto make_options(const session& s) const -> txn_options;
    /// Reply for a commit that did not commit, or empty when it did.
    auto outcome_error(session& s, const txn_outcome<std::string>& outcome) -> std::string;
    /// A `SET` command for `value`, with SETEX's deadline resolved now.
    [[nodiscard]] auto set_command(const std::string& key, std::string_view value,
                                   std::uint64_t expire_at_ms) const -> std::vector<std::byte>;
    /// Send one envelope to the shard owning `keys`; the encoded result.
    /// Keys and envelope name keys relative to keyspace `frame`
    /// (redis_txn_keyspace.hpp): one naming the other keyspace goes to its
    /// host, translated into that host's own frame and back. A transaction
    /// keeps the frame it began in (`txn_client`), so a keyspace migration
    /// switching the serving host mid-transaction moves none of its keys.
    auto txn_send(redis_keyspace frame, const std::vector<std::string>& keys,
                  const std::vector<std::byte>& envelope, std::chrono::milliseconds timeout)
        -> std::vector<std::byte>;
    /// `txn_send` on host `d`, whose own frame `keys` and `envelope` are
    /// in; a peer is asked for keyspace `ks` (`KYTHIRA.TXN SENDTO`) when
    /// it is set, else for its serving one.
    auto txn_send_to(redis_data_access<Host>& d, std::optional<redis_keyspace> ks,
                     const std::vector<std::string>& keys, const std::vector<std::byte>& envelope,
                     std::chrono::milliseconds timeout) -> std::vector<std::byte>;
    /// The read and, for a live key, its entry (task 11).
    auto txn_read(redis_keyspace frame, const std::string& key, std::chrono::milliseconds timeout)
        -> redis_gateway_detail::txn_typed_read;
    /// `txn_read` of every key in `keys`, in order: a local leader's keys
    /// here, the rest one `KYTHIRA.TXN READMANY` per shard, and any key a
    /// batch did not answer through `txn_read`.
    auto txn_read_many(redis_keyspace frame, const std::vector<std::string>& keys,
                       std::chrono::milliseconds timeout)
        -> std::vector<redis_gateway_detail::txn_typed_read>;
    /// Keys per `KYTHIRA.TXN READMANY`, so one reply (every value it reads)
    /// stays a bounded buffer however many keys an MGET names.
    static constexpr std::size_t k_read_many_keys = 256;
    /// The read on this replica, or nullopt when it does not lead the shard.
    auto txn_read_local(redis_keyspace frame, const std::string& key)
        -> std::optional<redis_gateway_detail::txn_typed_read>;
    /// The read of bare `key` on host `d`'s replica here.
    auto txn_read_local_on(redis_data_access<Host>& d, const std::string& key)
        -> std::optional<redis_gateway_detail::txn_typed_read>;
    /// The host of keyspace `ks` on this node, or null.
    [[nodiscard]] auto data_of(redis_keyspace ks) noexcept -> redis_data_access<Host>*;
    /// The host commands run on: the node's own until a keyspace migration
    /// switches it to the target's (task 33).
    [[nodiscard]] auto data() noexcept -> redis_data_access<Host>& {
        // A command of a connection in another database (task 44).
        if (const auto& db = redis_gateway_detail::t_database; db._owner == this) {
            return *static_cast<redis_data_access<Host>*>(db._access);
        }
        return *_serving.load(std::memory_order_acquire);
    }
    [[nodiscard]] auto data() const noexcept -> const redis_data_access<Host>& {
        if (const auto& db = redis_gateway_detail::t_database; db._owner == this) {
            return *static_cast<const redis_data_access<Host>*>(db._access);
        }
        return *_serving.load(std::memory_order_acquire);
    }
    /// `n` timestamps from the host's oracle, or from the oracle leader's
    /// gateway over `KYTHIRA.TXN TS` (tier 2).
    auto txn_allocate_timestamps(std::size_t n, std::chrono::milliseconds timeout)
        -> timestamp_range;
    /// The newest version of `key` at or below `ts`, and any intent, from
    /// the shard leader after a read-index round (tier 2).
    /// @throws snapshot_too_old_exception below the shard's safe point.
    auto txn_read_at(const std::string& key, std::uint64_t ts, std::chrono::milliseconds timeout)
        -> redis_gateway_detail::txn_typed_read;
    /// That read on this replica, or nullopt when it does not lead the
    /// shard (or lost it, or the key moved, during the read).
    auto txn_read_at_local(const std::string& key, std::uint64_t ts,
                           std::chrono::milliseconds timeout)
        -> std::optional<redis_gateway_detail::txn_typed_read>;
    /// A plain write met `holder`'s lock: finish that transaction if its
    /// time is up. True when the key may now be free.
    auto resolve_lock(const std::string& key, const txn_id& holder, const std::string& primary)
        -> bool;

    // ---- read/write plumbing ---------------------------------------------------
    /// Outcome of a local lookup: the handle, or a reason it could not be
    /// served here (in which case `_forward_to` may name a leader). The
    /// context, taken under the same lock, lets the bytes be read after it is
    /// released.
    struct read_result {
        entry_handle _entry;
        value_context _context{};
        std::string _error;  ///< encoded reply if the read failed
        std::optional<node_id_type> _forward_to;
    };
    auto read_local(session& s, const std::string& key) -> read_result;
    /// `result`, when given, receives the entry's apply result. With
    /// `keys`, the entry names all of them and goes to the group owning
    /// every one; `moved`, when given, is set when a split moved one away
    /// (the routes are learnt, so planning again sees the new layout).
    auto submit(session& s, const std::string& key, const std::vector<std::byte>& command,
                std::string& error_reply, std::optional<node_id_type>& forward_to,
                std::vector<std::byte>* result = nullptr,
                const std::vector<std::string>* keys = nullptr, bool* moved = nullptr) -> bool;
    /// `keep_resp2`: return the hop's RESP2 reply untouched, for a handler
    /// that renders it for the client itself (sorted sets).
    auto forward(session& s, const resp_command& cmd, const node_id_type& to,
                 bool keep_resp2 = false) -> std::optional<std::string>;
    /// The forward link itself, with none of `forward()`'s one-hop and
    /// session checks: `KYTHIRA.TXN` is one hop by construction, as the
    /// receiving gateway never forwards it again.
    auto forward_argv(const std::vector<std::string>& argv, const node_id_type& to,
                      std::string_view what) -> std::optional<std::string>;
    auto forward_endpoint(const node_id_type& to) -> std::optional<std::string>;
    /// `forward_argv` to a resolved `host:port`.
    auto forward_to_endpoint(const std::vector<std::string>& argv, const std::string& endpoint,
                             std::string_view what) -> std::optional<std::string>;
    auto locate(const std::string& key, std::string& error_reply,
                std::optional<node_id_type>& forward_to) -> group_node_type*;
    [[nodiscard]] static auto data_error(redis_data_status status) -> std::string;
    /// `access` overrides what the command needs of its keys
    /// (`redis_key_access` bits), as `SET ... GET` needs a read scope too.
    auto authorize(session& s, std::string_view upper, const std::vector<std::string_view>& keys,
                   std::optional<unsigned> access = std::nullopt) -> std::optional<std::string>;
    auto audit(session& s, std::string_view command, std::string_view outcome) -> void;
    auto emit(std::string_view name, std::string_view command, std::int64_t count = 1) -> void;
    auto emit_duration(std::string_view name, std::string_view command, std::chrono::nanoseconds d)
        -> void;
    [[nodiscard]] static auto now_ms() -> std::uint64_t;
    [[nodiscard]] auto is_expired(const entry_type& e) const -> bool;
    auto touch_lru(group_id_type group, const std::string& key) -> void;
    auto forget_lru(group_id_type group, const std::string& key) -> void;
    auto handle_advise(session& s, const resp_command& cmd) -> std::string;

    // ---- format level and gate (redis-general-data-types task 2) ----------

    /// `KYTHIRA.FORMAT STATUS | LEVEL | UPGRADE <level>`.
    auto handle_format(session& s, const resp_command& cmd) -> std::string;
    /// `KYTHIRA.FORMAT UPGRADE <level>`: check every node, then gate every
    /// group (design Component 8).
    auto format_upgrade(session& s, std::uint16_t level) -> std::string;
    /// A peer's format level over the forwarding link, or `nullopt` when it
    /// cannot be asked or does not answer.
    auto peer_format_level(const node_id_type& node) -> std::optional<std::uint16_t>;
    /// The level this node reports: `_reported_format_level`, else
    /// `k_node_format_level`.
    [[nodiscard]] auto reported_format_level() const noexcept -> std::uint16_t {
        const std::uint16_t level = _config._reported_format_level != 0
                                        ? _config._reported_format_level
                                        : k_node_format_level;
        return _config._data_types ? level : std::min(level, k_redis_base_format_level);
    }
    /// Whether this node serves `info`'s command: shipped, and not a phase 1
    /// command on a node without the data types. `KYTHIRA.FORMAT` (task 2)
    /// stays: peers ask every node's level before a gate, and a node
    /// without the data types must answer 2 so that the gate is refused.
    [[nodiscard]] auto serves(const redis_command_info* info) const noexcept -> bool {
        // The JSON commands only with `_json` (CONFIG_REDIS_GATEWAY_JSON),
        // so a build without them neither lists nor serves them.
        return info != nullptr && info->status == redis_command_status::shipped &&
               (_config._data_types || info->task <= k_redis_format_gate_task) &&
               (_config._json || info->group != "json") &&
               (_config._probabilistic || !redis_probabilistic_group(info->group));
    }
    /// Sends `argv` to `node`'s gateway on the internal link and returns the
    /// raw reply, or `nullopt` when there is no link or no answer in time.
    auto call_peer(const node_id_type& node, const std::vector<std::string>& argv)
        -> std::optional<std::string>;
    /// The format level `key`'s group has passed a gate for, when this node
    /// holds a replica of it; `nullopt` otherwise (the group's own apply
    /// then refuses a typed record before its gate).
    auto group_format_level(const std::string& key) -> std::optional<std::uint16_t>;
    /// The gate refusal for a command that needs `level` on `key`, if the
    /// local replica of its group has not passed that gate.
    auto format_refusal(session& s, const std::string& key, std::uint16_t level)
        -> std::optional<std::string>;

    // ---- the catalog group (redis-general-data-types task 23) -----------

    /// `KYTHIRA.CATALOG STATUS | VERSION | GET <setting> | SET <setting>
    /// <value> | DEL <setting> | LIST`: the cluster settings in the catalog.
    auto handle_catalog(session& s, const resp_command& cmd) -> std::string;
    /// `KYTHIRA.KEYSPACE MIGRATE TO KEYSPACE [GROUPS n] | STATUS | ABORT`, and
    /// the gateways' own `COUNT KEYSPACE <group>` (task 33).
    auto handle_keyspace(session& s, const resp_command& cmd) -> std::string;
    /// `SELECT`'s work (task 44): database `db` usable here, its key space
    /// founded first if no client selected it before. An error reply, or
    /// none when `s` may switch to it.
    auto select_database(session& s, std::uint32_t db) -> std::optional<std::string>;
    /// Founds key space `space`'s groups and gates them at `level`.
    /// `SWAPDB` (task 44).
    auto handle_swapdb(session& s, const resp_command& cmd) -> std::string;
    /// `MOVE` and `COPY … DB` into another database (task 44).
    auto copy_between_databases(session& s, const std::string& src, const std::string& dst,
                                std::uint32_t db, bool replace, bool move) -> std::string;
    auto found_database(session& s, std::uint32_t space, std::uint16_t level)
        -> std::optional<std::string>;
    /// The refusal for a data-layer call that names no keyspace (from a
    /// front end without data that runs one host, or an older build) while
    /// this node runs both and a migration moves keys, or after the cluster
    /// cut over to the keyspace this node was not started with: the
    /// caller's routes, keys and group ids are another keyspace's, and its
    /// writes would skip the move (task 33). `nullopt` when the call may
    /// run. A front end running both hosts names the keyspace in each call.
    auto unnamed_keyspace_refusal(session& s) -> std::optional<std::string>;
    /// The refusal for a data-layer call that writes or reads keyspace `ks`
    /// while it is the source keys move out of (copying, paused): every
    /// gateway the catalog knows serves the target by then, so the caller
    /// is a front end that has not switched yet, and its write would land
    /// behind a move. `moves_out` says the call only removes moved keys (a
    /// move's own transaction), which the source still takes.
    auto source_keyspace_refusal(session& s, redis_keyspace ks, bool moves_out)
        -> std::optional<std::string>;
    /// One copier pass (task 33): each source group this node leads moves
    /// up to a sweep batch of its keys into the target, and drops the ones
    /// that expired. Then, at most once a second, the cut-over check.
    auto run_copier() -> std::size_t;
    /// The keys left in `ks`'s groups, from local replicas (a lagging one
    /// holds at least as many, since the source only loses keys) or the
    /// leaders' gateways; nullopt when some group could not be counted.
    auto keyspace_keys(redis_keyspace ks) -> std::optional<std::uint64_t>;
    /// Records the cut-over when the source holds no keys.
    auto maybe_cut_over() -> void;
    /// Writes `b` to the catalog and follows it here; an error text when the
    /// write failed or some node did not confirm it.
    auto keyspace_write(const redis_catalog::batch& b) -> std::optional<std::string>;
    /// `KYTHIRA.DATA CATALOG ...` (internal): see redis_catalog_access.hpp.
    auto handle_catalog_data(session& s, const resp_command& cmd) -> std::string;
    /// This node's way to the catalog, made on first use.
    auto catalog() -> redis_catalog::access&;
    /// Founds the catalog on its voters during `UPGRADE 4`: an error line,
    /// or nullopt once a majority holds a replica.
    auto found_catalog(session& s) -> std::optional<std::string>;
    /// The gateways of the data nodes this node knows.
    auto catalog_data_endpoints() -> std::vector<std::string>;

    // ---- blocking list commands (redis-general-data-types task 24) ------

    /// `BLPOP`, `BRPOP`, `BLMOVE`, `BRPOPLPUSH`, `BLMPOP` and the sorted-set
    /// `BZPOPMIN`, `BZPOPMAX`, `BZMPOP`: one try of the
    /// non-blocking form, then (on a client connection, outside `MULTI`)
    /// `s._block`, which parks the connection.
    auto handle_blocking(session& s, redis_command_id id, const resp_command& cmd) -> std::string;
    /// One try of every attempt of `r`, in order, on `s`. With `probe`,
    /// an attempt whose lists are all empty by `LLEN` is not popped.
    auto block_attempt(session& s, const redis_blocking::request& r, bool probe)
        -> std::pair<redis_blocking::attempt_result, std::string>;
    /// Takes a parked client: registers it and its keys' watches.
    auto park(std::shared_ptr<blocked_client> client) -> void;
    /// `KYTHIRA.DATA WATCH <key> <lease-ms> <endpoint>` (a group leader) and
    /// `KYTHIRA.DATA WOKEN <key>...` (a front end).
    auto handle_block_data(session& s, const resp_command& cmd) -> std::string;
    /// A local proposal touching `keys` committed: wake the front ends that
    /// watch any of them, and tell the gateways tracking them (task 46;
    /// `origin` is the writing connection's id when it is this node's).
    /// Cheap when nothing is watched or tracked.
    auto note_written(const std::vector<std::string>& keys, std::uint64_t origin = 0) -> void;
    /// As `note_written`, for an encoded entry.
    auto note_written_entry(const std::vector<std::byte>& entry) -> void;
    /// Where leaders reach this front end with `WOKEN`.
    auto block_endpoint() -> std::optional<std::string>;
    auto start_blocking() -> void;
    auto stop_blocking() -> void;

    // ---- client-side caching, a leader's half (task 46) -------------------
    /// `KYTHIRA.DATA TRACK <lease-ms> <endpoint> <key>...` (register keys
    /// this node leads), `TRACKRENEW <lease-ms> <endpoint> <group> <term>...`
    /// (the groups no longer led under that term) and `TRACKPREFIX
    /// <lease-ms> <endpoint> <prefix>...` (a gateway's BCAST prefixes).
    auto handle_track_data(session& s, const resp_command& cmd) -> std::string;
    /// Registers `keys` for `endpoint` with this node as their leader: per
    /// key, the group and term, or nothing where this node does not lead.
    auto track_register(const std::string& endpoint, std::span<const std::string> keys,
                        std::chrono::milliseconds lease)
        -> std::vector<std::optional<std::pair<group_id_type, std::uint64_t>>>;
    /// Of `groups` (with the terms `endpoint` registered them under), the
    /// ones this node no longer leads under that term, or holds nothing of.
    auto track_renew(const std::string& endpoint,
                     const std::vector<std::pair<group_id_type, std::uint64_t>>& groups,
                     std::chrono::milliseconds lease) -> std::vector<group_id_type>;
    auto track_prefixes(const std::string& endpoint, std::set<std::string> prefixes,
                        std::chrono::milliseconds lease) -> void;
    /// Tells the gateways tracking any of `keys` (or, `keys` null, every
    /// gateway tracking anything: a flush).
    auto note_tracked(const std::vector<std::string>* keys, std::uint64_t origin) -> void;
    auto start_tracking_sender() -> void;
    auto tracking_sender() -> void;
    auto stop_tracking_sender() -> void;

    // ---- pub/sub (redis-general-data-types task 29) -----------------------

    /// `SUBSCRIBE`, `UNSUBSCRIBE`, `PSUBSCRIBE`, `PUNSUBSCRIBE`, `PUBLISH`
    /// and `PUBSUB`, answered at the connection's gateway.
    auto handle_pubsub(session& s, std::string_view upper, const resp_command& cmd) -> std::string;
    /// What a RESP2 connection with subscriptions may not run, refused as
    /// Redis refuses it; nullopt when `upper` may run.
    auto subscribed_refusal(session& s, std::string_view upper, const resp_command& cmd)
        -> std::optional<std::string>;
    /// `KYTHIRA.PUBLISH <channel> <message> ...` from another gateway:
    /// delivered to this gateway's subscribers only.
    auto handle_internal_publish(session& s, const resp_command& cmd) -> std::string;
    /// Drops a closed connection's subscriptions.
    auto pubsub_forget(const std::shared_ptr<redis_pubsub::subscriber>& sub) -> void;
    /// The other gateways' internal addresses, without this one.
    auto pubsub_peers() -> std::vector<std::string>;
    auto start_pubsub() -> void;
    auto stop_pubsub() -> void;
    /// The sender thread: sends queued messages to the other gateways and
    /// disconnects subscribers the ACL no longer lets subscribe.
    auto pubsub_loop() -> void;
    auto pubsub_revocation_sweep() -> void;
    /// Sharded pub/sub (task 30): `SSUBSCRIBE`/`SUNSUBSCRIBE`, `SPUBLISH`
    /// through the channel's group leader, the leader's fan-out and its
    /// `KYTHIRA.DATA SSUBSCRIBE|SPUBLISH`, and the gateway's registrations.
    auto shard_subscription(session& s, bool subscribing, const resp_command& cmd) -> std::string;
    auto spublish(session& s, const std::string& channel, const std::string& payload)
        -> std::string;
    auto shard_fan_out(const std::string& channel, const std::string& payload) -> std::size_t;
    auto handle_shard_data(session& s, const resp_command& cmd) -> std::string;
    auto shard_register(const std::string& channel, std::size_t count) -> bool;
    auto shard_renew() -> void;
    /// Keyspace notifications (task 30): `CONFIG GET|SET`, the flags from
    /// the catalog, and the events of a write this node's leader committed.
    auto handle_config(session& s, const resp_command& cmd) -> std::string;
    auto config_get(session& s, const std::vector<std::string>& patterns) -> std::string;
    auto config_set(session& s, const resp_command& cmd) -> std::string;
    /// What CONFIG GET prints for `p`: the catalog's value, else the node's
    /// own setting for a mapped parameter, else Redis's default.
    auto config_value(const redis_config_param& p, const redis_catalog::state* st) const
        -> std::string;
    auto config_resetstat() -> void;
    auto refresh_notify_flags(bool force) -> void;
    /// `CLIENT PAUSE` across the cluster (redis-migration-tooling task
    /// 11c): the pause from the catalog, read again when the catalog moved
    /// on (or `force`), and how long `cmd` must wait before it runs on `s`
    /// (zero: run it now). The connection holds the command meanwhile.
    auto refresh_client_pause(bool force) -> void;
    [[nodiscard]] auto client_pause_wait(const session& s, const resp_command& cmd)
        -> std::chrono::milliseconds;
    /// `CLIENT PAUSE <ms> [WRITE|ALL]` and `CLIENT UNPAUSE`.
    auto client_pause(session& s, const resp_command& cmd, bool pause) -> std::string;
    /// `entry` committed on this node's leader replica and `apply()`
    /// answered `result`. One flag check when notifications are off.
    auto notify_committed(const std::vector<std::byte>& entry, const std::vector<std::byte>& result)
        -> void;
    /// The leader's sweep of hash fields past their deadline (task 42):
    /// one `KYTHIRA.HEXPIRED` exec record per key, at most a sweep batch
    /// of fields a tick. Answers the proposals made.
    template<typename Desc>
    auto sweep_expired_fields(const group_id_type& group, const Desc& desc, std::uint64_t now)
        -> std::size_t;
    /// `noeviction` (task 47): proposes `KYTHIRA.MAXMEMORY <budget>` to a
    /// led group at level 14 when its recorded budget should change
    /// (`redis_memory::budget_moved`). Answers the proposals made.
    template<typename Desc>
    auto propose_oom_budget(const group_id_type& group, const Desc& desc, std::uint64_t budget,
                            std::uint64_t bytes, std::uint64_t now) -> std::size_t;
    /// `name` (`expired`, `evicted`) for each key of `keys` gone from
    /// `group` on this replica.
    auto notify_gone(const group_id_type& group, const std::vector<std::string>& keys,
                     std::uint32_t cls, std::string_view name) -> void;
    auto notify_publish(const std::vector<redis_notify::event>& events) -> void;
    /// The replicated ACL (task 31): `ACL`, installing the catalog's users
    /// when its version moves, and the first start's import of the file.
    auto handle_acl(session& s, const resp_command& cmd) -> std::string;
    /// `-CROSSSLOT` for a command whose keys, or whose MULTI's keys, span
    /// hash slots in cluster mode (task 32); nothing otherwise.
    auto cluster_slot_refusal(session& s, std::string_view upper, const resp_command& cmd)
        -> std::optional<std::string>;
    auto acl_sync(bool force, bool may_import = true) -> void;
    /// Applies `edit` to the catalog's user lines (name -> line) and writes
    /// the result, retrying a conflicting write; an error line or empty.
    auto acl_write(const std::function<std::string(std::map<std::string, std::string>&,
                                                   redis_catalog::batch&)>& edit) -> std::string;
    auto acl_log_reply(session& s, std::size_t count) -> std::string;
    /// Logs when the ACL file changes under the replicated ACL, which does
    /// not read it again (Requirement 33.3).
    auto acl_watch_file() -> void;
    std::mutex _acl_sync_mu;
    /// The ACL file's last write time as last seen (ticks), -1 before the
    /// first look; under `_acl_sync_mu`.
    std::int64_t _acl_file_mtime = -1;
    std::uint64_t _acl_catalog_seen = 0;
    bool _acl_announced = false;
    std::atomic<std::uint64_t> _acl_generation{0};
    redis_acl_admin::log_ring _acl_log{128};
    /// The flags when something can be emitted, else 0 (the write path's
    /// one check); `_notify_text_flags` is the setting as `CONFIG GET`
    /// shows it.
    std::atomic<std::uint32_t> _notify_flags{0};
    std::atomic<std::uint32_t> _notify_text_flags{0};
    /// The CONFIG SET parameters Kythira honours at run time (task 45),
    /// read with the notification flags whenever the catalog moves on:
    /// the catalog's value, else the node's configuration.
    struct live_settings {
        std::atomic<std::int64_t> _slowlog_slower_than_us{10000};
        std::atomic<std::uint64_t> _slowlog_max_len{128};
        std::atomic<std::uint64_t> _latency_monitor_threshold_ms{0};
        std::atomic<std::uint64_t> _max_clients{1024};
        /// 0: no idle timeout.
        std::atomic<std::int64_t> _idle_timeout_ms{300000};
        /// Task 47: the node's `maxmemory` (0: none) and its policy.
        std::atomic<std::uint64_t> _maxmemory{0};
        std::atomic<redis_memory::policy> _maxmemory_policy{redis_memory::policy::noeviction};
        std::atomic<std::int64_t> _maxmemory_samples{5};
        std::atomic<std::int64_t> _lfu_log_factor{10};
        std::atomic<std::int64_t> _lfu_decay_time{1};
    };
    live_settings _live;
    std::uint64_t _notify_catalog_seen = 0;
    std::mutex _notify_mu;
    /// The pause in force: its deadline (unix ms, 0 for none) and whether
    /// it holds every command (else writes only). One atomic read on the
    /// command path when there is no pause.
    std::atomic<std::int64_t> _pause_until_ms{0};
    std::atomic<bool> _pause_all{false};
    std::uint64_t _pause_catalog_seen = 0;
    std::mutex _pause_mu;
    struct shard_registration {
        node_id_type _leader{};
        redis_pubsub::shard_table::clock::time_point _renewed{};
        std::size_t _count = 0;
    };
    std::mutex _shard_mu;
    redis_pubsub::shard_table _shard_table;
    std::mutex _shard_regs_mu;
    std::map<std::string, shard_registration> _shard_regs;
    redis_pubsub::registry _pubsub;
    std::unique_ptr<redis_pubsub::outbox> _pubsub_outbox;
    std::thread _pubsub_thread;
    std::shared_ptr<const redis_acl_table> _pubsub_acl_seen;
    /// Names this gateway in the messages it sends, so it can drop one that
    /// comes back to it under another of its addresses.
    std::string _pubsub_origin;
    /// The blocking thread: sends wakes, answers timeouts, keeps the watches
    /// registered with the current leaders, and tries the pops.
    auto blocking_loop() -> void;
    /// Registers (or renews) the watch on `key` with `leader`.
    auto send_watch(const std::string& key, const node_id_type& leader) -> bool;
    /// Tries parked client `id`: true when it was answered, false when it
    /// keeps waiting, nullopt when it was gone or answered already.
    auto serve_blocked(std::uint64_t id) -> std::optional<bool>;

    // ---- scripts (redis-general-data-types task 26) ----------------------

    /// `EVAL`, `EVALSHA`, `EVAL_RO`, `EVALSHA_RO`.
    auto handle_eval(session& s, redis_command_id id, const resp_command& cmd) -> std::string;
    /// `SCRIPT LOAD|EXISTS|FLUSH|KILL|HELP`.
    auto handle_script(session& s, const resp_command& cmd) -> std::string;
    /// Runs `body` (as the client sent it, shebang included) with `keys` and
    /// `args`: in the log of the keys' group, or here when it writes
    /// nothing a log needs (read-only, no keys, inside `MULTI`).
    /// `mutable_bits`, from a hop, replaces the session's own.
    /// `function`, for `FCALL` (task 28), names the function the library
    /// in `shebang._body` registers; `body` is then ignored.
    auto run_script(session& s, const std::string& body, const redis_script_shebang& shebang,
                    const std::vector<std::string>& keys, const std::vector<std::string>& args,
                    bool read_only, const std::optional<std::string>& mutable_bits,
                    const std::string& function = {}) -> std::string;
    /// One script run on this node against `store`.
    template<typename Store>
    auto script_here(session& s, Store& store, const std::string& body,
                     const std::vector<std::string>& keys, const std::vector<std::string>& args,
                     bool read_only, const std::string& mutable_bits,
                     const std::string& function = {}) -> std::string;
    /// What one front-end run of a script did: `_reply` is the rendered
    /// answer, and `_kept` says its writes reached the store (it returned
    /// or raised an error; a limit or `SCRIPT KILL` keeps none).
    struct script_run {
        std::string _reply;
        bool _kept = false;
    };
    /// Runs a script once on this node against `store`, registered for
    /// `SCRIPT KILL` while it runs. Throws what the store throws.
    template<typename Store>
    auto script_attempt(session& s, Store& store, const std::string& body,
                        const std::vector<std::string>& keys, const std::vector<std::string>& args,
                        bool read_only, const std::string& mutable_bits,
                        const std::string& function = {}) -> script_run;
    /// A script whose keys route to several groups (task 27, Requirement
    /// 28.4-28.5): run once here inside a multi-Raft transaction, its reads
    /// through the transaction and its writes buffered, then committed;
    /// re-run from the start after a conflict. `-CROSSSLOT` without
    /// transactions.
    auto cross_shard_script(session& s, const std::string& body,
                            const std::vector<std::string>& keys,
                            const std::vector<std::string>& args, bool read_only,
                            const std::string& mutable_bits, const std::string& function = {})
        -> std::string;

    // ---- functions (redis-general-data-types task 28) --------------------

    /// `FUNCTION LOAD|DELETE|FLUSH|LIST|DUMP|RESTORE|STATS|KILL|HELP`.
    auto handle_function(session& s, const resp_command& cmd) -> std::string;
    /// `FCALL` and `FCALL_RO`.
    auto handle_fcall(session& s, redis_command_id id, const resp_command& cmd) -> std::string;
    /// Brings the library index up to the catalog's version. nullopt, or
    /// the error when there is no catalog.
    auto refresh_functions(session& s) -> std::optional<std::string>;
    /// Runs function `name` (resolved from the index) with `keys` and
    /// `args`; `mutable_bits` from a hop, as for a script.
    auto run_function(session& s, const std::string& name, const std::vector<std::string>& keys,
                      const std::vector<std::string>& args, bool ro_command,
                      const std::optional<std::string>& mutable_bits) -> std::string;
    /// Writes library changes to the catalog. The apply status, or the
    /// rendered error.
    auto write_libraries(session& s, const redis_catalog::batch& b)
        -> std::variant<redis_catalog::apply_status, std::string>;
    /// The answer to a command this build or configuration does not have.
    auto unknown_command(session& s, const resp_command& cmd) -> std::string;

    /// Send each shard leader the reads this node served for it and the
    /// cache hooks' advisory payload.
    auto send_advisories() -> void;
    /// Whether followers queue their reads for the leaders: cache hooks
    /// are set, or an eviction policy ranks keys (task 47).
    [[nodiscard]] auto sends_advisories() const -> bool;

    // ── persistence commands (task 48, D21) ──
    /// `SAVE`, `BGSAVE [SCHEDULE]`, `LASTSAVE`, `BGREWRITEAOF`: snapshots
    /// and compaction of every group, on every node; no file is written.
    auto handle_persistence(session& s, std::string_view upper, const resp_command& cmd)
        -> std::string;
    /// A snapshot (and compaction) of each replica this node holds; false
    /// when one failed.
    auto snapshot_local_groups() -> bool;
    /// The oldest last-snapshot time of this node's replicas, ms since the
    /// epoch; none when it holds no replica.
    auto local_last_snapshot_ms() -> std::optional<std::int64_t>;
    auto snapshot_everywhere() -> bool;
    auto last_save_everywhere() -> std::int64_t;
    enum class persist_job : std::uint8_t {
        none,
        save,
        rdb,
        aof
    };
    auto start_persist_job(persist_job kind) -> void;
    /// Waits for a running BGSAVE or BGREWRITEAOF; none starts after.
    auto stop_persistence() -> void;
    /// The write refusal for the shard owning `key`, if any.
    auto space_refusal(const std::string& key) -> std::optional<std::string>;

    auto build_forward_ssl_context() -> boost::asio::ssl::context;

    /// Links to one peer gateway. At most `k_forward_dials_per_peer`
    /// callers dial (connect, TLS, AUTH) at once; the rest wait for one of
    /// those links or a free dial slot. Without the cap, a leader moving to
    /// a peer made every caller with no idle link dial it at the same moment,
    /// each AUTH ran the peer's KDF, the peer's AUTH admission limit refused
    /// the excess ("too many concurrent authentication attempts"), and the
    /// refused callers dialled again on their next 10 ms round: a storm that
    /// held every admission slot, so clients' own AUTH was refused too.
    struct forward_pool {
        std::mutex _mutex;
        std::condition_variable _cv;
        std::vector<std::unique_ptr<redis_forward_link>> _idle;
        std::size_t _dialing{0};
    };
    static constexpr std::size_t k_forward_dials_per_peer = 2;
    auto forward_socket(const std::string& endpoint, std::chrono::steady_clock::time_point deadline)
        -> std::unique_ptr<redis_forward_link>;
    auto return_forward_socket(const std::string& endpoint,
                               std::unique_ptr<redis_forward_link> sock) -> void;

    /// The data layer (redis_data_access.hpp). Every command reaches data
    /// through it, never through the host directly (Requirement 16.5).
    redis_data_access<Host> _data;
    /// The other keyspace's host on this node (task 33), while a keyspace
    /// migration has both: reached for keys a transaction names as that
    /// keyspace's. Null otherwise.
    std::unique_ptr<redis_data_access<Host>> _other_data;
    /// `data()`: `_data` or `*_other_data`.
    std::atomic<redis_data_access<Host>*> _serving{nullptr};
    /// Databases (task 44): each key space's data layer on this node, made
    /// once and kept until the front end goes (`_spaces` owns them), and
    /// the database-to-key-space mapping the catalog last gave.
    std::mutex _spaces_mu;
    std::vector<std::unique_ptr<redis_data_access<Host>>> _spaces;
    std::array<std::atomic<redis_data_access<Host>*>, redis_databases::k_max_databases>
        _space_ptr{};
    std::array<std::atomic<std::uint32_t>, redis_databases::k_max_databases> _db_space{};
    std::mutex _database_mu;
    std::uint64_t _database_seen = 0;
    /// The keyspace keys move out of (`redis_keyspace` as an int), or -1.
    std::atomic<int> _move_source{-1};
    /// The catalog version `keyspace_sync` last followed, and whether the
    /// plan's copier runs (`copying`).
    std::mutex _keyspace_mu;
    std::uint64_t _keyspace_seen = 0;
    std::atomic<bool> _keyspace_copying{false};
    std::atomic<bool> _keyspace_moves_allowed{false};
    /// Held shared by each client command while it runs, and exclusively
    /// by `serve_keyspace` to switch hosts (task 33).
    std::shared_timed_mutex _serving_mu;
    std::chrono::steady_clock::time_point _keyspace_checked{};
    redis_acl& _acl;
    Logger& _logger;
    Metrics& _metrics;
    redis_gateway_config _config;
    endpoint_resolver _resolver;
    redis_gateway_stats _stats;
    std::mutex _metrics_mutex;
    /// Client side of forwarding over TLS; null when forwarding is plaintext.
    std::shared_ptr<boost::asio::ssl::context> _forward_ssl_ctx;
    std::atomic<bool> _running{false};
    std::chrono::steady_clock::time_point _started_at{};
    /// The same moment on the wall clock: `INFO persistence` rdb_last_save_time.
    std::chrono::system_clock::time_point _started_at_wall{};

    /// `INFO commandstats` per registry command, by its place in
    /// `k_redis_commands`: lock-free, since every command passes here.
    struct command_tally {
        std::atomic<std::uint64_t> _calls{0};
        std::atomic<std::uint64_t> _usec{0};
        std::atomic<std::uint64_t> _rejected{0};
        std::atomic<std::uint64_t> _failed{0};
        /// `LATENCY HISTOGRAM` (task 45).
        redis_latency::histogram _histogram;
    };
    std::array<command_tally, k_redis_commands.size()> _command_tallies{};
    /// `LATENCY LATEST|HISTORY|GRAPH|DOCTOR|RESET` (task 45).
    redis_latency::monitor _latency;
    /// `MEMORY STATS` peak.allocated: the most it has reported.
    std::atomic<std::uint64_t> _memory_peak{0};
    /// `INFO errorstats`: replies per error code (the error's first word).
    mutable std::mutex _errorstats_mutex;
    std::map<std::string, std::uint64_t, std::less<>> _errorstats;
    /// The slow log, newest first.
    struct slowlog_entry {
        std::uint64_t _id = 0;
        std::int64_t _unix_seconds = 0;
        std::uint64_t _usec = 0;
        std::vector<std::string> _args;
        std::string _client;
        std::string _name;
    };
    mutable std::mutex _slowlog_mutex;
    std::deque<slowlog_entry> _slowlog;
    std::uint64_t _slowlog_next_id = 0;

    /// Leader-local advisory LRU per shard: never replicated, rebuilt lazily
    /// after a leadership change from whatever the shard holds.
    struct lru_state {
        std::list<std::string> _order;  // front = most recent
        std::unordered_map<std::string, std::list<std::string>::iterator> _index;
        /// When each key in `_order` was last touched (steady ms), for
        /// `OBJECT IDLETIME` (task 43).
        std::unordered_map<std::string, std::uint64_t> _touched_ms;
        /// Each key's LFU counter (task 47), kept whatever the policy so a
        /// switch to an LFU policy starts from what was read.
        std::unordered_map<std::string, redis_memory::lfu> _lfu;
        /// Whether the shard's keys were added once this leadership: reads
        /// before the first eviction must not hide the keys nobody read.
        bool _seeded = false;
        /// The keys of `_order` again, for picking at random.
        std::vector<std::string> _keys;
        std::unordered_map<std::string, std::size_t> _pos;
        auto add_key(const std::string& key) -> void {
            if (_pos.emplace(key, _keys.size()).second) {
                _keys.push_back(key);
            }
        }
        auto remove_key(const std::string& key) -> void {
            auto it = _pos.find(key);
            if (it == _pos.end()) {
                return;
            }
            const auto at = it->second;
            _pos.erase(it);
            if (at + 1 != _keys.size()) {
                _keys[at] = std::move(_keys.back());
                _pos[_keys[at]] = at;
            }
            _keys.pop_back();
        }
        /// Drops `key` from every statistic.
        auto forget(const std::string& key) -> void {
            _touched_ms.erase(key);
            _lfu.erase(key);
            remove_key(key);
            if (auto it = _index.find(key); it != _index.end()) {
                _order.erase(it->second);
                _index.erase(it);
            }
        }
    };
    std::mutex _lru_mutex;
    std::map<group_id_type, lru_state> _lru;
    std::mutex _migration_mutex;
    /// Set by the constructor (the catalog store's hooks need `this`).
    std::shared_ptr<redis_migration_store> _migration_jobs;
    /// When the job store last found no catalog (steady clock, ms), so a
    /// cluster without one is asked at most once a second.
    std::atomic<std::int64_t> _migration_no_catalog_ms{std::numeric_limits<std::int64_t>::min()};
    /// When the job store last said it lists jobs without the catalog
    /// (a warning at most once a minute).
    std::atomic<std::int64_t> _migration_no_catalog_warned_ms{
        std::numeric_limits<std::int64_t>::min()};
    struct migration_worker {
        std::thread _thread;
        std::shared_ptr<std::atomic<bool>> _done;
    };
    std::mutex _migration_workers_mutex;
    std::map<std::string, migration_worker> _migration_workers;
    std::atomic<bool> _migration_stopping{false};
    std::atomic<std::uint64_t> _migration_scan_ms{0};
    /// A worker renews its lease well inside this.
    static constexpr std::uint64_t k_migration_lease_ms = 30000;
    /// The bus ports this gateway's members hold.
    std::mutex _member_ports_mutex;
    std::set<std::uint16_t> _member_bus_ports;
    /// Each running member's latest view, by node id, refreshed every
    /// tick of its worker.
    mutable std::mutex _member_views_mutex;
    std::map<std::string, std::shared_ptr<const redis_member_view>> _member_views;
    /// Which read each stored view is, under `_member_views_mutex`.
    redis_member_view_order _member_view_order;
    /// `cluster_member_elsewhere()`'s last catalog read.
    std::mutex _remote_member_mutex;
    std::uint64_t _remote_member_read_ms = 0;
    std::optional<std::string> _remote_member_address;
    /// Slots members here are exporting, with their routing (task 14b).
    std::mutex _member_exports_mutex;
    std::map<std::uint16_t, redis_member_export_slot> _member_exports;
    /// Commands running here for a member, by slot, let through while
    /// their slot was not being exported (under `_member_exports_mutex`).
    std::vector<std::uint32_t> _member_slot_active = std::vector<std::uint32_t>(16384, 0);
    /// Inbound replication (task 5). While a job is active the front end
    /// refuses client writes (`-READONLY`) and does not sweep expired keys:
    /// the primary's `DEL`s remove them. `_replica` is what `ROLE` and
    /// `INFO replication` report; `_migration_credentials` holds a
    /// replication or copy job's source credentials for the job's life,
    /// never in its record.
    std::atomic<bool> _read_only_replica{false};
    mutable std::mutex _replica_mutex;
    /// Jobs `REPLICAOF NO ONE` (or another primary) asked to stop.
    std::set<std::string> _replica_stops;
    std::optional<redis_replica_status> _replica;
    std::map<std::string, redis_replicaof_options> _migration_credentials;
    /// Outbound replication (task 6): the taps in use and their users,
    /// the external replicas and their threads, and the checkpoints that
    /// let a replica resume.
    std::mutex _feed_mutex;
    struct feed_slot {
        std::shared_ptr<redis_feed_tap> _tap;
        std::size_t _users = 0;
    };
    std::map<group_id_type, feed_slot> _feed_slots;
    std::shared_ptr<redis_feed_signal> _feed_signal = std::make_shared<redis_feed_signal>();
    std::vector<std::shared_ptr<redis_feed_replica>> _feed_replicas;
    std::map<std::uint64_t, std::pair<std::thread, std::shared_ptr<redis_feed_replica>>>
        _feed_threads;
    redis_feed_checkpoints _feed_checkpoints;
    std::atomic<std::uint64_t> _feed_next_id{0};
    std::atomic<bool> _feed_stopping{false};
    /// SCAN-family cursors this front end issued (task 12): a key walk's
    /// next key and end, or a collection walk's key and last element.
    struct scan_cursor {
        bool _members = false;
        std::string _user;
        std::string _key;
        std::string _from;
        bool _started = false;
        std::optional<std::string> _to;
        redis_scan_filter _filter;
        std::chrono::steady_clock::time_point _touched;
        /// A key walk's keyspace, and the keyspaces it has finished (one
        /// bit each), while a migration has the walk read two (task 33).
        redis_keyspace _keyspace = redis_keyspace::ordered;
        std::uint8_t _walked = 0;
    };
    std::mutex _cursor_mutex;
    std::map<std::uint64_t, scan_cursor> _cursors;
    std::mt19937_64 _cursor_rng{std::random_device{}()};
    /// Stores `c` under a fresh id (or `id`) and returns its cursor; drops
    /// the least recently used past `_max_cursors`.
    auto keep_cursor(scan_cursor c, std::uint64_t id = 0) -> std::uint64_t;
    /// The cursor's state, if this front end holds it, has not let it idle
    /// out, and it belongs to `user`.
    auto find_cursor(std::uint64_t cursor, const std::string& user) -> std::optional<scan_cursor>;
    auto drop_cursor(std::uint64_t cursor) -> void;

    /// Keys this node served as a follower, per shard, for its leader.
    std::map<group_id_type, std::set<std::string>> _remote_touches;

    /// The persistence commands' state (task 48), under `_persist_mu`.
    std::mutex _persist_mu;
    persist_job _persist_running = persist_job::none;
    bool _rdb_scheduled = false;
    bool _aof_scheduled = false;
    bool _rdb_last_ok = true;
    bool _aof_last_ok = true;
    bool _persist_stopping = false;
    std::uint64_t _rdb_saves = 0;
    std::uint64_t _aof_rewrites = 0;
    std::thread _persist_thread;

    cache_hooks _cache_hooks;

    std::mutex _forward_mutex;
    std::unordered_map<std::string, std::shared_ptr<forward_pool>> _forward_pools;

    /// Certificate rotation (Requirement 19.5): what the TLS files looked
    /// like when a context was built, and when they were last looked at.
    struct tls_files {
        std::vector<std::pair<std::string, std::string>> _stamps;
        std::chrono::steady_clock::time_point _checked{};
    };
    [[nodiscard]] static auto stamp_files(const std::vector<std::string>& paths)
        -> std::vector<std::pair<std::string, std::string>>;
    mutable std::mutex _tls_mutex;
    tls_files _forward_tls_files;
    std::optional<layers::identity> _own_identity;

    /// Where the gateway finds front ends, and this node's drain state in
    /// the group (task 18), for `INFO`.
    enum class membership_mode : std::uint8_t {
        config,
        dns,
        group
    };
    std::atomic<membership_mode> _membership_mode{membership_mode::config};
    std::atomic<layers::drain_state> _member_drain{layers::drain_state::serving};

    /// The catalog (task 23): made on first use, under `_catalog_mu`.
    std::mutex _catalog_mu;
    std::unique_ptr<redis_catalog::access> _catalog_access;

    /// Blocking list commands (task 24), all under `_block_mu`: the parked
    /// clients, the watch each waited-on key has with its leader, keys a
    /// leader woke, clients to try again (and when), this node's own table
    /// as a leader, and wakes it still has to send.
    struct watch_registration {
        node_id_type _leader{};
        redis_blocking::clock::time_point _renewed{};
    };
    std::mutex _block_mu;
    std::condition_variable _block_cv;
    redis_blocking::waiters<std::shared_ptr<blocked_client>> _waiters;
    std::map<std::string, watch_registration> _watch_regs;
    std::map<std::string, redis_blocking::clock::time_point> _watch_failed;
    std::deque<std::string> _woken_keys;
    std::map<std::uint64_t, redis_blocking::clock::time_point> _block_retry;
    redis_blocking::watch_table _watches;
    std::atomic<std::size_t> _watched_keys{0};
    std::deque<std::pair<std::string, std::vector<std::string>>> _wakes_to_send;
    /// Client-side caching (task 46): this node's table as a leader, the
    /// invalidations still to send, and the thread that sends them. An
    /// invalidation for this node's own gateway goes to `_track_local`.
    struct track_message {
        std::string _endpoint;
        bool _flush = false;
        std::vector<std::string> _keys;
        std::uint64_t _origin = 0;
    };
    std::mutex _track_mu;
    std::condition_variable _track_cv;
    redis_tracking::leader_table<group_id_type> _track_leader;
    std::atomic<std::size_t> _track_registrations{0};
    std::deque<track_message> _track_outbox;
    std::thread _track_thread;
    bool _track_stop = false;
    std::function<void(const std::vector<std::string>*, std::uint64_t)> _track_local;
    /// Set by a gateway without a front end (task 24b): runs one command at
    /// the connection's front end, so tries go there and nothing is watched.
    std::function<std::string(session&, const std::vector<std::string>&)> _block_call;
    /// The address other layers reach this node on, as the gateway
    /// announces it: where leaders send wakes when no resolver names it.
    std::function<std::string()> _self_address;
    redis_blocking::clock::time_point _block_polled{};
    bool _block_stop = false;
    std::thread _block_thread;

    /// The `EVALSHA` cache (task 26): per front end, as Redis's is per node
    /// (Requirement 28.6). SHA-1 hex to body, under `_scripts_mu`.
    std::mutex _scripts_mu;
    std::unordered_map<std::string, std::string> _scripts;
    std::size_t _scripts_bytes = 0;
    /// The kill flags of the front-end scripts running now, for `SCRIPT
    /// KILL` (Requirement 30.5), under `_scripts_mu`.
    std::vector<std::shared_ptr<std::atomic<bool>>> _running_scripts;

    /// The function libraries (task 28) as of catalog version
    /// `_functions_version`, by library name, and each function's library,
    /// under `_functions_mu`. Rebuilt from the catalog when its version
    /// moves (Requirement 29.2).
    std::mutex _functions_mu;
    std::uint64_t _functions_version = 0;
    std::map<std::string, redis_function_library> _libraries;
    std::map<std::string, std::string> _function_owner;
};

/// The gateway layer over an in-process front end (see `redis_front_end`).
template<typename Host, typename Logger, typename Metrics>
class redis_gateway : public redis_front_end<Host, Logger, Metrics> {
    using front_end = redis_front_end<Host, Logger, Metrics>;

public:
    using front_end::k_snapshot;
    using front_end::k_transactional;
    using typename front_end::endpoint_resolver;
    using typename front_end::group_id_type;
    using typename front_end::node_id_type;

    redis_gateway(Host& host, redis_acl& acl, Logger& logger, Metrics& metrics,
                  redis_gateway_config config, endpoint_resolver resolver);
    ~redis_gateway();

    redis_gateway(const redis_gateway&) = delete;
    auto operator=(const redis_gateway&) -> redis_gateway& = delete;
    redis_gateway(redis_gateway&&) = delete;
    auto operator=(redis_gateway&&) -> redis_gateway& = delete;

    /// Bind the listeners and start the I/O and worker threads. Throws on a
    /// bind failure or an ACL/anonymous misconfiguration.
    auto start() -> void;
    /// Close listeners, drain connections, join threads. Idempotent.
    auto stop() -> void;
    [[nodiscard]] auto is_running() const noexcept -> bool { return this->_running.load(); }

    /// Bound port of the plaintext listener (0 if none / not started).
    [[nodiscard]] auto port() const noexcept -> std::uint16_t { return _port; }
    [[nodiscard]] auto tls_port() const noexcept -> std::uint16_t { return _tls_port; }

    /// Requirement 17.4: stop accepting connections, let the commands
    /// already received finish (up to `_drain_timeout`), then stop. A
    /// gateway can then be removed without failing a command that was not
    /// in flight. Idempotent, like stop().
    auto drain() -> void;

    /// Tests only: execute one command as if it arrived on an authenticated
    /// connection, without a socket. Returns the encoded reply.
    auto execute_for_test(const resp_command& cmd, const std::optional<redis_identity>& identity,
                          bool internal) -> std::string;

    class connection;
    friend class connection;

private:
    using front_end::_acl;
    using front_end::_config;
    using front_end::_data;
    using front_end::_forward_mutex;
    using front_end::_forward_pools;
    using front_end::_forward_ssl_ctx;
    using front_end::_live;
    using front_end::_logger;
    using front_end::_running;
    using front_end::_started_at;
    using front_end::_started_at_wall;
    using front_end::_stats;
    using front_end::_tls_mutex;
    using front_end::audit;
    using front_end::authorize;
    using front_end::build_forward_ssl_context;
    using front_end::emit;
    using front_end::emit_duration;
    using front_end::record_command;
    using front_end::server_mode;
    using front_end::txn_allocate_timestamps;
    using front_end::txn_send;
    using typename front_end::coordinator_type;
    using typename front_end::session;

    struct queued_command {
        resp_command _cmd;
        std::size_t _bytes = 0;
        /// A pre-built reply (the shed error) that replaces execution.
        std::string _prebuilt;
    };

    // ---- connection commands -------------------------------------------------
    /// The whole command: the pre-authentication surface (`AUTH`, `HELLO`,
    /// `QUIT`, `RESET`), the credential checks, `CLIENT`, then the front end.
    auto execute(session& s, const resp_command& cmd) -> std::string;
    auto handle_auth(session& s, const resp_command& cmd) -> std::string;
    /// Admission for one AUTH attempt (redis_auth_limiter). Returns the
    /// refusal to send, or nullopt when the attempt may proceed, in which
    /// case `_auth_limiter.finish()` must follow.
    auto admit_auth(session& s) -> std::optional<std::string>;
    /// `handle_auth` for a user the credential verifier vouches for.
    auto auth_with_verifier(session& s, const std::string& user, const std::string& credential)
        -> std::string;
    auto handle_hello(session& s, const resp_command& cmd) -> std::string;
    auto handle_client(session& s, const resp_command& cmd) -> std::string;
    /// `CLIENT LIST` and `KILL` (task 45, Requirement 45.2): this
    /// gateway's connections, and the same asked of every other gateway
    /// with `KYTHIRA.CLIENTS LIST|KILL`.
    auto client_records()
        -> std::vector<std::pair<redis_client_info::record, std::shared_ptr<connection>>>;
    auto client_list_text(const session& s, std::optional<redis_client_info::client_type> type,
                          const std::optional<std::vector<std::uint64_t>>& ids, bool everywhere)
        -> std::string;
    auto client_kill(const session& s, const redis_client_info::kill_filter& f, bool everywhere)
        -> std::size_t;
    auto handle_internal_clients(session& s, const resp_command& cmd) -> std::string;
    /// `CLIENT UNBLOCK`: answers a client this gateway parked.
    auto client_unblock(std::uint64_t id, bool error) -> bool;
    /// A new connection's `CLIENT ID`: unique across the cluster, since
    /// `CLIENT LIST` and `KILL` span every gateway. The low 12 bits name
    /// this node.
    auto next_client_id() -> std::uint64_t;
    /// `MONITOR` (task 45, Requirement 45.4): the connection streams the
    /// commands every gateway runs. This gateway's monitors get its lines
    /// at once; the monitor thread collects the other gateways' lines with
    /// `KYTHIRA.CLIENTS MONITOR <token>`, which also keeps this gateway's
    /// backlog there alive.
    auto handle_monitor(session& s) -> std::string;
    /// `SHUTDOWN` and `FAILOVER` (Requirement 45.7), as Redis 7.4 parses
    /// them: SHUTDOWN stops this node through `_shutdown`; FAILOVER moves
    /// the leadership of every group this node leads to another voter.
    auto handle_shutdown(session& s, const resp_command& cmd) -> std::string;
    auto handle_failover(session& s, const resp_command& cmd) -> std::string;
    auto monitor_stop(session& s) -> void;
    [[nodiscard]] auto monitoring() const -> bool {
        return _monitor_count.load(std::memory_order_relaxed) != 0 || _monitor_backlog.any();
    }
    auto monitor_feed(session& s, std::string_view upper, const resp_command& cmd,
                      const std::string& reply, const std::vector<std::vector<std::string>>& exec)
        -> void;
    auto monitor_deliver(const std::string& line, session* own) -> void;
    auto monitor_loop() -> void;

    // ---- client-side caching, a gateway's half (task 46) ------------------
    /// `CLIENT TRACKING`, `CACHING`, `GETREDIR` and `TRACKINGINFO`, as
    /// Redis 7.4 parses and answers them.
    auto handle_tracking(session& s, const resp_command& cmd) -> std::string;
    /// Before a tracking connection's command: the keys its read will
    /// hold, each registered with its leader first; `failed` gets the ones
    /// no leader took, which the connection is told to drop at once.
    auto tracking_before(session& s, std::string_view upper, const resp_command& cmd,
                         std::vector<std::string>& failed, std::uint64_t& started)
        -> std::vector<std::string>;
    /// After it: remembers them; true when `failed` must be sent at once.
    auto tracking_after(session& s, const std::vector<std::string>& keys,
                        std::vector<std::string>& failed, std::uint64_t started) -> bool;
    /// Registers `keys` with their leaders; returns the ones not taken.
    auto tracking_register(const std::vector<std::string>& keys) -> std::vector<std::string>;
    /// Registers the union of the BCAST prefixes with every node.
    auto tracking_register_prefixes() -> void;
    /// A leader's invalidation (`keys` null: a flush) for this gateway's
    /// connections; `origin` the writing connection, for NOLOOP.
    auto tracking_deliver(const std::vector<std::string>* keys, std::uint64_t origin) -> void;
    /// One connection's invalidation, through its redirect where it has one.
    auto tracking_send(redis_tracking_client& c, const std::vector<std::string>* keys) -> void;
    /// Drops `s`'s tracking (TRACKING off, RESET, a closed connection).
    auto tracking_forget(session& s) -> void;
    /// Renews registrations, checks leaders, and flushes lost groups.
    auto tracking_loop() -> void;
    auto start_tracking() -> void;
    /// Connection `id`'s output and pub/sub handle; nulls when it is gone.
    auto tracking_target(std::uint64_t id) -> std::pair<std::shared_ptr<redis_session_link>,
                                                        std::shared_ptr<redis_pubsub::subscriber>>;
    /// `CLUSTER`, `READONLY`, `READWRITE` and `ASKING` (task 32), answered
    /// by the gateway the client reached, which names itself.
    auto handle_cluster(session& s, std::string_view upper, const resp_command& cmd) -> std::string;
    /// The topology `CLUSTER SLOTS|SHARDS|NODES` describe, and this
    /// gateway's node id.
    auto cluster_topology() -> std::pair<std::vector<redis_cluster::shard>, std::string>;
    /// Whether `cmd` is a shipped command with keys and a Kythira member
    /// runs here, so its client is a cluster client of that member.
    [[nodiscard]] auto member_keyed(std::string_view upper, const resp_command& cmd) const -> bool;
    /// `-MOVED slot host:port` for a command whose slot another gateway's
    /// node leads (`KYTHIRA_REDIS_CLUSTER_REDIRECTS=on`, slot keyspace,
    /// Requirement 34.4); nothing when this gateway should serve it.
    /// `hold` is set when the command runs here on keys of a slot a member
    /// here is exporting: release it once the command has finished.
    auto cluster_redirect(session& s, std::string_view upper, const resp_command& cmd,
                          std::optional<redis_member_export_hold>& hold)
        -> std::optional<std::string>;
    /// The same for a gateway running a Kythira member (task 13c), from
    /// the member's view.
    auto member_redirect(session& s, std::string_view upper, const resp_command& cmd,
                         const redis_member_view& view, bool asking,
                         std::optional<redis_member_export_hold>& hold)
        -> std::optional<std::string>;
    /// A `CLUSTER` subcommand answered from a member's view; none for one
    /// the view does not answer.
    auto member_cluster(session& s, std::string_view sub, const redis_member_view& v)
        -> std::optional<std::string>;
    /// The client address of `node`'s gateway (member id `member`): the
    /// membership directory's, else its forwarding endpoint (its gateway
    /// in the co-located layout); nothing when unknown.
    auto gateway_address_of(const node_id_type& node, const std::string& member)
        -> std::optional<std::string>;
    /// The internal user's AUTH: only between co-located nodes, unless the
    /// node runs insecure plaintext (Requirement 19.3).
    auto internal_auth_refusal(const session& s) -> std::optional<std::string>;
    /// A verified peer certificate's layer identity: the session becomes
    /// internal with that identity's roles.
    auto accept_layer_identity(session& s, X509* cert) -> bool;

    // ---- remote front ends (task 17) ----------------------------------------
    /// Send the command to the connection's front end as `KYTHIRA.CALL`,
    /// re-pinning while the request has not left, and answering the
    /// ambiguity error when it may have run (Requirement 17.2).
    auto call_front_end(session& s, std::string_view upper, const resp_command& cmd) -> std::string;
    /// The front end for a connection: rendezvous hashing of its number
    /// over the front ends not recently failed.
    auto pick_front_end(const session& s) -> std::optional<std::string>;
    auto mark_front_end_down(const std::string& endpoint) -> void;
    std::mutex _front_end_mutex;
    std::unordered_map<std::string, std::chrono::steady_clock::time_point> _front_end_down;
    std::atomic<std::uint64_t> _next_conn_id{1};

    // ---- layer membership (task 18) -----------------------------------------
    /// Chooses where front ends come from (group, DNS, configuration) and
    /// starts the thread that keeps the list, announces this node, reports
    /// its load and follows its drain state.
    auto start_membership() -> void;
    auto stop_membership() -> void;
    auto membership_loop() -> void;
    /// One round of `membership_loop`.
    auto membership_tick() -> void;
    /// The group's member list: this node's replica, or a voter's answer to
    /// `KYTHIRA.MEMBERS LIST`.
    auto fetch_members() -> std::optional<std::vector<layers::layer_member>>;
    /// A membership command, through this node's replica or a voter.
    auto propose_membership(std::vector<std::byte> command)
        -> std::optional<std::vector<std::byte>>;
    [[nodiscard]] auto self_member() const -> layers::layer_member;
    /// Acts on this node's drain state as the group has it.
    auto follow_drain(layers::drain_state state) -> void;
    /// Whether this node has no work in flight: no client command running
    /// and no `KYTHIRA.CALL`.
    [[nodiscard]] auto nothing_in_flight() -> bool;
    /// `KYTHIRA.MEMBERS PROPOSE|LIST` from another member (internal).
    auto handle_members(session& s, const resp_command& cmd) -> std::string;
    /// `KYTHIRA.LAYERS [LIST | DRAIN <id> | SERVE <id>]` from an admin.
    auto handle_layers(session& s, const resp_command& cmd) -> std::string;
    /// `KYTHIRA.EVACUATE ...` from an admin or another node (task 19): run
    /// here when this node holds data, else relayed to its next layer.
    auto handle_evacuate(session& s, const resp_command& cmd) -> std::string;
    /// The addresses of the front ends calls may go to now.
    auto front_end_candidates() -> std::vector<std::string>;

    std::shared_ptr<layers::member_directory> _directory;
    std::unique_ptr<layers::replicated_layer_membership> _group;
    std::shared_ptr<layers::static_member_directory> _configured_front_ends;
    std::mutex _members_mutex;
    std::vector<layers::layer_member> _members_cache;
    std::thread _membership_thread;
    std::mutex _membership_wake_mutex;
    std::condition_variable _membership_wake;
    bool _membership_stopping = false;
    // Touched by the membership thread only.
    redis_membership::load_meter _load_meter;
    std::chrono::steady_clock::time_point _next_discovery{};
    std::optional<std::chrono::steady_clock::time_point> _idle_since;
    std::chrono::steady_clock::time_point _drain_started{};
    bool _listeners_closed = false;

    /// The listener's TLS context, rebuilt when its files change.
    auto server_tls_context() -> std::shared_ptr<boost::asio::ssl::context>;
    typename front_end::tls_files _server_tls_files;

    // ---- networking ------------------------------------------------------------
    auto accept_loop(std::shared_ptr<boost::asio::ip::tcp::acceptor> acceptor, bool tls) -> void;
    auto build_ssl_context() -> boost::asio::ssl::context;
    auto register_connection(const std::shared_ptr<connection>& c) -> void;
    auto unregister_connection(connection* c) -> void;

    boost::asio::io_context _io;
    std::optional<boost::asio::executor_work_guard<boost::asio::io_context::executor_type>> _work;
    // One acceptor per address the listen host resolves to (net_bind.hpp),
    // all on the same port.
    std::vector<std::shared_ptr<boost::asio::ip::tcp::acceptor>> _acceptors;
    std::vector<std::shared_ptr<boost::asio::ip::tcp::acceptor>> _tls_acceptors;
    std::shared_ptr<boost::asio::ssl::context> _ssl_ctx;
    std::vector<std::thread> _io_threads;
    std::optional<boost::asio::thread_pool> _workers;
    std::uint16_t _port = 0;
    std::uint16_t _tls_port = 0;

    /// The last `CLIENT ID` handed out.
    std::atomic<std::uint64_t> _next_client_id{0};

    std::mutex _connections_mutex;
    std::unordered_map<connection*, std::weak_ptr<connection>> _connections;
    std::atomic<std::size_t> _inflight_bytes{0};

    /// `MONITOR` (task 45): this gateway's monitoring connections, the
    /// lines waiting for other gateways' monitors, and the thread that
    /// collects theirs for these.
    std::mutex _monitor_mu;
    std::condition_variable _monitor_cv;
    std::vector<std::weak_ptr<connection>> _monitors;
    std::atomic<std::size_t> _monitor_count{0};
    redis_monitor::backlog _monitor_backlog{16U * 1024U * 1024U, std::chrono::seconds{5}};
    std::string _monitor_token;
    std::thread _monitor_thread;
    bool _monitor_stopping = false;
    /// Collection rounds the monitor thread finished.
    std::uint64_t _monitor_rounds = 0;
    /// MONITORs waiting for their first collection round.
    std::size_t _monitor_joining = 0;

    /// Client-side caching (task 46): which connections hold which keys,
    /// the registrations behind them, every tracking connection by id, the
    /// BCAST connections' prefixes, and the thread that renews.
    struct tracking_group {
        node_id_type _leader{};
        std::uint64_t _term = 0;
        /// A key of the group, to find its leader in the routes.
        std::string _key;
    };
    std::mutex _tracking_mu;
    std::condition_variable _tracking_cv;
    redis_tracking::gateway_table<group_id_type, node_id_type> _tracking_table;
    std::map<group_id_type, tracking_group> _tracking_groups;
    std::map<std::uint64_t, std::weak_ptr<redis_tracking_client>> _trackers;
    std::map<std::uint64_t, std::set<std::string>> _tracking_bcast;
    std::set<std::string> _tracking_prefixes_sent;
    /// Invalidations counted, so a read that overlapped one drops its keys:
    /// the reads in flight (by the count they started at), and the keys
    /// invalidated while any was.
    std::uint64_t _tracking_seq = 0;
    std::uint64_t _tracking_flush_seq = 0;
    std::multiset<std::uint64_t> _tracking_inflight;
    std::map<std::string, std::uint64_t> _tracking_recent;
    std::thread _tracking_thread;
    bool _tracking_stopping = false;

    redis_auth_limiter _auth_limiter;
};

}  // namespace kythira
