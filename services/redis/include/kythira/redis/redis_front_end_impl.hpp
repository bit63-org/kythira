// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0
#pragma once

/// @file redis_front_end_impl.hpp
/// @brief Definitions for redis_front_end (redis_gateway.hpp): the front-end
///        layer, everything a command does past the gateway's
///        authentication (.kiro/specs/redis-general-data-types/ task 15).

#include <raft/asio_listeners.hpp>
#include <raft/group_storage.hpp>
#include <kythira/redis/redis_dump_restore.hpp>
#include <kythira/redis/redis_gateway.hpp>
#include <kythira/redis/redis_bitmap.hpp>
#include <kythira/redis/redis_hyperloglog.hpp>
#include <kythira/redis/redis_lcs.hpp>
#include <kythira/redis/redis_sort.hpp>
#include <kythira/redis/redis_geo.hpp>
#include <kythira/redis/redis_info_fields.hpp>
#include <kythira/redis/redis_cluster.hpp>
#include <kythira/redis/redis_bloom_exec.hpp>
#include <kythira/redis/redis_probabilistic.hpp>
#include <kythira/redis/redis_json_exec.hpp>
#include <kythira/redis/redis_keyspace_move.hpp>
#include <kythira/redis/redis_keyspace_plan.hpp>
#include <kythira/redis/redis_rdb.hpp>
#include <kythira/redis/redis_txn_keyspace.hpp>

#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <netdb.h>
#include <sys/resource.h>
#include <sys/utsname.h>
#include <unistd.h>
#if defined(__GLIBC__)
#include <malloc.h>
#endif

#include <algorithm>
#include <array>
#include <charconv>
#include <cstdio>
#include <cstring>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <set>
#include <span>
#include <sstream>
#include <system_error>
#include <thread>
#include <tuple>

namespace kythira {

namespace redis_gateway_detail {

inline auto parse_listen(const std::string& spec) -> std::pair<std::string, std::uint16_t> {
    auto colon = spec.rfind(':');
    if (colon == std::string::npos) {
        throw std::invalid_argument("listen address must be host:port, got '" + spec + "'");
    }
    auto host = spec.substr(0, colon);
    auto port_text = spec.substr(colon + 1);
    if (!host.empty() && host.front() == '[' && host.back() == ']') {
        host = host.substr(1, host.size() - 2);
    }
    int port = std::stoi(port_text);
    if (port < 0 || port > 65535) {
        throw std::invalid_argument("listen port out of range: " + port_text);
    }
    return {host, static_cast<std::uint16_t>(port)};
}

/// The front end's TCP/TLS link as inbound replication's byte stream
/// (redis_psync.hpp). A read may wait a minute: a primary pings its
/// replicas every ten seconds, so a silent minute is a dead link.
class forward_psync_link final : public redis_psync_link {
public:
    explicit forward_psync_link(redis_forward_link& link) : _link(link) {}

    void write(std::string_view bytes) override {
        _link.set_deadline(std::chrono::steady_clock::now() + std::chrono::seconds{10});
        _link.write(boost::asio::buffer(bytes.data(), bytes.size()));
    }

    auto read_some(std::span<char> out) -> std::size_t override {
        _link.set_deadline(std::chrono::steady_clock::now() + std::chrono::seconds{60});
        return _link.read_some(boost::asio::buffer(out.data(), out.size()));
    }

    auto wait_readable(std::chrono::milliseconds timeout) -> bool override {
        return _link.wait_readable(timeout);
    }

private:
    redis_forward_link& _link;
};

/// The process environment, for `PASSWORD-ENV`.
inline auto process_env(const std::string& name) -> std::optional<std::string> {
    const char* v = std::getenv(name.c_str());  // NOLINT(concurrency-mt-unsafe)
    if (v == nullptr) {
        return std::nullopt;
    }
    return std::string(v);
}

/// A TLS client context for an outside server (redis_endpoint_tls.hpp).
inline auto replica_tls_context(const redis_replicaof_options& o)
    -> std::shared_ptr<boost::asio::ssl::context> {
    return redis_endpoint_tls_context(o);
}

inline auto to_bytes(std::string_view s) -> std::vector<std::byte> {
    std::vector<std::byte> out(s.size());
    if (!s.empty()) {
        std::memcpy(out.data(), s.data(), s.size());
    }
    return out;
}

inline auto to_string(const std::vector<std::byte>& b) -> std::string {
    return {reinterpret_cast<const char*>(b.data()), b.size()};
}

/// One reply from a peer gateway, as far as `KYTHIRA.TXN` needs: a bulk
/// string (the payload), a null, or an error (its text, without the `-`).
struct peer_reply {
    enum class kind : std::uint8_t {
        bulk,
        null,
        error,
        other
    } _kind{kind::other};
    std::string _body;
};

inline auto parse_peer_reply(const std::string& reply) -> peer_reply {
    if (reply.empty()) {
        return {};
    }
    const auto crlf = reply.find("\r\n");
    if (crlf == std::string::npos) {
        return {};
    }
    if (reply[0] == '-') {
        return {peer_reply::kind::error, reply.substr(1, crlf - 1)};
    }
    if (reply[0] == '_' || reply.rfind("$-1", 0) == 0) {
        return {peer_reply::kind::null, {}};
    }
    if (reply[0] == '$') {
        const auto len = std::stoull(reply.substr(1, crlf - 1));
        if (reply.size() < crlf + 2 + len) {
            return {};
        }
        return {peer_reply::kind::bulk, reply.substr(crlf + 2, len)};
    }
    return {};
}

/// A peer gateway refused a transaction op because its shard no longer owns
/// every key: the coordinator should re-partition and resend.
class txn_moved_error : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

inline auto put_u32(std::string& out, std::uint32_t v) -> void {
    for (int shift = 24; shift >= 0; shift -= 8) {
        out.push_back(static_cast<char>((v >> shift) & 0xFFU));
    }
}

inline auto put_u64(std::string& out, std::uint64_t v) -> void {
    for (int shift = 56; shift >= 0; shift -= 8) {
        out.push_back(static_cast<char>((v >> shift) & 0xFFU));
    }
}

/// Reads the encoding `encode_txn_read` writes; throws on a short buffer.
class txn_read_cursor {
public:
    explicit txn_read_cursor(std::string_view in) : _in(in) {}
    auto u8() -> std::uint8_t { return static_cast<std::uint8_t>(take(1)[0]); }
    auto u32() -> std::uint32_t { return static_cast<std::uint32_t>(be(take(4))); }
    auto u64() -> std::uint64_t { return be(take(8)); }
    auto str() -> std::string { return std::string(take(u32())); }
    [[nodiscard]] auto empty() const -> bool { return _in.empty(); }
    [[nodiscard]] auto peek() const -> std::uint8_t {
        return _in.empty() ? 0 : static_cast<std::uint8_t>(_in[0]);
    }
    /// Everything not read yet; the cursor is then empty.
    auto rest() -> std::string_view { return take(_in.size()); }

private:
    auto take(std::size_t n) -> std::string_view {
        if (_in.size() < n) {
            throw std::runtime_error("truncated KYTHIRA.TXN READ reply");
        }
        auto out = _in.substr(0, n);
        _in.remove_prefix(n);
        return out;
    }
    static auto be(std::string_view b) -> std::uint64_t {
        std::uint64_t v = 0;
        for (char c : b) {
            v = (v << 8) | static_cast<unsigned char>(c);
        }
        return v;
    }
    std::string_view _in;
};

/// The `KYTHIRA.TXN TS` reply body: the range's first timestamp and count.
inline auto encode_timestamp_range(const timestamp_range& r) -> std::string {
    std::string out;
    put_u64(out, r._first);
    put_u64(out, r._count);
    return out;
}

inline auto decode_timestamp_range(std::string_view in) -> timestamp_range {
    txn_read_cursor c(in);
    timestamp_range r;
    r._first = c.u64();
    r._count = c.u64();
    return r;
}

/// A peer's `KYTHIRA.TXN READAT` refusal below its shard's safe point:
/// `KYTHIRA.TOOOLD <start_ts> <safe_point>`.
inline constexpr std::string_view k_too_old_prefix = "KYTHIRA.TOOOLD ";

inline auto parse_too_old(std::string_view body) -> std::optional<snapshot_too_old_exception> {
    if (body.rfind(k_too_old_prefix, 0) != 0) {
        return std::nullopt;
    }
    body.remove_prefix(k_too_old_prefix.size());
    std::uint64_t start = 0;
    std::uint64_t safe = 0;
    const auto space = body.find(' ');
    if (space == std::string_view::npos) {
        return std::nullopt;
    }
    auto r1 = std::from_chars(body.data(), body.data() + space, start);
    auto r2 = std::from_chars(body.data() + space + 1, body.data() + body.size(), safe);
    if (r1.ec != std::errc{} || r2.ec != std::errc{}) {
        return std::nullopt;
    }
    return snapshot_too_old_exception(start, safe);
}

/// Marks the typed extension of a `KYTHIRA.TXN READ` reply.
inline constexpr char k_txn_read_typed = 'T';

/// The `KYTHIRA.TXN READ` reply body: the committed value and any intent,
/// then, for a live key, the typed extension: `'T'`, `u64` deadline, `u8`
/// type, and for a collection its body (redis_kv_state_machine.hpp's
/// `put_collection_body`). A collection's committed value is empty bytes,
/// so a decoder from before the extension, which ignores what follows the
/// fields it knows, still sees the key as present.
inline auto encode_txn_read(const txn_read_result<std::string>& r,
                            const redis_kv_value_entry* entry = nullptr) -> std::string {
    std::string out;
    out.push_back(static_cast<char>(r._value.has_value() ? 1 : 0));
    if (r._value) {
        put_u32(out, static_cast<std::uint32_t>(r._value->size()));
        out += to_string(*r._value);
    }
    out.push_back(static_cast<char>(r._intent.has_value() ? 1 : 0));
    if (r._intent) {
        put_u64(out, r._intent->_txn._hi);
        put_u64(out, r._intent->_txn._lo);
        put_u32(out, static_cast<std::uint32_t>(r._intent->_primary.size()));
        out += r._intent->_primary;
        put_u64(out, r._intent->_deadline_ms);
        // Tier 2: the holder's start timestamp, after the tier-1 fields so a
        // tier-1 decoder, which ignores what follows, still reads the rest.
        put_u64(out, r._intent->_start_ts);
    }
    if (entry != nullptr && r._value) {
        out.push_back(k_txn_read_typed);
        put_u64(out, entry->_expire_at_ms);
        const auto type = redis_entry_type(*entry);
        out.push_back(static_cast<char>(type));
        if (type != redis_value_type::string) {
            std::vector<std::byte> body;
            redis_kv_detail::put_collection_body(body, *entry);
            out.append(reinterpret_cast<const char*>(body.data()), body.size());
        }
    }
    return out;
}

inline auto decode_txn_read(std::string_view in) -> txn_typed_read {
    txn_read_cursor c(in);
    txn_typed_read out;
    auto& r = out._read;
    if (c.u8() != 0) {
        r._value = to_bytes(c.str());
    }
    if (c.u8() != 0) {
        intent_view<std::string> v;
        v._txn._hi = c.u64();
        v._txn._lo = c.u64();
        v._primary = c.str();
        v._deadline_ms = c.u64();
        if (!c.empty()) {
            v._start_ts = c.u64();
        }
        r._intent = std::move(v);
    }
    if (r._value && c.peek() == static_cast<std::uint8_t>(k_txn_read_typed)) {
        (void)c.u8();
        auto e = std::make_shared<redis_kv_value_entry>();
        e->_expire_at_ms = c.u64();
        const auto tag = c.u8();
        if (tag == static_cast<std::uint8_t>(redis_value_type::string)) {
            e->_value = *r._value;
        } else {
            const auto rest = c.rest();
            redis_kv_detail::reader body(std::as_bytes(std::span(rest.data(), rest.size())));
            redis_kv_detail::read_collection_body(body, tag, *e);
        }
        out._entry = std::move(e);
    }
    return out;
}

/// The `KYTHIRA.TXN READMANY` reply body: a `u32` count, then each key's
/// `encode_txn_read` body behind its `u32` length, in the order asked.
inline auto encode_txn_reads(const std::vector<std::string>& reads) -> std::string {
    std::string out;
    put_u32(out, static_cast<std::uint32_t>(reads.size()));
    for (const auto& r : reads) {
        put_u32(out, static_cast<std::uint32_t>(r.size()));
        out += r;
    }
    return out;
}

/// Reads what `encode_txn_reads` writes; throws on a short or overlong
/// buffer, or a count other than `expected`.
inline auto decode_txn_reads(std::string_view in, std::size_t expected)
    -> std::vector<txn_typed_read> {
    txn_read_cursor c(in);
    const auto n = c.u32();
    if (n != expected) {
        throw std::runtime_error("KYTHIRA.TXN READMANY reply has " + std::to_string(n) +
                                 " reads for " + std::to_string(expected) + " keys");
    }
    std::vector<txn_typed_read> out;
    out.reserve(n);
    for (std::uint32_t i = 0; i < n; ++i) {
        out.push_back(decode_txn_read(c.str()));
    }
    if (!c.empty()) {
        throw std::runtime_error("KYTHIRA.TXN READMANY reply has trailing bytes");
    }
    return out;
}

}  // namespace redis_gateway_detail

template<typename Host, typename Logger, typename Metrics>
redis_front_end<Host, Logger, Metrics>::redis_front_end(Host& host, redis_acl& acl, Logger& logger,
                                                        Metrics& metrics,
                                                        redis_gateway_config config,
                                                        endpoint_resolver resolver)
    : _data(host, config._keyspace),
      _acl(acl),
      _logger(logger),
      _metrics(metrics),
      _config(std::move(config)),
      _resolver(std::move(resolver)) {
    _serving.store(&_data, std::memory_order_release);
    for (std::uint32_t i = 0; i < redis_databases::k_max_databases; ++i) {
        _db_space.at(i).store(i, std::memory_order_relaxed);
    }
    // CONFIG SET's run-time parameters start as configured (task 45).
    _live._slowlog_slower_than_us = _config._slowlog_slower_than_us;
    _live._slowlog_max_len = _config._slowlog_max_len;
    _live._latency_monitor_threshold_ms = _config._latency_monitor_threshold_ms;
    _live._max_clients = _config._max_clients;
    _live._idle_timeout_ms = static_cast<std::int64_t>(_config._idle_timeout.count());
    // A front end without the data layer reaches it over KYTHIRA.DATA on
    // the forward link (task 16). Its host holds no groups, so every call
    // goes remote; a node with `data` never attaches one.
    if (!_config._layer_roles.has(layers::role::data) && !_config._data_nodes.empty()) {
        typename decltype(_data)::remote_type::options opts;
        opts.timeout = _config._command_timeout;
        data().attach_remote(
            _config._data_nodes,
            [this](const std::string& address, const std::vector<std::string>& argv) {
                return data_call(address, argv);
            },
            opts);
    }
    redis_migration_catalog_store::hooks jobs;
    jobs._read = [this]() -> std::optional<redis_catalog::state> {
        const auto now = std::chrono::duration_cast<std::chrono::milliseconds>(
                             std::chrono::steady_clock::now().time_since_epoch())
                             .count();
        const auto last = _migration_no_catalog_ms.load();
        if (last != std::numeric_limits<std::int64_t>::min() && now - last < 1000) {
            return std::nullopt;
        }
        auto st = catalog().read(_config._catalog_max_age);
        if (!st) {
            _migration_no_catalog_ms.store(now);
            // The store then lists only the jobs this node keeps in
            // memory, none of the cluster's: no gateway here claims a
            // member whose holder died, and MEMBERS answers an empty list,
            // which reads like "no member" (seen as "no takeover" after a
            // holder was killed, with nothing else in the log).
            if (const auto warned = _migration_no_catalog_warned_ms.load();
                warned == std::numeric_limits<std::int64_t>::min() || now - warned >= 60000) {
                _migration_no_catalog_warned_ms.store(now);
                _logger.log(log_level::warning,
                            "redis migration: no catalog could be read (or the cluster has "
                            "none yet); jobs are listed from this node's memory only",
                            {{"catalog-version", std::to_string(catalog().version())}});
            }
        }
        return st;
    };
    jobs._refresh = [this](std::uint64_t version) {
        (void)catalog().refresh(version, std::chrono::milliseconds{1000});
    };
    jobs._write = [this](const redis_catalog::batch& b) {
        return catalog().write(b, /*wait_for_peers=*/false);
    };
    jobs._now_ms = [this] { return now_ms(); };
    jobs._absent = [this] { return catalog().known_absent(); };
    _migration_jobs = std::make_shared<redis_migration_catalog_store>(std::move(jobs));
}

namespace redis_gateway_detail {
/// The allocator's view of this process: bytes handed out and bytes it
/// holds from the system (glibc's mallinfo2), and the resident set from
/// /proc/self/statm. Zero where the platform has no such call.
struct allocator_numbers {
    std::uint64_t _allocated = 0;
    std::uint64_t _active = 0;
    std::uint64_t _resident = 0;
};

inline auto allocator_now() -> allocator_numbers {
    allocator_numbers n;
#if defined(__GLIBC__) && (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 33))
    const auto mi = ::mallinfo2();
    n._allocated = mi.uordblks + mi.hblkhd;
    n._active = mi.arena + mi.hblkhd;
#endif
    if (std::ifstream statm("/proc/self/statm"); statm) {
        std::uint64_t size = 0;
        std::uint64_t resident = 0;
        if (statm >> size >> resident) {
            n._resident = resident * static_cast<std::uint64_t>(::sysconf(_SC_PAGESIZE));
        }
    }
    return n;
}

/// A map whose keys are already encoded (integers, in LATENCY HISTOGRAM).
inline auto raw_map(const resp_writer& w,
                    const std::vector<std::pair<std::string, std::string>>& entries)
    -> std::string {
    std::string out = w.version() >= 3 ? "%" + std::to_string(entries.size()) + "\r\n"
                                       : "*" + std::to_string(entries.size() * 2) + "\r\n";
    for (const auto& [k, v] : entries) {
        out += k;
        out += v;
    }
    return out;
}

/// A ratio as Redis prints it in MEMORY STATS (a RESP double).
inline auto ratio(std::uint64_t a, std::uint64_t b) -> double {
    return b == 0 ? 0.0 : static_cast<double>(a) / static_cast<double>(b);
}
}  // namespace redis_gateway_detail

namespace redis_gateway_detail {

/// The layer identity in a PEM certificate file for `cluster`, if any.
inline auto identity_in_file(const std::string& path, std::string_view cluster)
    -> std::optional<layers::identity> {
    if (path.empty()) {
        return std::nullopt;
    }
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return std::nullopt;
    }
    std::string pem((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    return layers::identity_in_pem(pem, "redis", cluster);
}

}  // namespace redis_gateway_detail

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::layer_refusal() const -> std::optional<std::string> {
    const auto& roles = _config._layer_roles;
    const auto named = "redis gateway: KYTHIRA_REDIS_ROLES=" + roles.to_string() + ": ";
    if (redis_migration_node(roles) && roles != k_redis_migration_role) {
        return named + "the migration role runs alone";
    }
    if (redis_runs_migration_workers(roles) && !roles.has(layers::role::data)) {
        if (_config._data_nodes.empty()) {
            return named +
                   (redis_migration_node(roles)
                        ? "a migration node needs the data nodes to reach "
                          "(KYTHIRA_REDIS_DATA_NODES)"
                        : "a front end without the data layer needs the data nodes to reach "
                          "(KYTHIRA_REDIS_DATA_NODES)");
        }
        if constexpr (!decltype(_data)::k_remote_reads) {
            return named +
                   "the disk-backed store keeps a value's chunks on its data nodes, so a front "
                   "end without the data layer cannot read them; run the in-memory or engine "
                   "store";
        }
    }
    if (roles.has(layers::role::gateway) && !roles.has(layers::role::front_end) &&
        _config._front_ends.empty() && _config._front_ends_dns.empty() &&
        _config._membership_voters.empty() && !_config._membership_local) {
        return named +
               "a gateway without the front end needs the front ends to call "
               "(KYTHIRA_REDIS_FRONT_ENDS, KYTHIRA_REDIS_FRONT_ENDS_DNS or the layer membership "
               "group, KYTHIRA_REDIS_MEMBERSHIP)";
    }
    if (redis_roles_colocated(roles)) {
        return std::nullopt;
    }
    if (_config._insecure_plaintext) {
        if (_config._internal_secret.empty()) {
            return named +
                   "with KYTHIRA_NODE_INSECURE_PLAINTEXT=1 the nodes authenticate each other with "
                   "the internal secret, which is not set";
        }
        return std::nullopt;
    }
    // Requirement 19.4: calls between nodes of different role sets carry
    // layer identities over mutual TLS.
    const std::string insecure =
        "; or set KYTHIRA_NODE_INSECURE_PLAINTEXT=1 on an isolated network";
    if (!_config._forward_tls) {
        return named +
               "a node that is not co-located calls the other layers over mutual TLS with layer "
               "identities, and forwarding TLS is off" +
               insecure;
    }
    if ((roles.has(layers::role::front_end) || roles.has(layers::role::data)) &&
        (_config._tls_listen.empty() || _config._tls_ca_path.empty())) {
        return named +
               "other layers call this node on its TLS listener, which needs a CA to verify "
               "their certificates against (KYTHIRA_REDIS_TLS_LISTEN, KYTHIRA_REDIS_TLS_CA)" +
               insecure;
    }
    const bool own_cert =
        !_config._forward_tls_cert_path.empty() || !_config._forward_tls_key_path.empty();
    const auto id = redis_gateway_detail::identity_in_file(
        own_cert ? _config._forward_tls_cert_path : _config._tls_cert_path, _config._layer_cluster);
    if (!id) {
        return named + "the forwarding client certificate carries no layer identity: it needs " +
               "the URI SAN kythira://redis/" + _config._layer_cluster +
               "/<node id>?roles=" + roles.to_string() + insecure;
    }
    if (id->roles != roles) {
        return named + "the layer identity " + id->to_uri() + " names other roles than the node " +
               "runs";
    }
    return std::nullopt;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::can_call_peers() const -> bool {
    if (!_config._forward_tls && !_config._allow_plaintext_forwarding &&
        !_config._insecure_plaintext) {
        return false;
    }
    std::lock_guard<std::mutex> lock(_tls_mutex);
    return !_config._internal_secret.empty() || (_config._forward_tls && _own_identity);
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::own_identity() const
    -> std::optional<layers::identity> {
    std::lock_guard<std::mutex> lock(_tls_mutex);
    return _own_identity;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::stamp_files(const std::vector<std::string>& paths)
    -> std::vector<std::pair<std::string, std::string>> {
    std::vector<std::pair<std::string, std::string>> out;
    for (const auto& p : paths) {
        if (p.empty()) {
            continue;
        }
        std::error_code ec;
        const auto when = std::filesystem::last_write_time(p, ec);
        const auto size = ec ? 0 : std::filesystem::file_size(p, ec);
        out.emplace_back(
            p, ec ? std::string("missing")
                  : std::to_string(when.time_since_epoch().count()) + "/" + std::to_string(size));
    }
    return out;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::forward_tls_context()
    -> std::shared_ptr<boost::asio::ssl::context> {
    std::unique_lock<std::mutex> lock(_tls_mutex);
    if (!_forward_ssl_ctx) {
        return nullptr;
    }
    const auto now = std::chrono::steady_clock::now();
    if (now - _forward_tls_files._checked < _config._tls_reload_interval) {
        return _forward_ssl_ctx;
    }
    _forward_tls_files._checked = now;
    const bool own_cert =
        !_config._forward_tls_cert_path.empty() || !_config._forward_tls_key_path.empty();
    const auto& cert = own_cert ? _config._forward_tls_cert_path : _config._tls_cert_path;
    const auto& key = own_cert ? _config._forward_tls_key_path : _config._tls_key_path;
    const auto& ca =
        _config._forward_tls_ca_path.empty() ? _config._tls_ca_path : _config._forward_tls_ca_path;
    auto stamps = stamp_files({cert, key, ca});
    if (stamps == _forward_tls_files._stamps) {
        return _forward_ssl_ctx;
    }
    // Requirement 19.5: new connections use the new files; connections
    // already open finish on the old ones, so the idle pool is dropped.
    try {
        auto rebuilt = std::make_shared<boost::asio::ssl::context>(build_forward_ssl_context());
        _forward_ssl_ctx = std::move(rebuilt);
        _forward_tls_files._stamps = std::move(stamps);
        _own_identity = redis_gateway_detail::identity_in_file(cert, _config._layer_cluster);
    } catch (const std::exception& e) {
        // A half-written pair (certificate before key) fails here; the old
        // context stays until the next check sees both.
        _logger.log(log_level::warning, "redis gateway: forwarding certificate reload failed",
                    {{"error", e.what()}});
        return _forward_ssl_ctx;
    }
    auto ctx = _forward_ssl_ctx;
    lock.unlock();
    {
        std::lock_guard<std::mutex> pools(_forward_mutex);
        _forward_pools.clear();
    }
    _logger.log(log_level::info, "redis gateway: forwarding certificate reloaded", {});
    return ctx;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::build_forward_ssl_context()
    -> boost::asio::ssl::context {
    namespace ssl = boost::asio::ssl;
    ssl::context ctx(ssl::context::tls_client);
    // The same TLS 1.2 floor as the listener (Requirement 12.2).
    ctx.set_options(ssl::context::default_workarounds | ssl::context::no_sslv2 |
                    ssl::context::no_sslv3 | ssl::context::no_tlsv1 | ssl::context::no_tlsv1_1);
    SSL_CTX_set_min_proto_version(ctx.native_handle(), TLS1_2_VERSION);
    const auto& ca =
        _config._forward_tls_ca_path.empty() ? _config._tls_ca_path : _config._forward_tls_ca_path;
    if (ca.empty()) {
        // Without a CA the only options are trusting every certificate or
        // none; the first hands the secret to whoever answers.
        throw std::runtime_error(
            "redis gateway: forwarding over TLS needs a CA to verify peer gateways against");
    }
    ctx.load_verify_file(ca);
    ctx.set_verify_mode(ssl::verify_peer);
    const bool own_cert =
        !_config._forward_tls_cert_path.empty() || !_config._forward_tls_key_path.empty();
    const auto& cert = own_cert ? _config._forward_tls_cert_path : _config._tls_cert_path;
    const auto& key = own_cert ? _config._forward_tls_key_path : _config._tls_key_path;
    if (cert.empty() != key.empty()) {
        throw std::runtime_error(
            "redis gateway: the forwarding client certificate needs both a certificate and a key");
    }
    if (!cert.empty()) {
        ctx.use_certificate_chain_file(cert);
        ctx.use_private_key_file(key, ssl::context::pem);
    }
    return ctx;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::now_ms() -> std::uint64_t {
    return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                          std::chrono::system_clock::now().time_since_epoch())
                                          .count());
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::is_expired(const entry_type& e) const -> bool {
    return e._expire_at_ms != 0 && e._expire_at_ms <= now_ms();
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::emit(std::string_view name, std::string_view command,
                                                  std::int64_t count) -> void {
    std::lock_guard<std::mutex> lock(_metrics_mutex);
    _metrics.set_metric_name(name);
    _metrics.add_dimension("command", command);
    _metrics.add_count(count);
    _metrics.emit();
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::emit_duration(std::string_view name,
                                                           std::string_view command,
                                                           std::chrono::nanoseconds d) -> void {
    std::lock_guard<std::mutex> lock(_metrics_mutex);
    _metrics.set_metric_name(name);
    _metrics.add_dimension("command", command);
    _metrics.add_duration(d);
    _metrics.emit();
}

/// Audit stream: who, from where, what, and why — never a secret or a value.
/// Tagged `stream=audit` so a log sink can route it separately (Requirement 11.5).
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::audit(session& s, std::string_view command,
                                                   std::string_view outcome) -> void {
    _logger.log(log_level::info, "redis audit",
                {{"stream", "audit"},
                 {"identity", s._identity ? std::string_view(s._identity->_user) : "unknown"},
                 {"source", s._source},
                 {"command", command},
                 {"reason", outcome}});
    // ACL LOG (task 31) from the same stream: channel and AUTH refusals
    // here; command and key refusals in authorize(), which knows the key.
    const auto now =
        static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                       std::chrono::system_clock::now().time_since_epoch())
                                       .count());
    const auto user = s._identity ? s._identity->_user : std::string("default");
    if (outcome == "channel denied") {
        _acl_log.record("channel", redis_acl_admin::lower(std::string(command)), user, s._source,
                        now);
    } else if (command == "AUTH" && outcome.starts_with("rejected user '")) {
        auto name = outcome.substr(15);
        name = name.substr(0, name.find('\''));
        _acl_log.record("auth", "AUTH", std::string(name), s._source, now);
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::authorize(session& s, std::string_view upper,
                                                       const std::vector<std::string_view>& keys,
                                                       std::optional<unsigned> access)
    -> std::optional<std::string> {
    if (!s._identity) {
        return s._writer.error("NOAUTH Authentication required.");
    }
    // A replicated ACL change reaches connections already authenticated
    // before their next command, as Redis's does (task 31); a deleted or
    // disabled user's connection must authenticate again.
    if (_config._replicated_acl && !s._internal &&
        s._acl_generation != _acl_generation.load(std::memory_order_acquire)) {
        s._acl_generation = _acl_generation.load(std::memory_order_acquire);
        auto fresh = _acl.identity_of(s._identity->_user);
        if (fresh) {
            s._identity = std::move(fresh);
        } else if (!_acl.empty()) {
            // An empty table is the anonymous gateway's: nothing to re-read.
            s._identity.reset();
            return s._writer.error("NOAUTH Authentication required.");
        }
    }
    const auto log_denial = [&](const char* reason, std::string object) {
        _acl_log.record(
            reason, std::move(object), s._identity->_user, s._source,
            static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                           std::chrono::system_clock::now().time_since_epoch())
                                           .count()));
    };
    switch (redis_acl::authorize(*s._identity, upper, keys, access)) {
        case acl_decision::allow:
            // Cluster mode (task 32): a client that believes in slots gets
            // Redis's rule, every key of a command in one slot, unless the
            // operator allowed what Kythira can do anyway.
            if (_config._cluster_compat_mode && !_config._cluster_cross_slot && !s._internal &&
                keys.size() > 1 && !redis_cluster::common_slot(keys)) {
                return s._writer.error("CROSSSLOT Keys in request don't hash to the same slot");
            }
            return std::nullopt;
        case acl_decision::deny_command:
            ++_stats._authz_denials;
            emit("redis.authz.denied", upper);
            audit(s, upper, "command denied");
            log_denial("command", redis_acl_admin::lower(std::string(upper)));
            return s._writer.error("NOPERM User " + s._identity->_user +
                                   " has no permissions to run the '" + std::string(upper) +
                                   "' command");
        case acl_decision::deny_key:
            ++_stats._authz_denials;
            emit("redis.authz.denied", upper);
            audit(s, upper, "key out of scope");
            {
                const auto needed = access.value_or(redis_command_key_access(upper));
                std::string denied;
                for (auto k : keys) {
                    if (!redis_acl::key_permits(*s._identity, k, needed)) {
                        denied = std::string(k);
                        break;
                    }
                }
                log_denial("key", std::move(denied));
            }
            return s._writer.error("NOPERM No permissions to access a key");
    }
    return s._writer.error("NOPERM denied");
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::touch_lru(group_id_type group, const std::string& key)
    -> void {
    if (redis_gateway_detail::t_no_touch) {
        return;  // CLIENT NO-TOUCH
    }
    if (auto* node = data().local_replica(group); node != nullptr && !node->is_leader()) {
        // A follower keeps no LRU of its own; the read is queued for the
        // leader's (Requirement 6.2; Requirement 46.4 for the memory
        // policies), and only when something will send it.
        if (!sends_advisories()) {
            return;
        }
        std::lock_guard<std::mutex> lock(_lru_mutex);
        auto& queued = _remote_touches[group];
        if (queued.size() >= max_queued_touches && !queued.contains(key)) {
            ++_stats._touches_dropped;
            return;
        }
        queued.insert(key);
        return;
    }
    const auto now =
        static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                       std::chrono::steady_clock::now().time_since_epoch())
                                       .count());
    thread_local std::mt19937_64 rng{std::random_device{}()};
    const double draw = std::uniform_real_distribution<double>(0.0, 1.0)(rng);
    const auto minute = redis_memory::minutes(static_cast<std::int64_t>(now_ms()));
    std::lock_guard<std::mutex> lock(_lru_mutex);
    auto& lru = _lru[group];
    lru._touched_ms[key] = now;
    // updateLFU; a key first seen starts at LFU_INIT_VAL, as a new one does.
    if (auto f = lru._lfu.find(key); f != lru._lfu.end()) {
        f->second = redis_memory::accessed(f->second, minute, _live._lfu_decay_time.load(),
                                           _live._lfu_log_factor.load(), draw);
    } else {
        lru._lfu.emplace(key, redis_memory::lfu{redis_memory::k_lfu_init, minute});
    }
    auto it = lru._index.find(key);
    if (it != lru._index.end()) {
        lru._order.splice(lru._order.begin(), lru._order, it->second);
        return;
    }
    lru._order.push_front(key);
    lru._index.emplace(key, lru._order.begin());
    lru.add_key(key);
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::access_frequency(const std::string& key)
    -> std::int64_t {
    const auto desc = _data.route(key);
    if (!desc) {
        return redis_memory::k_lfu_init;
    }
    std::lock_guard<std::mutex> lock(_lru_mutex);
    const auto g = _lru.find(desc->group_id());
    if (g == _lru.end()) {
        return redis_memory::k_lfu_init;
    }
    const auto it = g->second._lfu.find(key);
    if (it == g->second._lfu.end()) {
        return redis_memory::k_lfu_init;
    }
    return redis_memory::decayed(it->second,
                                 redis_memory::minutes(static_cast<std::int64_t>(now_ms())),
                                 _live._lfu_decay_time.load());
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::idle_seconds(const std::string& key) -> std::int64_t {
    const auto desc = _data.route(key);
    if (!desc) {
        return 0;
    }
    const auto now =
        static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                       std::chrono::steady_clock::now().time_since_epoch())
                                       .count());
    std::lock_guard<std::mutex> lock(_lru_mutex);
    const auto g = _lru.find(desc->group_id());
    if (g == _lru.end()) {
        return 0;
    }
    const auto it = g->second._touched_ms.find(key);
    if (it == g->second._touched_ms.end() || it->second > now) {
        return 0;
    }
    return static_cast<std::int64_t>((now - it->second) / 1000U);
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::note_access(const std::string& key) -> void {
    if (auto desc = data().route(key)) {
        touch_lru(desc->group_id(), key);
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::note_removed(const std::string& key) -> void {
    if (auto desc = data().route(key)) {
        forget_lru(desc->group_id(), key);
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::forget_lru(group_id_type group, const std::string& key)
    -> void {
    std::lock_guard<std::mutex> lock(_lru_mutex);
    auto g = _lru.find(group);
    if (g == _lru.end()) {
        return;
    }
    g->second.forget(key);
}

// ─────────────────────────────────────────────────────────────────────────────
// routing
// ─────────────────────────────────────────────────────────────────────────────

/// Find the local replica for `key`. On failure fills `error_reply` (an
/// encoded error) and, when a leader elsewhere is known, `forward_to`.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::locate(const std::string& key,
                                                    std::string& error_reply,
                                                    std::optional<node_id_type>& forward_to)
    -> group_node_type* {
    redis_data_status status{};
    auto* node = data().replica_for(key, status, forward_to);
    if (node == nullptr) {
        error_reply = data_error(status);
    }
    return node;
}

/// The wire error for a data-layer outcome other than `ok`. The same text
/// for RESP2 and RESP3, so no session writer is needed.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::data_error(redis_data_status status) -> std::string {
    resp_writer w;
    switch (status) {
        case redis_data_status::loading:
            return w.error("LOADING Kythira is loading the dataset in memory");
        case redis_data_status::unrouted:
            return w.error("ERR no shard owns this key");
        case redis_data_status::not_replicated:
            return w.error("ERR value not yet replicated here, retry");
        case redis_data_status::ok:
        case redis_data_status::no_leader:
        case redis_data_status::barrier_failed:
            break;
    }
    return w.error("ERR shard has no reachable leader, retry");
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::submit(
    session& s, const std::string& key, const std::vector<std::byte>& command,
    std::string& error_reply, std::optional<node_id_type>& forward_to,
    std::vector<std::byte>* result, const std::vector<std::string>* keys, bool* moved) -> bool {
    // A key a transaction holds refuses plain writes. The gateway finishes
    // that transaction if its time is up, then tries once more
    // (multi-raft-transactions design "Error Handling").
    // Inbound replication's proposals carry a stream fence where the group
    // has passed level 6, each part of a command at its own position. A
    // group without a replica here goes unfenced (its level is not known).
    std::optional<std::vector<std::byte>> fenced;
    if (s._stream_fence) {
        const auto part = s._stream_fence_part++;
        const auto level = group_format_level(key);
        if (level && *level >= k_redis_fence_level && part <= 0xFFFFu &&
            s._stream_fence->_position < (std::uint64_t{1} << 48U) &&
            !is_redis_fenced_record(command)) {
            fenced =
                encode_redis_fenced(redis_stream_fence{s._stream_fence->_stream,
                                                       (s._stream_fence->_position << 16U) | part},
                                    command);
        }
    }
    const auto& proposal = fenced ? *fenced : command;
    std::exception_ptr failure;
    for (int attempt = 0; !failure; ++attempt) {
        try {
            auto future = keys != nullptr
                              ? data().propose_keys(*keys, proposal, _config._command_timeout)
                              : data().propose(key, proposal, _config._command_timeout);
            if (!future.wait(_config._command_timeout)) {
                error_reply = s._writer.error("ERR timeout submitting to shard, retry");
                return false;
            }
            auto applied = std::move(future).get();
            if (applied.size() == 1 && applied[0] == k_redis_oom_result) {
                // The group is past its noeviction budget (task 47): the
                // record changed nothing.
                error_reply = s._writer.error(std::string(k_redis_oom_error));
                return false;
            }
            // Keyspace notifications (task 30): one flag check when off.
            if (_notify_flags.load(std::memory_order_relaxed) != 0 && !data().remote_for(key)) {
                notify_committed(command, applied);
            }
            if (result != nullptr) {
                *result = std::move(applied);
            }
            // A write committed here, so this node led the group: wake the
            // front ends watching its keys (task 24).
            if ((_watched_keys.load(std::memory_order_relaxed) != 0 ||
                 _track_registrations.load(std::memory_order_relaxed) != 0 ||
                 _live._maxmemory.load(std::memory_order_relaxed) != 0) &&
                !data().remote_for(key)) {
                note_written(keys != nullptr ? *keys : std::vector<std::string>{key}, s._client_id);
            }
            return true;
        } catch (const key_locked_exception<std::string>& e) {
            if (attempt == 0 && resolve_lock(e.key(), e.holder(), e.primary())) {
                continue;
            }
            error_reply = s._writer.error("ERR key is locked by transaction " +
                                          e.holder().to_string() + ", retry");
            return false;
        } catch (...) {
            failure = std::current_exception();
        }
    }
    try {
        std::rethrow_exception(failure);
    } catch (const shard_not_leader_exception<group_id_type, node_id_type>& e) {
        forward_to = e.leader_hint();
        error_reply = s._writer.error("ERR shard has no reachable leader, retry");
        return false;
    } catch (const unrouted_key_exception<std::string>&) {
        error_reply = s._writer.error("ERR no shard owns this key");
        return false;
    } catch (const shard_epoch_mismatch_exception<group_id_type, std::string, node_id_type>& e) {
        // A key of a multi-key entry is no longer in the group it was
        // planned for; take the routes the refusal carried.
        (void)data().learn_routes(e.current_descriptors());
        if (moved != nullptr) {
            *moved = true;
        }
        error_reply = s._writer.error("ERR shard layout changed, retry");
        return false;
    } catch (const std::exception& e) {
        _logger.log(log_level::debug, "redis gateway: submit failed", {{"error", e.what()}});
        error_reply = s._writer.error("ERR shard has no reachable leader, retry");
        return false;
    }
}

/// Local read under the configured consistency, through the data layer
/// (redis_data_access.hpp, which says why it never serialises the shard).
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::read_local(session& s, const std::string& key)
    -> read_result {
    read_result r;
    if constexpr (!k_string_only_store) {
        if (s._txn_view != nullptr) {
            // Inside a transaction: what it reads, with its own writes.
            r._entry = s._txn_view->find(key);
            return r;
        }
    }
    if (data().remote_for(key)) {
        // No replica here: the data node runs the barrier and the lookup,
        // and answers with the entry's bytes (KYTHIRA.DATA READ).
        auto mode = redis_data_wire::read_mode::leader;
        if (_config._read_consistency == redis_read_consistency::any_replica) {
            mode = redis_data_wire::read_mode::any_replica;
        } else if (_config._read_consistency == redis_read_consistency::linearizable) {
            mode = redis_data_wire::read_mode::linearizable;
        }
        auto outcome = data().read_remote(key, mode, _config._command_timeout);
        if (outcome._status != redis_data_status::ok) {
            r._error = data_error(outcome._status);
            return r;
        }
        r._entry = std::move(outcome._entry);
        r._context = std::move(outcome._context);
        return r;
    }
    auto read = [&](auto&& barrier) {
        return data().read(key, _config._read_consistency == redis_read_consistency::any_replica,
                           std::forward<decltype(barrier)>(barrier));
    };
    auto outcome = _config._read_consistency == redis_read_consistency::linearizable
                       // A committed no-op proves this leader's applied state includes
                       // every write that preceded the read. A sweep naming the key
                       // with deadline 0 is that no-op: apply() only deletes on an exact
                       // deadline match and 0 never matches, so nothing changes, and
                       // the key routes it.
                       ? read([&] {
                             auto sweep =
                                 encode_redis_kv_command(redis_kv_sweep_command{{{key, 0}}});
                             return submit(s, key, sweep, r._error, r._forward_to);
                         })
                       : read(nullptr);
    if (outcome._status == redis_data_status::barrier_failed) {
        return r;  // submit() filled the error and the hint
    }
    if (outcome._status != redis_data_status::ok) {
        r._forward_to = outcome._leader;
        r._error = data_error(outcome._status);
        return r;
    }
    r._entry = std::move(outcome._entry);
    r._context = std::move(outcome._context);
    return r;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::forward_endpoint(const node_id_type& to)
    -> std::optional<std::string> {
    if (_resolver) {
        if (auto endpoint = _resolver(to)) {
            return endpoint;
        }
    }
    // A front end without data knows the data nodes from their routes.
    return data().address_of(to);
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::forward_socket(
    const std::string& endpoint, std::chrono::steady_clock::time_point deadline)
    -> std::unique_ptr<redis_forward_link> {
    std::shared_ptr<forward_pool> pool;
    {
        std::lock_guard<std::mutex> lock(_forward_mutex);
        auto& slot = _forward_pools[endpoint];
        if (!slot) {
            slot = std::make_shared<forward_pool>();
        }
        pool = slot;
    }
    {
        std::unique_lock<std::mutex> lock(pool->_mutex);
        for (;;) {
            while (!pool->_idle.empty()) {
                auto sock = std::move(pool->_idle.back());
                pool->_idle.pop_back();
                // A peer that restarted closed this socket while it sat
                // idle; a request written to it would be lost, and an
                // authenticated call could not tell that from one that ran.
                if (sock->looks_closed()) {
                    continue;
                }
                sock->set_deadline(deadline);
                return sock;
            }
            if (pool->_dialing < k_forward_dials_per_peer) {
                ++pool->_dialing;
                break;
            }
            // Wait for a link another caller dials or returns, or for its
            // dial slot: never dial past the cap (see forward_pool).
            if (pool->_cv.wait_until(lock, deadline) == std::cv_status::timeout &&
                pool->_idle.empty() && pool->_dialing >= k_forward_dials_per_peer) {
                throw std::runtime_error("peer gateway " + endpoint +
                                         " is still being dialled by other callers");
            }
        }
    }
    // The dial slot is released however the dial ends; a waiter then takes
    // the slot, or the link once it is returned.
    struct dial_slot {
        forward_pool& _pool;
        explicit dial_slot(forward_pool& pool) : _pool(pool) {}
        dial_slot(const dial_slot&) = delete;
        auto operator=(const dial_slot&) -> dial_slot& = delete;
        ~dial_slot() {
            {
                std::lock_guard<std::mutex> lock(_pool._mutex);
                --_pool._dialing;
            }
            _pool._cv.notify_one();
        }
    } dialing{*pool};
    auto [host, port] = redis_gateway_detail::parse_listen(endpoint);
    // TLS whenever it is configured; forward() never gets here without TLS
    // unless plaintext forwarding was explicitly allowed (Requirement 12.5).
    auto sock = std::make_unique<redis_forward_link>(forward_tls_context());
    sock->set_deadline(deadline);
    sock->connect(host, port);

    // Between co-located nodes the internal secret authenticates the link
    // (or under insecure plaintext). Any other node presents its layer
    // identity in the TLS handshake and sends no secret, which the peer
    // would refuse (Requirement 19.3). Either way the peer never forwards a
    // command that arrives on this connection (one hop, Requirement 9.4).
    if (_config._internal_secret.empty() ||
        (!redis_roles_colocated(_config._layer_roles) && !_config._insecure_plaintext)) {
        if (!sock->is_tls() || !own_identity()) {
            throw std::runtime_error("no way to authenticate to peer " + endpoint +
                                     ": no internal secret and no layer identity");
        }
        return sock;
    }
    resp_writer w;
    auto auth =
        w.array({w.bulk("AUTH"), w.bulk(_config._internal_user), w.bulk(_config._internal_secret)});
    sock->write(boost::asio::buffer(auth));
    std::string buf;
    std::array<char, 512> chunk{};
    while (resp_reply_length(buf) == 0) {
        if (buf.size() > 64u * 1024u) {
            throw std::runtime_error("oversized AUTH reply from peer gateway");
        }
        auto n = sock->read_some(boost::asio::buffer(chunk));
        buf.append(chunk.data(), n);
    }
    if (buf.rfind("+OK", 0) != 0) {
        throw std::runtime_error("internal AUTH rejected by peer gateway: " +
                                 buf.substr(0, buf.size() - 2));
    }
    return sock;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::return_forward_socket(
    const std::string& endpoint, std::unique_ptr<redis_forward_link> sock) -> void {
    if (!sock->healthy()) {
        return;
    }
    std::lock_guard<std::mutex> lock(_forward_mutex);
    auto it = _forward_pools.find(endpoint);
    if (it == _forward_pools.end()) {
        return;
    }
    {
        std::lock_guard<std::mutex> plock(it->second->_mutex);
        if (it->second->_idle.size() >= 16) {
            return;
        }
        it->second->_idle.push_back(std::move(sock));
    }
    it->second->_cv.notify_one();
}

/// Relay `cmd` to the gateway on node `to` and return its reply, or nullopt
/// if forwarding is off, the session is itself internal, or the peer could
/// not be reached — the caller then answers with the retry error it already
/// has.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::forward(session& s, const resp_command& cmd,
                                                     const node_id_type& to, bool keep_resp2)
    -> std::optional<std::string> {
    // A front end without data never hands a whole command to another
    // node: it reaches the data layer only through KYTHIRA.DATA and
    // KYTHIRA.TXN (task 16), so the command logic stays on the front end.
    if (!_config._forwarding || s._internal || data().remote() != nullptr) {
        return std::nullopt;
    }
    std::optional<std::string> reply;
    if (_other_data) {
        // Two hosts here (task 33): the peer runs it on this one's serving
        // host, or answers the retry error while the gateways switch.
        std::vector<std::string> argv{"KYTHIRA.ON",
                                      std::string(redis_keyspace_name(data().keyspace()))};
        argv.insert(argv.end(), cmd._argv.begin(), cmd._argv.end());
        reply = forward_argv(argv, to, resp_to_upper(cmd._argv[0]));
    } else {
        reply = forward_argv(cmd._argv, to, resp_to_upper(cmd._argv[0]));
    }
    // The internal hop speaks RESP2; a RESP3 client expects `_` for every
    // null, nested ones included. Shapes RESP2 flattens (maps, sets) are
    // restored by the handlers that know them.
    if (reply && !keep_resp2 && s._writer.version() >= 3 &&
        (reply->find("$-1\r\n") != std::string::npos ||
         reply->find("*-1\r\n") != std::string::npos)) {
        if (auto tree = parse_resp2_reply(*reply)) {
            *reply = render_redis_reply(*tree, s._writer.version());
        }
    }
    return reply;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::forward_argv(const std::vector<std::string>& argv,
                                                          const node_id_type& to,
                                                          std::string_view what)
    -> std::optional<std::string> {
    if (!_running.load() || !can_call_peers()) {
        return std::nullopt;
    }
    auto endpoint = forward_endpoint(to);
    if (!endpoint) {
        return std::nullopt;
    }
    return forward_to_endpoint(argv, *endpoint, what);
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::data_call(const std::string& endpoint,
                                                       const std::vector<std::string>& argv)
    -> std::optional<std::string> {
    if (!_running.load() || !can_call_peers()) {
        return std::nullopt;
    }
    return forward_to_endpoint(argv, endpoint, "KYTHIRA.DATA");
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::forward_to_endpoint(
    const std::vector<std::string>& argv, const std::string& endpoint, std::string_view what)
    -> std::optional<std::string> {
    ++_stats._forwards;
    emit("redis.forwards", what);
    // A command in another database (task 44) runs there on the peer too.
    std::vector<std::string> in_db;
    if (const auto& db = redis_gateway_detail::t_database;
        db._owner == static_cast<const void*>(this) && db._space != 0 && !argv.empty() &&
        argv.front() != "KYTHIRA.INDB") {
        in_db = {"KYTHIRA.INDB", std::to_string(db._space)};
        in_db.insert(in_db.end(), argv.begin(), argv.end());
    }
    auto r = exchange(in_db.empty() ? argv : in_db, endpoint);
    if (r._kind == exchange_result::kind::answered) {
        return std::move(r._reply);
    }
    ++_stats._forward_failures;
    _logger.log(log_level::warning, "redis gateway: forward failed",
                {{"endpoint", endpoint}, {"error", r._error}});
    return std::nullopt;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::exchange(const std::vector<std::string>& argv,
                                                      const std::string& endpoint,
                                                      std::chrono::milliseconds budget_ms)
    -> exchange_result {
    exchange_result out;
    bool sent = false;
    try {
        // One budget for the whole exchange, connect and AUTH included, so a
        // peer that stalls surfaces as the retry error, never a hang
        // (Requirement 13.4). A zero timeout meant "none" for the old
        // socket options; keep that meaning with a day-long budget.
        const auto timeout = budget_ms.count() > 0 ? budget_ms : _config._command_timeout;
        const auto budget = timeout.count() > 0
                                ? std::chrono::steady_clock::duration{timeout}
                                : std::chrono::steady_clock::duration{std::chrono::hours{24}};
        auto sock = forward_socket(endpoint, std::chrono::steady_clock::now() + budget);
        resp_writer w;
        std::vector<std::string> parts;
        parts.reserve(argv.size());
        for (const auto& a : argv) {
            parts.push_back(w.bulk(a));
        }
        auto wire = w.array(parts);
        // From here the peer may have the request: a failure is no longer
        // "never sent". A write that fails part way leaves the peer a
        // truncated command, which it never runs, but the write call cannot
        // say how much arrived, so it counts as sent too.
        sent = true;
        sock->write(boost::asio::buffer(wire));
        std::string buf;
        std::array<char, 16 * 1024> chunk{};
        std::size_t len = 0;
        // A peer's reply is never larger than the largest request this
        // gateway itself accepts; past that, give up on the peer.
        resp_reply_limits limits;
        limits._max_bulk_len = _config._parser_limits._max_bulk_len;
        while ((len = resp_reply_length(buf, limits)) == 0) {
            if (buf.size() > _config._parser_limits._max_buffered_bytes) {
                throw std::runtime_error("oversized reply from peer gateway");
            }
            auto n = sock->read_some(boost::asio::buffer(chunk));
            buf.append(chunk.data(), n);
        }
        return_forward_socket(endpoint, std::move(sock));
        buf.resize(len);
        out._kind = exchange_result::kind::answered;
        out._reply = std::move(buf);
    } catch (const std::exception& e) {
        out._kind = sent ? exchange_result::kind::lost : exchange_result::kind::not_sent;
        out._error = e.what();
    }
    return out;
}

// ─────────────────────────────────────────────────────────────────────────────
// dispatch
// ─────────────────────────────────────────────────────────────────────────────

/// Cluster mode's slot rule (task 32, Requirement 34.5): every key of a
/// command, and of every command queued in one MULTI, in one hash slot,
/// unless `KYTHIRA_REDIS_CLUSTER_CROSS_SLOT=allow`. A refusal inside MULTI
/// also fails the EXEC, as Redis's does.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::cluster_slot_refusal(session& s,
                                                                  std::string_view upper,
                                                                  const resp_command& cmd)
    -> std::optional<std::string> {
    if (!_config._cluster_compat_mode || _config._cluster_cross_slot || s._internal) {
        return std::nullopt;
    }
    const auto* info = find_redis_command(upper);
    if (info == nullptr || info->status != redis_command_status::shipped) {
        return std::nullopt;
    }
    const auto keys = redis_cluster::command_keys(*info, cmd._argv);
    if (keys.empty()) {
        return std::nullopt;
    }
    const auto slot = redis_cluster::common_slot(keys);
    bool crossed = !slot;
    if (!crossed && s._in_multi && upper != "EXEC" && upper != "DISCARD") {
        if (s._multi_slot && *s._multi_slot != **slot) {
            crossed = true;
        } else {
            s._multi_slot = *slot;
        }
    }
    if (!crossed) {
        return std::nullopt;
    }
    if (s._in_multi) {
        s._multi_failed = true;
    }
    return s._writer.error("CROSSSLOT Keys in request don't hash to the same slot");
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::execute_command(session& s, std::string_view upper,
                                                             const resp_command& cmd)
    -> std::string {
    auto arity = [&](std::size_t min, std::size_t max) -> std::optional<std::string> {
        if (cmd._argv.size() < min || cmd._argv.size() > max) {
            std::string lower = cmd._argv[0];
            for (auto& c : lower) {
                c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            }
            return s._writer.error("ERR wrong number of arguments for '" + lower + "' command");
        }
        return std::nullopt;
    };

    // The data-layer API (task 16), on internal sessions, whatever the
    // transaction settings: a front end without a replica sends every
    // proposal for a group through it.
    if (upper == "KYTHIRA.DATA") {
        return handle_data(s, cmd);
    }
    if (auto e = cluster_slot_refusal(s, upper, cmd)) {
        return *e;
    }

    // A node built without the phase 1 data types answers their commands
    // as one from before the spec does (Requirement 37.1).
    if (const auto* info = find_redis_command(upper);
        info != nullptr && info->task > 0 && !serves(info)) {
        return unknown_command(s, cmd);
    }

    // Inbound replication (task 5, Requirement 5.4): a client's write is
    // refused, even one queued in MULTI, as a Redis replica refuses it.
    // The stream's own session and peer gateways' internal ones pass.
    if (_read_only_replica.load(std::memory_order_relaxed) && !s._replication && !s._internal) {
        if (const auto* info = find_redis_command(upper);
            info != nullptr && (info->flags & redis_command_flag::write) != 0U) {
            return s._writer.error("READONLY You can't write against a read only replica.");
        }
    }

    if (s._txn_view != nullptr) {
        // EXEC evaluating its queue: every write is an `exec` record the
        // view takes, so the plain SET/SETEX/DEL paths and the
        // transaction surface step aside.
        if (upper == "MSET" || upper == "MGET") {
            return txn_view_mset_mget(s, upper, cmd);
        }
    } else if (_config._transactions) {
        if (s._in_multi && upper != "EXEC" && upper != "DISCARD" && upper != "MULTI") {
            return queue_in_multi(s, upper, cmd);
        }
        // Multi-key DEL plans as one record per group once the typed-values
        // gate is up (Requirement 6.1); before it, a transaction as before.
        const bool planned_del = (upper == "DEL" || upper == "UNLINK") && cmd._argv.size() > 2 &&
                                 typed_ready(cmd._argv[1]);
        if (!planned_del && is_txn_command(upper, cmd)) {
            return execute_txn_command(s, upper, cmd);
        }
    }

    if (upper == "PING") {
        if (auto e = arity(1, 2)) {
            return *e;
        }
        if (auto e = authorize(s, upper, {})) {
            return *e;
        }
        return cmd._argv.size() == 2 ? s._writer.bulk(cmd._argv[1])
                                     : s._writer.simple_string("PONG");
    }
    if (upper == "ECHO") {
        if (auto e = arity(2, 2)) {
            return *e;
        }
        if (auto e = authorize(s, upper, {})) {
            return *e;
        }
        return s._writer.bulk(cmd._argv[1]);
    }
    if (upper == "SELECT") {
        if (auto e = arity(2, 2)) {
            return *e;
        }
        if (auto e = authorize(s, upper, {})) {
            return *e;
        }
        const auto parsed = redis_databases::parse_index(
            cmd._argv[1], std::min(_config._databases, redis_databases::k_max_databases));
        if (parsed._error == redis_databases::index_error::not_an_integer) {
            return s._writer.error("ERR value is not an integer or out of range");
        }
        if (parsed._error) {
            return s._writer.error("ERR DB index is out of range");
        }
        if (auto e = select_database(s, parsed._db)) {
            return *e;
        }
        s._db = parsed._db;
        return s._writer.simple_string("OK");
    }
    if (upper == "SWAPDB") {
        if (auto e = arity(3, 3)) {
            return *e;
        }
        if (auto e = authorize(s, upper, {})) {
            return *e;
        }
        return handle_swapdb(s, cmd);
    }
    if (upper == "MOVE") {
        if (auto e = arity(3, 3)) {
            return *e;
        }
        if (auto e = authorize(s, upper, {std::string_view(cmd._argv[1])})) {
            return *e;
        }
        // The databases this node serves: only 0 without databases.
        const auto parsed = redis_databases::parse_index(cmd._argv[2], databases_served());
        if (parsed._error == redis_databases::index_error::not_an_integer) {
            return s._writer.error("ERR value is not an integer or out of range");
        }
        if (parsed._error) {
            return s._writer.error("ERR DB index is out of range");
        }
        if (s._txn_space_view) {
            return txn_view_copy_between(s, cmd._argv[1], cmd._argv[1], parsed._db, false, true);
        }
        return copy_between_databases(s, cmd._argv[1], cmd._argv[1], parsed._db, false, true);
    }
    if (upper == "GET") {
        if (auto e = arity(2, 2)) {
            return *e;
        }
        return handle_get(s, cmd);
    }
    if (upper == "EXISTS") {
        if (auto e = arity(2, std::numeric_limits<std::size_t>::max())) {
            return *e;
        }
        if (cmd._argv.size() > 2) {
            // Each key read where it lives, at the connection's isolation
            // (Requirement 6.4): no transaction needed.
            return handle_key_read(s, upper, cmd);
        }
        return handle_exists(s, cmd);
    }
    if (upper == "STRLEN") {
        if (auto e = arity(2, 2)) {
            return *e;
        }
        return handle_strlen(s, cmd);
    }
    if (upper == "GETRANGE") {
        if (auto e = arity(4, 4)) {
            return *e;
        }
        return handle_getrange(s, cmd);
    }
    if (upper == "SUBSTR") {
        // Redis's SUBSTR is GETRANGE under its old name (the same
        // getrangeCommand). ACL checks the name the client sent; the rest,
        // forwarding included, runs as GETRANGE, which every node knows.
        if (auto e = arity(4, 4)) {
            return *e;
        }
        if (auto e = authorize(s, "SUBSTR", {cmd._argv[1]})) {
            return *e;
        }
        auto as_getrange = cmd;
        as_getrange._argv[0] = "GETRANGE";
        return handle_getrange(s, as_getrange, true);
    }
    if (upper == "SORT" || upper == "SORT_RO") {
        if (auto e = arity(2, std::numeric_limits<std::size_t>::max())) {
            return *e;
        }
        return handle_sort(s, *find_redis_command(upper), cmd);
    }
    if (upper == "LCS") {
        if (auto e = arity(3, std::numeric_limits<std::size_t>::max())) {
            return *e;
        }
        return handle_lcs(s, cmd);
    }
    if (upper == "TTL") {
        if (auto e = arity(2, 2)) {
            return *e;
        }
        return handle_ttl(s, cmd);
    }
    if (upper == "SET") {
        if (auto e = arity(3, std::numeric_limits<std::size_t>::max())) {
            return *e;
        }
        if (cmd._argv.size() > 3 || s._txn_view != nullptr) {
            return handle_string_write(s, upper, cmd);
        }
        if (mutable_exec(s, cmd._argv[1])) {
            auto reply = handle_string_write(s, upper, cmd);
            if (!refused_by_remote_gate(cmd._argv[1], reply)) {
                return reply;
            }
        }
        return handle_set(s, cmd, false);
    }
    if (upper == "SETNX" || upper == "GETSET" || upper == "INCRBY" || upper == "DECRBY" ||
        upper == "APPEND" || upper == "INCRBYFLOAT") {
        if (auto e = arity(3, 3)) {
            return *e;
        }
        return handle_string_write(s, upper, cmd);
    }
    if (upper == "INCR" || upper == "DECR" || upper == "GETDEL") {
        if (auto e = arity(2, 2)) {
            return *e;
        }
        return handle_string_write(s, upper, cmd);
    }
    if (upper == "PSETEX" || upper == "SETRANGE") {
        if (auto e = arity(4, 4)) {
            return *e;
        }
        return handle_string_write(s, upper, cmd);
    }
    if (upper == "GETEX") {
        if (auto e = arity(2, 4)) {
            return *e;
        }
        return handle_string_write(s, upper, cmd);
    }
    if (upper == "EXPIRE" || upper == "PEXPIRE" || upper == "EXPIREAT" || upper == "PEXPIREAT") {
        if (auto e = arity(3, std::numeric_limits<std::size_t>::max())) {
            return *e;
        }
        return handle_string_write(s, upper, cmd);
    }
    if (upper == "PERSIST") {
        if (auto e = arity(2, 2)) {
            return *e;
        }
        return handle_string_write(s, upper, cmd);
    }
    if (upper == "TYPE" || upper == "PTTL" || upper == "EXPIRETIME" || upper == "PEXPIRETIME") {
        if (auto e = arity(2, 2)) {
            return *e;
        }
        return handle_key_read(s, upper, cmd);
    }
    if (upper == "TOUCH") {
        if (auto e = arity(2, std::numeric_limits<std::size_t>::max())) {
            return *e;
        }
        return handle_key_read(s, upper, cmd);
    }
    if (upper == "OBJECT") {
        if (auto e = arity(2, std::numeric_limits<std::size_t>::max())) {
            return *e;
        }
        if (resp_to_upper(cmd._argv[1]) != "ENCODING") {
            return handle_object(s, cmd);
        }
        return handle_key_read(s, upper, cmd);
    }
    if (upper == "DUMP") {
        if (auto e = arity(2, 2)) {
            return *e;
        }
        return handle_dump(s, cmd);
    }
    // RESTORE-ASKING is what a Redis node's MIGRATE sends to a slot's
    // importing node (task 14): the same restore.
    if (upper == "RESTORE" || upper == "RESTORE-ASKING") {
        if (auto e = arity(4, std::numeric_limits<std::size_t>::max())) {
            return *e;
        }
        return handle_restore(s, cmd);
    }
    if (upper == "MIGRATE") {
        if (auto e = arity(6, std::numeric_limits<std::size_t>::max())) {
            return *e;
        }
        return handle_migrate(s, cmd);
    }
    if (upper == "MEMORY") {
        if (auto e = arity(2, 5)) {
            return *e;
        }
        return handle_memory(s, cmd);
    }
    if (upper == "DEBUG") {
        if (auto e = arity(2, std::numeric_limits<std::size_t>::max())) {
            return *e;
        }
        return handle_debug(s, cmd);
    }
    if (upper == "MONITOR") {
        // Reached only from EXEC (the gateway answers a client's own
        // MONITOR; scripts refuse it): Redis refuses it there, as a client
        // that must get a reply per command cannot stream.
        if (auto e = arity(1, 1)) {
            return *e;
        }
        if (auto e = authorize(s, upper, {})) {
            return *e;
        }
        return s._writer.error("ERR MONITOR isn't allowed for DENY BLOCKING client");
    }
    if (upper == "TIME") {
        if (auto e = arity(1, 1)) {
            return *e;
        }
        if (auto e = authorize(s, upper, {})) {
            return *e;
        }
        const auto us = std::chrono::duration_cast<std::chrono::microseconds>(
                            std::chrono::system_clock::now().time_since_epoch())
                            .count();
        return s._writer.array({s._writer.bulk(std::to_string(us / 1000000)),
                                s._writer.bulk(std::to_string(us % 1000000))});
    }
    if (upper == "LOLWUT") {
        if (auto e = authorize(s, upper, {})) {
            return *e;
        }
        return handle_lolwut(s, cmd);
    }
    if (upper == "LATENCY") {
        if (auto e = arity(2, std::numeric_limits<std::size_t>::max())) {
            return *e;
        }
        return handle_latency(s, cmd);
    }
    if (upper == "SAVE" || upper == "BGSAVE" || upper == "LASTSAVE" || upper == "BGREWRITEAOF") {
        if (auto e = upper == "BGSAVE" ? arity(1, 2) : arity(1, 1)) {
            return *e;
        }
        if (auto e = authorize(s, upper, {})) {
            return *e;
        }
        return handle_persistence(s, upper, cmd);
    }
    if (upper == "WAITAOF") {
        if (auto e = arity(4, 4)) {
            return *e;
        }
        if (auto e = authorize(s, upper, {})) {
            return *e;
        }
        return handle_waitaof(s, cmd);
    }
    if (upper == "KYTHIRA.USAGE") {
        if (auto e = arity(1, 8)) {
            return *e;
        }
        return handle_usage(s, cmd);
    }
    if (upper == "UNLINK" || upper == "DEL") {
        if (s._txn_view != nullptr && cmd._argv.size() >= 2) {
            return handle_multi_key_write(s, upper, cmd);
        }
        if (cmd._argv.size() > 2 && typed_ready(cmd._argv[1])) {
            auto reply = handle_multi_key_write(s, upper, cmd);
            if (_config._transactions && refused_by_remote_gate(cmd._argv[1], reply)) {
                return execute_txn_command(s, upper, cmd);
            }
            return reply;
        }
        if (auto e = arity(2, 2)) {
            return *e;
        }
        return handle_del(s, cmd);
    }
    if (upper == "RENAME" || upper == "RENAMENX") {
        if (auto e = arity(3, 3)) {
            return *e;
        }
        return handle_multi_key_write(s, upper, cmd);
    }
    if (upper == "COPY") {
        if (auto e = arity(3, std::numeric_limits<std::size_t>::max())) {
            return *e;
        }
        return handle_multi_key_write(s, upper, cmd);
    }
    if (upper == "MSETNX") {
        if (cmd._argv.size() < 3 || cmd._argv.size() % 2 == 0) {
            return s._writer.error("ERR wrong number of arguments for 'msetnx' command");
        }
        return handle_multi_key_write(s, upper, cmd);
    }
    if (upper == "SETEX") {
        if (auto e = arity(4, 4)) {
            return *e;
        }
        if (s._txn_view != nullptr) {
            return handle_string_write(s, upper, cmd);
        }
        if (mutable_exec(s, cmd._argv[1])) {
            auto reply = handle_string_write(s, upper, cmd);
            if (!refused_by_remote_gate(cmd._argv[1], reply)) {
                return reply;
            }
        }
        return handle_set(s, cmd, true);
    }
    if (upper == "SCAN") {
        if (auto e = arity(2, std::numeric_limits<std::size_t>::max())) {
            return *e;
        }
        return handle_scan(s, cmd);
    }
    if (upper == "HSCAN" || upper == "SSCAN") {
        if (auto e = arity(3, std::numeric_limits<std::size_t>::max())) {
            return *e;
        }
        return handle_member_scan(s, upper, cmd);
    }
    if (upper == "KEYS") {
        if (auto e = arity(2, 2)) {
            return *e;
        }
        return handle_keys(s, cmd);
    }
    if (upper == "RANDOMKEY") {
        if (auto e = arity(1, 1)) {
            return *e;
        }
        return handle_randomkey(s);
    }
    if (upper == "KYTHIRA.DELPREFIX") {
        if (auto e = arity(2, 2)) {
            return *e;
        }
        return handle_delprefix(s, cmd);
    }
    if (upper == "FLUSHDB" || upper == "FLUSHALL") {
        if (auto e = arity(1, 2)) {
            return *e;
        }
        return handle_flush(s, upper, cmd);
    }
    if (upper == "KYTHIRA.RANGEDEL") {
        return handle_internal_rangedel(s, cmd);
    }
    if (upper == "KYTHIRA.CURSOR") {
        return handle_internal_cursor(s, cmd);
    }
    if (const auto* info = find_redis_command(upper);
        info != nullptr && redis_blocking::is_blocking(static_cast<redis_command_id>(info->id))) {
        return handle_blocking(s, static_cast<redis_command_id>(info->id), cmd);
    }
    if (const auto* info = find_redis_command(upper); info != nullptr) {
        switch (static_cast<redis_command_id>(info->id)) {
            case redis_command_id::eval:
            case redis_command_id::evalsha:
            case redis_command_id::eval_ro:
            case redis_command_id::evalsha_ro:
                return handle_eval(s, static_cast<redis_command_id>(info->id), cmd);
            case redis_command_id::fcall:
            case redis_command_id::fcall_ro:
                return handle_fcall(s, static_cast<redis_command_id>(info->id), cmd);
            case redis_command_id::function:
                return handle_function(s, cmd);
            case redis_command_id::script:
                return handle_script(s, cmd);
            default:
                break;
        }
    }
    if (const auto* info = find_redis_command(upper);
        info != nullptr && info->group == "sortedset" &&
        info->status == redis_command_status::shipped) {
        const auto argc = static_cast<std::ptrdiff_t>(cmd._argv.size());
        if ((info->arity > 0 && argc != info->arity) || (info->arity < 0 && argc < -info->arity) ||
            ((upper == "ZRANK" || upper == "ZREVRANK") && argc > 4) ||
            ((upper == "ZPOPMIN" || upper == "ZPOPMAX") && argc > 3)) {
            return *arity(std::numeric_limits<std::size_t>::max(), 0);
        }
        return handle_zset(s, *info, cmd);
    }
    if (const auto* info = find_redis_command(upper);
        info != nullptr && info->group == "json" && _config._json &&
        info->status == redis_command_status::shipped) {
        return handle_json(s, *info, cmd);
    }
    if (const auto* info = find_redis_command(upper);
        info != nullptr && redis_probabilistic_group(info->group) && _config._probabilistic &&
        info->status == redis_command_status::shipped) {
        return handle_probabilistic(s, *info, cmd);
    }
    if (const auto* info = find_redis_command(upper);
        info != nullptr && info->group == "stream" &&
        info->status == redis_command_status::shipped) {
        const auto argc = static_cast<std::ptrdiff_t>(cmd._argv.size());
        if ((info->arity > 0 && argc != info->arity) || (info->arity < 0 && argc < -info->arity)) {
            return *arity(std::numeric_limits<std::size_t>::max(), 0);
        }
        if (info->id == static_cast<std::uint16_t>(redis_command_id::xread)) {
            return handle_xread(s, cmd);
        }
        if (redis_stream_group_detail::is_group_write(static_cast<redis_command_id>(info->id))) {
            return handle_stream_group(s, *info, cmd);
        }
        return handle_stream(s, *info, cmd);
    }
    if (const auto* info = find_redis_command(upper);
        info != nullptr && info->group == "geo" && info->status == redis_command_status::shipped) {
        const auto argc = static_cast<std::ptrdiff_t>(cmd._argv.size());
        if ((info->arity > 0 && argc != info->arity) || (info->arity < 0 && argc < -info->arity)) {
            return *arity(std::numeric_limits<std::size_t>::max(), 0);
        }
        return handle_geo(s, *info, cmd);
    }
    if (const auto* info = find_redis_command(upper);
        info != nullptr && info->group == "bitmap" &&
        info->status == redis_command_status::shipped) {
        const auto argc = static_cast<std::ptrdiff_t>(cmd._argv.size());
        if ((info->arity > 0 && argc != info->arity) || (info->arity < 0 && argc < -info->arity)) {
            return *arity(std::numeric_limits<std::size_t>::max(), 0);
        }
        return handle_bitmap(s, *info, cmd);
    }
    if (const auto* info = find_redis_command(upper);
        info != nullptr && info->group == "hyperloglog" &&
        info->status == redis_command_status::shipped) {
        const auto argc = static_cast<std::ptrdiff_t>(cmd._argv.size());
        if ((info->arity > 0 && argc != info->arity) || (info->arity < 0 && argc < -info->arity)) {
            return *arity(std::numeric_limits<std::size_t>::max(), 0);
        }
        return handle_hll(s, *info, cmd);
    }
    if (const auto* info = find_redis_command(upper);
        info != nullptr &&
        (info->group == "hash" || info->group == "set" || info->group == "list") &&
        info->status == redis_command_status::shipped) {
        const auto argc = static_cast<std::ptrdiff_t>(cmd._argv.size());
        const bool pairs = upper == "HSET" || upper == "HMSET";
        if ((info->arity > 0 && argc != info->arity) || (info->arity < 0 && argc < -info->arity) ||
            (pairs && argc % 2 != 0) || (upper == "HRANDFIELD" && argc > 4) ||
            ((upper == "SPOP" || upper == "SRANDMEMBER" || upper == "LPOP" || upper == "RPOP") &&
             argc > 3)) {
            return *arity(std::numeric_limits<std::size_t>::max(), 0);
        }
        return handle_collection(s, *info, cmd);
    }
    if (upper == "INFO") {
        if (auto e = authorize(s, upper, {})) {
            return *e;
        }
        return handle_info(s, cmd);
    }
    if (upper == "SLOWLOG") {
        if (auto e = arity(2, 3)) {
            return *e;
        }
        if (auto e = authorize(s, "SLOWLOG|" + resp_to_upper(cmd._argv[1]), {})) {
            return *e;
        }
        return handle_slowlog(s, cmd);
    }
    if (upper == "DBSIZE") {
        if (auto e = authorize(s, upper, {})) {
            return *e;
        }
        return handle_dbsize(s);
    }
    if (upper == "COMMAND") {
        return handle_command(s, cmd);
    }
    if (upper == "KYTHIRA.ADVISE") {
        return handle_advise(s, cmd);
    }
    if (upper == "KYTHIRA.INSTALL") {
        // An exec record id a transaction's commit applies
        // (redis_install_exec.hpp), never a command anyone sends.
        audit(s, "KYTHIRA.INSTALL", "record-only command from a client");
        return s._writer.error("NOPERM KYTHIRA.INSTALL is internal to the gateways");
    }
    if (upper == "KYTHIRA.LOAD") {
        // The migration key writer's batch record (redis_load_exec.hpp).
        audit(s, "KYTHIRA.LOAD", "record-only command from a client");
        return s._writer.error("NOPERM KYTHIRA.LOAD is internal to the gateways");
    }
    // The migration tooling's commands, where the build has it
    // (`CONFIG_REDIS_MIGRATION`, redis-migration-tooling Requirement 16.1).
    // `ROLE` and `WAIT` are the server surface and stay.
    if (!_config._migration &&
        (upper == "KYTHIRA.MIGRATE" || upper == "KYTHIRA.RDB" || upper == "REPLICAOF" ||
         upper == "SLAVEOF" || upper == "SYNC" || upper == "PSYNC" || upper == "REPLCONF")) {
        return unknown_command(s, cmd);
    }
    if (upper == "KYTHIRA.MIGRATE") {
        return handle_migration_job(s, cmd);
    }
    if (upper == "KYTHIRA.RDB") {
        return handle_rdb(s, cmd);
    }
    if (upper == "KYTHIRA.CLUSTER") {
        return handle_kythira_cluster(s, cmd);
    }
    if (upper == "REPLICAOF" || upper == "SLAVEOF") {
        return handle_replicaof(s, cmd);
    }
    if (upper == "ROLE") {
        return handle_role(s, cmd);
    }
    if (upper == "SYNC" || upper == "PSYNC") {
        return handle_psync(s, cmd);
    }
    if (upper == "REPLCONF") {
        return handle_replconf(s, cmd);
    }
    if (upper == "WAIT") {
        return handle_wait(s, cmd);
    }
    if (upper == "KYTHIRA.FORMAT") {
        return handle_format(s, cmd);
    }
    if (upper == "KYTHIRA.CATALOG") {
        return handle_catalog(s, cmd);
    }
    if (upper == "KYTHIRA.KEYSPACE") {
        return handle_keyspace(s, cmd);
    }
    if (upper == "CONFIG") {
        return handle_config(s, cmd);
    }
    if (upper == "ACL") {
        return handle_acl(s, cmd);
    }
    if (upper == "KYTHIRA.EXEC") {
        return handle_internal_exec(s, cmd);
    }

    return unknown_command(s, cmd);
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_get(session& s, const resp_command& cmd)
    -> std::string {
    const auto& key = cmd._argv[1];
    if (auto e = authorize(s, "GET", {key})) {
        return *e;
    }
    auto r = read_local(s, key);
    if (!r._error.empty()) {
        if (r._forward_to) {
            if (auto reply = forward(s, cmd, *r._forward_to)) {
                return *reply;
            }
        }
        return r._error;
    }
    if (!r._entry || is_expired(*r._entry)) {
        ++_stats._misses;
        emit("redis.misses", "GET");
        return s._writer.null();
    }
    if (auto typed = redis_collection_read(r._entry.get(), redis_command_id::get, {}, now_ms())) {
        return render_redis_reply(*typed, s._writer.version());
    }
    auto bytes = value_access::read(r._context, *r._entry);
    if (!bytes) {
        // A chunk vanished or failed its hash after the lookup.
        ++_stats._misses;
        emit("redis.misses", "GET");
        return s._writer.null();
    }
    ++_stats._hits;
    emit("redis.hits", "GET");
    if (auto desc = data().route(key)) {
        touch_lru(desc->group_id(), key);
    }
    return s._writer.bulk(bytes->view());
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_exists(session& s, const resp_command& cmd)
    -> std::string {
    const auto& key = cmd._argv[1];
    if (auto e = authorize(s, "EXISTS", {key})) {
        return *e;
    }
    auto r = read_local(s, key);
    if (!r._error.empty()) {
        if (r._forward_to) {
            if (auto reply = forward(s, cmd, *r._forward_to)) {
                return *reply;
            }
        }
        return r._error;
    }
    bool present = r._entry && !is_expired(*r._entry);
    emit(present ? "redis.hits" : "redis.misses", "EXISTS");
    return s._writer.integer(present ? 1 : 0);
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_strlen(session& s, const resp_command& cmd)
    -> std::string {
    const auto& key = cmd._argv[1];
    if (auto e = authorize(s, "STRLEN", {key})) {
        return *e;
    }
    auto r = read_local(s, key);
    if (!r._error.empty()) {
        if (r._forward_to) {
            if (auto reply = forward(s, cmd, *r._forward_to)) {
                return *reply;
            }
        }
        return r._error;
    }
    bool present = r._entry && !is_expired(*r._entry);
    if (auto typed =
            redis_collection_read(r._entry.get(), redis_command_id::strlen, {}, now_ms())) {
        return render_redis_reply(*typed, s._writer.version());
    }
    return s._writer.integer(present ? static_cast<std::int64_t>(value_access::size(*r._entry))
                                     : 0);
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_getrange(session& s, const resp_command& cmd,
                                                             bool authorized) -> std::string {
    const auto& key = cmd._argv[1];
    if (!authorized) {
        if (auto e = authorize(s, "GETRANGE", {key})) {
            return *e;
        }
    }
    std::int64_t start = 0;
    std::int64_t end = 0;
    try {
        std::size_t used = 0;
        start = std::stoll(cmd._argv[2], &used);
        if (used != cmd._argv[2].size()) {
            throw std::invalid_argument("start");
        }
        end = std::stoll(cmd._argv[3], &used);
        if (used != cmd._argv[3].size()) {
            throw std::invalid_argument("end");
        }
    } catch (const std::exception&) {
        return s._writer.error("ERR value is not an integer or out of range");
    }
    auto r = read_local(s, key);
    if (!r._error.empty()) {
        if (r._forward_to) {
            if (auto reply = forward(s, cmd, *r._forward_to)) {
                return *reply;
            }
        }
        return r._error;
    }
    if (!r._entry || is_expired(*r._entry)) {
        return s._writer.bulk("");
    }
    if (auto typed =
            redis_collection_read(r._entry.get(), redis_command_id::getrange,
                                  std::span<const std::string>(cmd._argv).subspan(2), now_ms())) {
        return render_redis_reply(*typed, s._writer.version());
    }
    // Redis 7 (getrangeCommand): negative indexes count from the end, both
    // ends are inclusive, and out-of-range bounds clamp to the string
    // rather than error, so `0 -100` on a short string is its first byte.
    if (start < 0 && end < 0 && start > end) {
        return s._writer.bulk("");
    }
    const auto len = static_cast<std::int64_t>(value_access::size(*r._entry));
    if (start < 0) {
        start = std::max<std::int64_t>(0, len + start);
    }
    if (end < 0) {
        end = std::max<std::int64_t>(0, len + end);
    }
    if (end >= len) {
        end = len - 1;
    }
    if (len == 0 || start > end || start >= len) {
        return s._writer.bulk("");
    }
    auto bytes = value_access::read(r._context, *r._entry);
    if (!bytes) {
        return s._writer.bulk("");
    }
    auto span = bytes->view().subspan(static_cast<std::size_t>(start),
                                      static_cast<std::size_t>(end - start + 1));
    return s._writer.bulk(span);
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_ttl(session& s, const resp_command& cmd)
    -> std::string {
    const auto& key = cmd._argv[1];
    if (auto e = authorize(s, "TTL", {key})) {
        return *e;
    }
    auto r = read_local(s, key);
    if (!r._error.empty()) {
        if (r._forward_to) {
            if (auto reply = forward(s, cmd, *r._forward_to)) {
                return *reply;
            }
        }
        return r._error;
    }
    if (!r._entry || is_expired(*r._entry)) {
        return s._writer.integer(-2);
    }
    if (r._entry->_expire_at_ms == 0) {
        return s._writer.integer(-1);
    }
    auto remaining_ms = r._entry->_expire_at_ms - now_ms();
    return s._writer.integer(static_cast<std::int64_t>((remaining_ms + 999) / 1000));
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_set(session& s, const resp_command& cmd,
                                                        bool with_expiry) -> std::string {
    const auto& key = cmd._argv[1];
    const auto& value = cmd._argv.back();
    const char* name = with_expiry ? "SETEX" : "SET";
    if (auto e = authorize(s, name, {key})) {
        return *e;
    }
    std::int64_t seconds = 0;
    if (with_expiry) {
        try {
            std::size_t used = 0;
            seconds = std::stoll(cmd._argv[2], &used);
            if (used != cmd._argv[2].size()) {
                throw std::invalid_argument("seconds");
            }
        } catch (const std::exception&) {
            return s._writer.error("ERR value is not an integer or out of range");
        }
        if (seconds <= 0) {
            return s._writer.error("ERR invalid expire time in 'setex' command");
        }
    }
    if (value.size() > _config._max_value_bytes) {
        ++_stats._oversize_rejections;
        emit("redis.oversize_rejections", name);
        return s._writer.error("ERR value exceeds the configured maximum of " +
                               std::to_string(_config._max_value_bytes) + " bytes");
    }

    std::string error;
    std::optional<node_id_type> forward_to;
    // No replica here (a front end without data, task 16): the checks below
    // read the data node's leader, and the entry goes over KYTHIRA.DATA.
    const bool remote = data().remote_for(key);
    group_node_type* node = nullptr;
    if (!remote) {
        node = locate(key, error, forward_to);
        if (node != nullptr && !node->is_leader()) {
            forward_to = node->known_leader();
            error = s._writer.error("ERR shard has no reachable leader, retry");
            node = nullptr;
        }
        if (node == nullptr) {
            if (forward_to) {
                if (auto reply = forward(s, cmd, *forward_to)) {
                    return *reply;
                }
            }
            return error;
        }

        // The space hooks belong to the disk-backed store, which a front end
        // without data cannot run.
        if (auto refused = space_refusal(key)) {
            ++_stats._space_refusals;
            emit("redis.space_refusals", name);
            return s._writer.error("ERR " + *refused + ", retry later");
        }
    }

    if (_config._immutable_values && !redis_acl::key_is_mutable(*s._identity, key)) {
        // sccache keys are content hashes, so a rewrite is either the same
        // bytes (sccache rewriting its `.sccache_check` probe) or a bug
        // somewhere. The first is a free no-op; the second is refused.
        // Checked against a caught-up leader's state only; see read_local().
        std::optional<entry_handle> looked_up;
        if (remote) {
            auto outcome = data().read_remote(key, redis_data_wire::read_mode::leader,
                                              _config._command_timeout);
            if (outcome._status != redis_data_status::ok) {
                return data_error(outcome._status);
            }
            looked_up = std::move(outcome._entry);
        } else {
            looked_up = node->with_leader_state_machine(
                [&key](auto& sm) { return redis_gateway_detail::kv_of(sm).lookup(key); });
        }
        if (!looked_up) {
            return s._writer.error("ERR shard has no reachable leader, retry");
        }
        const auto& existing = *looked_up;
        if (existing && !is_expired(*existing)) {
            if (value_access::equals(*existing, std::as_bytes(std::span(value)))) {
                return s._writer.simple_string("OK");
            }
            ++_stats._value_conflicts;
            emit("redis.value_conflicts", name);
            return s._writer.error("ERR value conflict for an existing key");
        }
    }

    redis_kv_set_command set;
    set._key = key;
    set._value.resize(value.size());
    if (!value.empty()) {
        std::memcpy(set._value.data(), value.data(), value.size());
    }
    // The deadline is resolved here, on the leader, so the log entry carries
    // an absolute time and every replica agrees on it (Requirement 6.1).
    set._expire_at_ms = with_expiry ? now_ms() + static_cast<std::uint64_t>(seconds) * 1000u : 0;
    auto encoded = encode_redis_kv_command(set);
    if (!submit(s, key, encoded, error, forward_to)) {
        if (forward_to) {
            if (auto reply = forward(s, cmd, *forward_to)) {
                return *reply;
            }
        }
        return error;
    }
    ++_stats._writes;
    emit("redis.writes", name);
    emit("redis.bytes_written", name, static_cast<std::int64_t>(value.size()));
    if (auto desc = data().route(key)) {
        touch_lru(desc->group_id(), key);
    }
    return s._writer.simple_string("OK");
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_del(session& s, const resp_command& cmd)
    -> std::string {
    const auto& key = cmd._argv[1];
    if (auto e = authorize(s, resp_to_upper(cmd._argv[0]), {key})) {  // DEL or UNLINK
        return *e;
    }
    std::string error;
    std::optional<node_id_type> forward_to;
    std::optional<entry_handle> looked_up;
    if (data().remote_for(key)) {
        // From the leader on the data node, which has caught up, as below.
        auto outcome =
            data().read_remote(key, redis_data_wire::read_mode::leader, _config._command_timeout);
        if (outcome._status != redis_data_status::ok) {
            return data_error(outcome._status);
        }
        looked_up = std::move(outcome._entry);
    } else {
        auto* node = locate(key, error, forward_to);
        if (node != nullptr && !node->is_leader()) {
            forward_to = node->known_leader();
            error = s._writer.error("ERR shard has no reachable leader, retry");
            node = nullptr;
        }
        if (node == nullptr) {
            if (forward_to) {
                if (auto reply = forward(s, cmd, *forward_to)) {
                    return *reply;
                }
            }
            return error;
        }
        // On a leader that has not caught up, "no such key" could be a key an
        // earlier leader acknowledged, and answering 0 would skip the delete.
        looked_up = node->with_leader_state_machine(
            [&key](auto& sm) { return redis_gateway_detail::kv_of(sm).lookup(key); });
    }
    if (!looked_up) {
        return s._writer.error("ERR shard has no reachable leader, retry");
    }
    const auto& existing = *looked_up;
    if (!existing) {
        return s._writer.integer(0);
    }
    bool live = !is_expired(*existing);
    auto encoded = encode_redis_kv_command(redis_kv_del_command{key});
    if (!submit(s, key, encoded, error, forward_to)) {
        if (forward_to) {
            if (auto reply = forward(s, cmd, *forward_to)) {
                return *reply;
            }
        }
        return error;
    }
    ++_stats._deletes;
    emit("redis.deletes", "DEL");
    if (auto desc = data().route(key)) {
        forget_lru(desc->group_id(), key);
    }
    return s._writer.integer(live ? 1 : 0);
}

/// `DBSIZE`, exact (task 13, Requirement 8.5): each group's key count, read
/// from the group at the connection's consistency, walking the groups in
/// key order so a split or merge never counts a range twice. As in Redis,
/// keys past their deadline but not yet swept count.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_dbsize(session& s) -> std::string {
    std::uint64_t keys = 0;
    const redis_scan_filter all;
    // Mid-migration both keyspaces count (task 33); a key moving between
    // the two reads may count twice or not at all.
    for (const auto ks : walked_keyspaces()) {
        std::string from;
        for (;;) {
            std::string error;
            auto page = fetch_page(s, from, std::nullopt, 0, 0, all, error, ks);
            if (!page) {
                return error;
            }
            keys += page->_approximate_keys;
            if (!page->_range_end || *page->_range_end <= from) {
                break;
            }
            from = *page->_range_end;
        }
    }
    return s._writer.integer(static_cast<std::int64_t>(keys));
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_info(session& s, const resp_command& cmd)
    -> std::string {
    // INFO is the node's, whichever database the connection is in (task
    // 44); `Keyspace` reads each database's key space itself.
    const redis_gateway_detail::database_scope node_wide(nullptr, nullptr, 0);
    std::size_t keys = 0;
    std::size_t expiring = 0;
    std::size_t bytes = 0;
    std::size_t shards = 0;
    std::size_t led = 0;
    for (const auto& g : data().local_groups()) {
        if (auto* node = data().local_replica(g)) {
            ++shards;
            if (node->is_leader()) {
                ++led;
            }
            auto [k, e, b] = node->with_state_machine([](auto& sm) {
                return std::tuple{redis_gateway_detail::kv_of(sm).approximate_key_count(),
                                  redis_gateway_detail::kv_of(sm).expiring_key_count(),
                                  redis_gateway_detail::kv_of(sm).approximate_size_bytes()};
            });
            keys += k;
            expiring += e;
            bytes += b;
        }
    }
    auto uptime = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::steady_clock::now() - _started_at);
    // The sections asked for (Redis 7 takes several); none is `default`.
    std::set<std::string> want;
    for (std::size_t i = 1; i < cmd._argv.size(); ++i) {
        std::string lower = cmd._argv[i];
        for (auto& c : lower) {
            c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        }
        want.insert(lower);
    }
    if (want.empty()) {
        want.insert("default");
    }
    const bool all = want.contains("all") || want.contains("everything");
    const bool by_default = all || want.contains("default");
    const auto wanted = [&](std::string_view name, bool in_default) {
        return (in_default && by_default) || all || want.contains(std::string(name));
    };
    std::ostringstream out;
    const auto section = [&](std::string_view title) {
        if (out.tellp() > 0) {
            out << "\r\n";
        }
        out << "# " << title << "\r\n";
    };
    if (wanted("server", true)) {
        section("Server");
        out << "redis_version:" << _config._redis_compat_version << "\r\n"
            << "server_name:kythira\r\n"
            << "kythira_version:" << _config._kythira_version << "\r\n"
            << "kythira_gateway:1\r\n"
            << "kythira_format_level:" << reported_format_level() << "\r\n"
            << "redis_mode:" << server_mode()
            << "\r\n"
            // Client test suites and tools read these two unconditionally
            // (redis-py's conftest indexes both), so they are always here.
            << "arch_bits:" << (sizeof(void*) * 8) << "\r\n"
            << "uptime_in_seconds:" << uptime.count() << "\r\n"
            << "kythira_roles:" << _config._layer_roles.to_string() << "\r\n"
            << "kythira_membership:" << membership_mode_name() << "\r\n"
            << "kythira_member_drain:" << layers::to_string(_member_drain.load()) << "\r\n"
            << "kythira_front_end_index:" << _config._front_end_index << "\r\n"
            << "kythira_front_end_calls_served:" << _stats._front_end_calls_served.load() << "\r\n";
        // Task 45: the rest of Redis's Server fields that have a value
        // here; fill_info adds the others.
        if (struct utsname u{}; ::uname(&u) == 0) {
            out << "os:" << u.sysname << " " << u.release << " " << u.machine << "\r\n";
        }
        const auto now_us = std::chrono::duration_cast<std::chrono::microseconds>(
                                std::chrono::system_clock::now().time_since_epoch())
                                .count();
        out << "process_id:" << ::getpid() << "\r\n"
            << "tcp_port:" << _config._listen.substr(_config._listen.rfind(':') + 1) << "\r\n"
            << "server_time_usec:" << now_us << "\r\n"
            << "uptime_in_days:" << uptime.count() / 86400 << "\r\n"
            << "lru_clock:" << ((now_us / 1000000) & ((1U << 24U) - 1U)) << "\r\n";
#if defined(__VERSION__) && defined(__GNUC__) && !defined(__clang__)
        out << "gcc_version:" << __GNUC__ << "." << __GNUC_MINOR__ << "." << __GNUC_PATCHLEVEL__
            << "\r\n";
#endif
        std::error_code ec;
        out << "executable:" << std::filesystem::read_symlink("/proc/self/exe", ec).string()
            << "\r\n";
        const auto colon = _config._listen.rfind(':');
        out << "listener0:name=tcp,bind=" << _config._listen.substr(0, colon)
            << ",port=" << _config._listen.substr(colon + 1) << "\r\n";
    }
    if (wanted("clients", true)) {
        section("Clients");
        out << "connected_clients:" << _stats._connections_current.load() << "\r\n"
            << "maxclients:" << _live._max_clients.load() << "\r\n"
            << "rejected_connections:" << _stats._connections_rejected.load() << "\r\n"
            << "blocked_clients:" << _stats._blocked_clients.load() << "\r\n"
            << "tracking_clients:" << _stats._tracking_clients.load() << "\r\n";
    }
    if (wanted("memory", true)) {
        section("Memory");
        const auto alloc = redis_gateway_detail::allocator_now();
        const auto used = std::max<std::uint64_t>(alloc._allocated, bytes);
        const auto peak = std::max(used, _memory_peak.load(std::memory_order_relaxed));
        _memory_peak.store(peak, std::memory_order_relaxed);
        const auto pages = ::sysconf(_SC_PHYS_PAGES);
        const auto page = ::sysconf(_SC_PAGESIZE);
        out << "used_memory:" << used << "\r\n"
            << "used_memory_rss:" << alloc._resident << "\r\n"
            << "used_memory_peak:" << peak << "\r\n"
            << "allocator_allocated:" << alloc._allocated << "\r\n"
            << "allocator_active:" << alloc._active << "\r\n"
            << "allocator_resident:" << alloc._resident << "\r\n"
            << "total_system_memory:"
            << (pages > 0 && page > 0
                    ? static_cast<std::uint64_t>(pages) * static_cast<std::uint64_t>(page)
                    : 0)
            << "\r\n";
        out << "used_memory_dataset:" << bytes << "\r\n";
        // bytesToHuman, for the budget (task 47).
        const auto maxmemory = _live._maxmemory.load();
        const auto human = [](std::uint64_t n) {
            constexpr std::array units{'K', 'M', 'G', 'T', 'P'};
            if (n < 1024) {
                return std::to_string(n) + "B";
            }
            auto d = static_cast<double>(n) / 1024.0;
            std::size_t u = 0;
            while (d >= 1024.0 && u + 1 < units.size()) {
                d /= 1024.0;
                ++u;
            }
            std::array<char, 32> buf{};
            std::snprintf(buf.data(), buf.size(), "%.2f%c", d, units[u]);
            return std::string(buf.data());
        };
        out << "maxmemory:" << maxmemory << "\r\n"
            << "maxmemory_human:" << human(maxmemory) << "\r\n"
            << "maxmemory_policy:" << redis_memory::name(_live._maxmemory_policy.load()) << "\r\n";
        std::lock_guard lock(_scripts_mu);
        out << "number_of_cached_scripts:" << _scripts.size() << "\r\n"
            << "used_memory_scripts_eval:" << _scripts_bytes << "\r\n";
    }
    if (wanted("persistence", true)) {
        // Durability is the Raft log (D21): a save is a snapshot of the
        // groups, a rewrite their compaction (task 48), and the times are
        // this node's replicas'.
        section("Persistence");
        std::lock_guard lock(_persist_mu);
        const auto local = local_last_snapshot_ms();
        const auto last = local ? *local / 1000
                                : std::chrono::duration_cast<std::chrono::seconds>(
                                      _started_at_wall.time_since_epoch())
                                      .count();
        const auto ok = [](bool b) { return b ? "ok" : "err"; };
        out << "loading:0\r\n"
            << "rdb_bgsave_in_progress:" << (_persist_running == persist_job::rdb ? 1 : 0) << "\r\n"
            << "rdb_last_save_time:" << last << "\r\n"
            << "rdb_last_bgsave_status:" << ok(_rdb_last_ok) << "\r\n"
            << "rdb_saves:" << _rdb_saves << "\r\n"
            << "aof_enabled:0\r\n"
            << "aof_rewrite_in_progress:" << (_persist_running == persist_job::aof ? 1 : 0)
            << "\r\n"
            << "aof_rewrite_scheduled:" << (_aof_scheduled ? 1 : 0) << "\r\n"
            << "aof_last_bgrewrite_status:" << ok(_aof_last_ok) << "\r\n"
            << "aof_rewrites:" << _aof_rewrites << "\r\n";
    }
    if (wanted("stats", true)) {
        section("Stats");
        out << "total_commands_processed:" << _stats._commands.load() << "\r\n"
            << "total_connections_received:" << _stats._connections_accepted.load() << "\r\n"
            << "total_net_input_bytes:" << _stats._bytes_in.load() << "\r\n"
            << "total_net_output_bytes:" << _stats._bytes_out.load() << "\r\n"
            << "keyspace_hits:" << _stats._hits.load() << "\r\n"
            << "keyspace_misses:" << _stats._misses.load() << "\r\n"
            << "evicted_keys:" << _stats._evictions.load() << "\r\n"
            << "expired_keys:" << _stats._expirations.load() << "\r\n"
            << "tracking_total_keys:" << _stats._tracking_keys.load() << "\r\n"
            << "tracking_total_items:" << _stats._tracking_items.load() << "\r\n"
            << "tracking_total_prefixes:" << _stats._tracking_prefixes.load() << "\r\n"
            << "kythira_writes:" << _stats._writes.load() << "\r\n"
            << "kythira_deletes:" << _stats._deletes.load() << "\r\n"
            << "kythira_value_conflicts:" << _stats._value_conflicts.load() << "\r\n"
            << "kythira_oversize_rejections:" << _stats._oversize_rejections.load() << "\r\n"
            << "kythira_auth_failures:" << _stats._auth_failures.load() << "\r\n"
            << "kythira_auth_busy:" << _stats._auth_busy.load() << "\r\n"
            << "kythira_authz_denials:" << _stats._authz_denials.load() << "\r\n"
            << "kythira_forwards:" << _stats._forwards.load() << "\r\n"
            << "kythira_forward_failures:" << _stats._forward_failures.load() << "\r\n"
            << "kythira_shed:" << _stats._shed.load() << "\r\n"
            << "kythira_output_stalls:" << _stats._output_stalls.load() << "\r\n"
            << "kythira_blocked_total:" << _stats._blocked_total.load() << "\r\n"
            << "kythira_block_timeouts:" << _stats._block_timeouts.load() << "\r\n"
            << "kythira_block_wakes_sent:" << _stats._block_wakes_sent.load() << "\r\n"
            << "kythira_block_wakes_received:" << _stats._block_wakes_received.load() << "\r\n"
            << "kythira_scripts_logged:" << _stats._scripts_logged.load() << "\r\n"
            << "kythira_scripts_local:" << _stats._scripts_local.load() << "\r\n"
            << "kythira_script_cache_misses:" << _stats._script_cache_misses.load() << "\r\n"
            << "kythira_scripts_cross_shard:" << _stats._scripts_cross_shard.load() << "\r\n"
            << "kythira_script_retries:" << _stats._script_retries.load() << "\r\n"
            << "kythira_scripts_killed:" << _stats._scripts_killed.load() << "\r\n"
            << "kythira_functions_called:" << _stats._functions_called.load() << "\r\n"
            << "pubsub_channels:" << _pubsub.channel_count() << "\r\n"
            << "pubsub_patterns:" << _pubsub.numpat() << "\r\n"
            << "kythira_pubsub_published:" << _stats._pubsub_published.load() << "\r\n"
            << "kythira_pubsub_forwarded:" << _stats._pubsub_forwarded.load() << "\r\n"
            << "kythira_pubsub_received:" << _stats._pubsub_received.load() << "\r\n"
            << "kythira_pubsub_forward_failures:" << _stats._pubsub_forward_failures.load()
            << "\r\n"
            << "kythira_pubsub_forward_retries:" << _stats._pubsub_forward_retries.load() << "\r\n"
            << "kythira_pubsub_dropped:" << (_pubsub_outbox ? _pubsub_outbox->dropped() : 0)
            << "\r\n"
            << "kythira_pubsub_slow_disconnects:" << _stats._pubsub_slow_disconnects.load()
            << "\r\n"
            << "kythira_pubsub_revoked:" << _stats._pubsub_revoked.load() << "\r\n"
            << "kythira_notify_events:" << _stats._notify_events.load() << "\r\n";
        if (_cache_hooks._advisory || _cache_hooks._write_refusal) {
            out << "kythira_space_refusals:" << _stats._space_refusals.load() << "\r\n"
                << "kythira_advisories_sent:" << _stats._advisories_sent.load() << "\r\n"
                << "kythira_advisory_failures:" << _stats._advisory_failures.load() << "\r\n"
                << "kythira_advisories_received:" << _stats._advisories_received.load() << "\r\n"
                << "kythira_touches_dropped:" << _stats._touches_dropped.load() << "\r\n";
        }
    }
    if (wanted("replication", true)) {
        section("Replication");
        std::optional<redis_replica_status> replica;
        {
            std::lock_guard lock(_replica_mutex);
            replica = _replica;
        }
        if (replica) {
            out << redis_replica_info(*replica, now_ms());
        } else {
            // External replicas of this gateway (task 6, Requirement 6.6).
            std::string replid;
            std::int64_t offset = 0;
            {
                std::lock_guard lock(_feed_mutex);
                for (const auto& r : _feed_replicas) {
                    if (r->_offset.load() >= offset) {
                        offset = r->_offset.load();
                        replid = r->_replid;
                    }
                }
            }
            out << redis_primary_info(feed_replica_views(), replid, offset,
                                      _config._repl_backlog_bytes);
        }
    }
    if (wanted("cpu", true)) {
        section("CPU");
        const auto secs = [](const timeval& t) {
            std::array<char, 32> b{};
            std::snprintf(b.data(), b.size(), "%ld.%06ld", static_cast<long>(t.tv_sec),
                          static_cast<long>(t.tv_usec));
            return std::string(b.data());
        };
        rusage self{};
        rusage children{};
        ::getrusage(RUSAGE_SELF, &self);
        ::getrusage(RUSAGE_CHILDREN, &children);
        out << "used_cpu_sys:" << secs(self.ru_stime) << "\r\n"
            << "used_cpu_user:" << secs(self.ru_utime) << "\r\n"
            << "used_cpu_sys_children:" << secs(children.ru_stime) << "\r\n"
            << "used_cpu_user_children:" << secs(children.ru_utime) << "\r\n";
    }
    if (wanted("modules", true)) {
        section("Modules");
        // The built-in types (Requirement 48) answer as Redis 8.0.6 lists
        // its bundled modules, so a client that probes for one (redis-py's
        // module tests) finds it. No module is loaded.
        if (_config._json && !k_string_only_store) {
            out << "module:name=ReJSON,ver=80001,api=1,filters=0,usedby=[],using=[],"
                   "options=[handle-io-errors]\r\n";
        }
    }
    if (wanted("commandstats", false)) {
        section("Commandstats");
        out << commandstats_text();
    }
    if (wanted("errorstats", true)) {
        section("Errorstats");
        out << errorstats_text();
    }
    if (wanted("latencystats", false)) {
        section("Latencystats");
        out << latencystats_text();
    }
    if (wanted("cluster", true)) {
        // Cluster clients read this before CLUSTER SLOTS (task 32).
        section("Cluster");
        // A member running here makes this gateway a cluster node (task 13c).
        out << "cluster_enabled:"
            << (_config._cluster_compat_mode || cluster_member_view() != nullptr ? 1 : 0) << "\r\n";
    }
    if (wanted("keyspace", true)) {
        // The whole keyspace, each group read once in key order, as DBSIZE
        // reads it; this node's own replicas follow. INFO is what health
        // checks and operators read, so a group it cannot page (no leader,
        // or a peer from before KYTHIRA.DATA PAGE during a rolling upgrade)
        // must not turn the whole answer into an error: db0 then counts
        // this node's replicas, as INFO did before, and
        // kythira_keyspace_scope says which count it is.
        std::uint64_t all_keys = 0;
        std::uint64_t all_expiring = 0;
        bool whole = true;
        const redis_scan_filter none;
        for (const auto ks : walked_keyspaces()) {
            std::string from;
            while (whole) {
                std::string error;
                auto page = fetch_page(s, from, std::nullopt, 0, 0, none, error, ks);
                if (!page) {
                    whole = false;
                    break;
                }
                all_keys += page->_approximate_keys;
                all_expiring += page->_expiring_keys;
                if (!page->_range_end || *page->_range_end <= from) {
                    break;
                }
                from = *page->_range_end;
            }
        }
        if (!whole) {
            all_keys = keys;
            all_expiring = expiring;
        }
        section("Keyspace");
        // Database 0's line always, as before; each other database's
        // (task 44) when it holds keys, as Redis prints them.
        std::vector<std::pair<std::uint32_t, std::pair<std::uint64_t, std::uint64_t>>> others;
        for (std::uint32_t db = 0; db < redis_databases::k_max_databases; ++db) {
            const auto space = database_space(db);
            auto* d = space == 0 ? nullptr : space_data(space);
            if (d == nullptr) {
                continue;
            }
            const redis_gateway_detail::database_scope in_space(this, d, space);
            std::uint64_t k = 0;
            std::uint64_t e = 0;
            std::string from;
            for (;;) {
                std::string error;
                auto page =
                    fetch_page(s, from, std::nullopt, 0, 0, none, error, redis_keyspace::ordered);
                if (!page) {
                    break;
                }
                k += page->_approximate_keys;
                e += page->_expiring_keys;
                if (!page->_range_end || *page->_range_end <= from) {
                    break;
                }
                from = *page->_range_end;
            }
            others.emplace_back(db, std::pair{k, e});
        }
        std::uint32_t db0 = 0;
        for (std::uint32_t db = 0; db < redis_databases::k_max_databases; ++db) {
            if (database_space(db) == 0) {
                db0 = db;
                break;
            }
        }
        others.emplace_back(db0, std::pair{all_keys, all_expiring});
        std::sort(others.begin(), others.end());
        for (const auto& [db, counts] : others) {
            if (counts.first == 0 && db != 0 && db != db0) {
                continue;
            }
            out << "db" << db << ":keys=" << counts.first << ",expires=" << counts.second
                << ",avg_ttl=0\r\n";
        }
        out << "kythira_keyspace_scope:" << (whole ? "cluster" : "local") << "\r\n"
            << "local_shards:" << shards << "\r\n"
            << "local_shards_led:" << led << "\r\n"
            << "local_keys:" << keys << "\r\n"
            << "local_expires:" << expiring << "\r\n";
    }
    if (_cache_hooks._info && by_default) {
        out << "\r\n" << _cache_hooks._info();
    }
    return s._writer.bulk(redis_info_fields::fill_info(out.str()));
}

/// `COMMAND`, `COMMAND COUNT|LIST|INFO [name...]|DOCS [name...]`, answered
/// from the command registry (redis-general-data-types Requirement 1.3):
/// exactly the commands this node accepts, which are the registry's shipped
/// ones less the transaction commands when transactions are off.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_command(session& s, const resp_command& cmd)
    -> std::string {
    if (auto e = authorize(s, "COMMAND", {})) {
        return *e;
    }
    const auto accepted = [this](const redis_command_info& c) {
        if (!serves(&c)) {
            return false;
        }
        const bool txn = c.name == "MULTI" || c.name == "EXEC" || c.name == "DISCARD" ||
                         c.name == "WATCH" || c.name == "UNWATCH" ||
                         c.name == "KYTHIRA.ISOLATION" || c.name == "KYTHIRA.TXN";
        return !txn || _config._transactions;
    };
    const auto lower = [](std::string_view n) {
        std::string out(n);
        for (auto& ch : out) {
            ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
        }
        return out;
    };
    const auto& w = s._writer;
    const auto info = [&](const redis_command_info& c) {
        static constexpr std::array<std::string_view, 14> flag_names = {
            "write",       "readonly",   "denyoom",      "admin",   "noscript",
            "loading",     "stale",      "skip_slowlog", "fast",    "no_auth",
            "movablekeys", "allow_busy", "no_multi",     "blocking"};
        // Redis lists a command's categories in its own category order
        // (the order of ACL CAT), not this registry's bit order.
        static constexpr std::array<std::string_view, 26> category_names = {
            "keyspace", "read",   "write",       "set",       "sortedset",  "list",        "hash",
            "string",   "bitmap", "hyperloglog", "geo",       "stream",     "pubsub",      "admin",
            "fast",     "slow",   "blocking",    "dangerous", "connection", "transaction", "bloom",
            "cuckoo",   "cms",    "topk",        "tdigest",   "json"};
        std::vector<std::string> flags;
        for (std::size_t i = 0; i < flag_names.size(); ++i) {
            if ((c.flags & (1U << i)) != 0U) {
                flags.push_back(w.simple_string(flag_names[i]));
            }
            // Redis prints a module command's `module` after `denyoom`.
            if (i == 2 && (c.flags & redis_command_flag::module) != 0U) {
                flags.push_back(w.simple_string("module"));
            }
        }
        const bool from_module = (c.flags & redis_command_flag::module) != 0U;
        // Redis flags every pub/sub command `pubsub`, exactly the commands
        // in the @pubsub category; redis-py's cluster client reads the flag
        // to route PUBLISH by its channel (without it, "Missing key").
        if ((c.acl_categories & redis_acl_category::pubsub) != 0U) {
            flags.push_back(w.simple_string("pubsub"));
        }
        std::vector<std::string> categories;
        for (const auto name : category_names) {
            if (const auto bit = parse_redis_acl_category(name);
                bit && (c.acl_categories & *bit) != 0U) {
                categories.push_back(w.simple_string("@" + std::string(name)));
            }
        }
        std::vector<std::string> key_specs;
        if (c.first_key > 0) {
            // One key specification from the legacy triple; its flags follow
            // the command's access (RO/ACCESS for reads, RW/UPDATE otherwise).
            // A module command's one specification is RW, access and
            // update, a read's too (RedisJSON's).
            const bool ro = (c.flags & redis_command_flag::readonly) != 0U;
            const auto last = c.last_key < 0 ? -1 : c.last_key - c.first_key;
            key_specs.push_back(w.map(
                {{"flags", from_module ? w.array({w.simple_string("RW"), w.simple_string("access"),
                                                  w.simple_string("update")})
                                       : w.array({w.simple_string(ro ? "RO" : "RW"),
                                                  w.simple_string(ro ? "ACCESS" : "UPDATE")})},
                 {"begin_search", w.map({{"type", w.bulk("index")},
                                         {"spec", w.map({{"index", w.integer(c.first_key)}})}})},
                 {"find_keys", w.map({{"type", w.bulk("range")},
                                      {"spec", w.map({{"lastkey", w.integer(last)},
                                                      {"keystep", w.integer(c.step)},
                                                      {"limit", w.integer(0)}})}})}}));
        }
        std::vector<std::string> tips;
        for (std::string_view rest = c.tips; !rest.empty();) {
            const auto space = rest.find(' ');
            tips.push_back(w.bulk(rest.substr(0, space)));
            rest = space == std::string_view::npos ? std::string_view{} : rest.substr(space + 1);
        }
        return w.array({w.bulk(lower(c.name)), w.integer(c.arity), w.array(flags),
                        w.integer(c.first_key), w.integer(c.last_key), w.integer(c.step),
                        w.array(categories), w.array(tips), w.array(key_specs), w.array({})});
    };
    const auto docs = [&](const redis_command_info& c) {
        // A module command's documentation is its module's (RedisJSON's
        // is `ReJSON`, RedisBloom's five types' `bf`).
        if ((c.flags & redis_command_flag::module) != 0U) {
            return w.map({{"group", w.bulk("module")},
                          {"module", w.bulk(c.group == "json" ? "ReJSON" : "bf")}});
        }
        return w.map({{"since", w.bulk(c.since)}, {"group", w.bulk(c.group)}});
    };
    std::vector<const redis_command_info*> all;
    for (const auto& c : k_redis_commands) {
        if (accepted(c)) {
            all.push_back(&c);
        }
    }
    const auto lookup = [&](const std::string& name) -> const redis_command_info* {
        const auto* c = find_redis_command(resp_to_upper(name));
        return c != nullptr && accepted(*c) ? c : nullptr;
    };
    if (cmd._argv.size() >= 2) {
        auto sub = resp_to_upper(cmd._argv[1]);
        if (sub == "COUNT" && cmd._argv.size() == 2) {
            return w.integer(static_cast<std::int64_t>(all.size()));
        }
        if (sub == "LIST") {
            // COMMAND LIST [FILTERBY MODULE name | ACLCAT cat | PATTERN glob]
            // as Redis parses it: the last FILTERBY wins, anything else is a
            // syntax error. No command comes from a module; an unknown
            // category matches nothing.
            enum class filter_kind : std::uint8_t {
                none,
                module,
                aclcat,
                pattern
            };
            filter_kind kind = filter_kind::none;
            std::string arg;
            for (std::size_t i = 2; i < cmd._argv.size(); ++i) {
                if (resp_to_upper(cmd._argv[i]) != "FILTERBY" || cmd._argv.size() - 1 - i != 2) {
                    return w.error("ERR syntax error");
                }
                const auto type = resp_to_upper(cmd._argv[i + 1]);
                if (type == "MODULE") {
                    kind = filter_kind::module;
                } else if (type == "ACLCAT") {
                    kind = filter_kind::aclcat;
                } else if (type == "PATTERN") {
                    kind = filter_kind::pattern;
                } else {
                    return w.error("ERR syntax error");
                }
                arg = cmd._argv[i + 2];
                i += 2;
            }
            const auto category = kind == filter_kind::aclcat
                                      ? parse_redis_acl_category(arg)
                                      : decltype(parse_redis_acl_category(arg)){};
            std::vector<std::string> out;
            for (const auto* c : all) {
                const auto name = lower(c->name);
                const bool keep =
                    kind == filter_kind::none ||
                    (kind == filter_kind::aclcat && category &&
                     (c->acl_categories & *category) != 0U) ||
                    (kind == filter_kind::pattern && redis_glob_match(arg, name, true));
                if (keep) {
                    out.push_back(w.bulk(name));
                }
            }
            return w.array(out);
        }
        if (sub == "INFO") {
            std::vector<std::string> out;
            if (cmd._argv.size() == 2) {
                for (const auto* c : all) {
                    out.push_back(info(*c));
                }
            }
            for (std::size_t i = 2; i < cmd._argv.size(); ++i) {
                const auto* c = lookup(cmd._argv[i]);
                out.push_back(c != nullptr ? info(*c) : w.null_array());
            }
            return w.array(out);
        }
        if (sub == "DOCS") {
            std::vector<std::pair<std::string, std::string>> out;
            if (cmd._argv.size() == 2) {
                for (const auto* c : all) {
                    out.emplace_back(lower(c->name), docs(*c));
                }
            }
            for (std::size_t i = 2; i < cmd._argv.size(); ++i) {
                if (const auto* c = lookup(cmd._argv[i])) {
                    out.emplace_back(lower(c->name), docs(*c));
                }
            }
            return w.map(out);
        }
        if ((sub == "GETKEYS" || sub == "GETKEYSANDFLAGS") && cmd._argv.size() >= 3) {
            // The keys a command names, as Redis finds them: redis-py's
            // cluster client asks before EVAL_RO and FCALL to pick a node.
            const std::span<const std::string> target(cmd._argv.begin() + 2, cmd._argv.end());
            const auto* c = lookup(target[0]);
            if (c == nullptr) {
                return w.error("ERR Invalid command specified");
            }
            const auto n = static_cast<std::int64_t>(target.size());
            if ((c->arity > 0 && n != c->arity) || (c->arity < 0 && n < -c->arity)) {
                return w.error("ERR Invalid number of arguments specified for command");
            }
            const auto keys = redis_cluster::command_keys(*c, target);
            if (keys.empty()) {
                return w.error("ERR The command has no key arguments");
            }
            const bool ro = (c->flags & redis_command_flag::readonly) != 0U;
            std::vector<std::string> out;
            for (const auto k : keys) {
                if (sub == "GETKEYS") {
                    out.push_back(w.bulk(k));
                } else {
                    out.push_back(
                        w.array({w.bulk(k), w.array({w.simple_string(ro ? "RO" : "RW"),
                                                     w.simple_string(ro ? "ACCESS" : "UPDATE")})}));
                }
            }
            return w.array(out);
        }
        return w.error("ERR unknown subcommand '" + cmd._argv[1] + "'. Try COMMAND HELP.");
    }
    std::vector<std::string> out;
    for (const auto* c : all) {
        out.push_back(info(*c));
    }
    return w.array(out);
}

// ─────────────────────────────────────────────────────────────────────────────
// transactions (.kiro/specs/multi-raft-transactions/ task 9)
// ─────────────────────────────────────────────────────────────────────────────

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::txn_client::resolve(const std::string& key)
    -> std::optional<group_id_type> {
    // A key of the other keyspace resolves in its own host, whose group ids
    // are disjoint from this one's, so the coordinator never puts keys of
    // both hosts in one participant.
    const auto [ks, bare] = redis_txn_keyspace::owner(key, _frame);
    auto* d = _front_end.data_of(ks);
    if (d == nullptr) {
        return std::nullopt;
    }
    if (auto desc = d->route(bare)) {
        return desc->group_id();
    }
    return std::nullopt;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::txn_client::send(
    const std::vector<std::string>& keys, const std::vector<std::byte>& envelope,
    std::chrono::milliseconds timeout) -> send_future {
    promise_default<std::vector<std::byte>> promise;
    auto result = promise.getFuture();
    try {
        promise.setValue(_front_end.txn_send(_frame, keys, envelope, timeout));
    } catch (...) {
        promise.setException(std::current_exception());
    }
    return result;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::txn_client::refresh(std::exception_ptr error) -> bool {
    try {
        std::rethrow_exception(std::move(error));
    } catch (const shard_epoch_mismatch_exception<group_id_type, std::string, node_id_type>& e) {
        // The descriptors are of the host the op went to; the other host
        // (task 33) ignores rows for groups it does not route.
        for (auto* d : {_front_end.data_of(redis_keyspace::ordered),
                        _front_end.data_of(redis_keyspace::slot)}) {
            if (d != nullptr) {
                std::ignore = d->learn_routes(e.current_descriptors());
            }
        }
        // And each database's key space (task 44), whose group ids are
        // disjoint from the others'.
        for (std::uint32_t k = 0; k < redis_databases::k_max_databases; ++k) {
            if (auto* d = _front_end.data_of(redis_space_keyspace(k))) {
                std::ignore = d->learn_routes(e.current_descriptors());
            }
        }
        return true;
    } catch (const redis_gateway_detail::txn_moved_error&) {
        // The peer's host knows the new tiling and this one will learn it
        // from its own routing; give it a moment before re-partitioning.
        std::this_thread::sleep_for(std::chrono::milliseconds{20});
        return true;
    } catch (...) {
        return false;
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::txn_client::read(const std::string& key,
                                                              std::chrono::milliseconds timeout)
    -> txn_read_result<std::string> {
    return keep(key, _front_end.txn_read(_frame, key, timeout));
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::txn_client::read_many(
    const std::vector<std::string>& keys, std::chrono::milliseconds timeout)
    -> std::vector<txn_read_result<std::string>> {
    auto reads = _front_end.txn_read_many(_frame, keys, timeout);
    std::vector<txn_read_result<std::string>> out;
    out.reserve(reads.size());
    for (std::size_t i = 0; i < reads.size(); ++i) {
        out.push_back(keep(keys[i], std::move(reads[i])));
    }
    return out;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::txn_client::keep(
    const std::string& key, redis_gateway_detail::txn_typed_read r)
    -> txn_read_result<std::string> {
    _entries.insert_or_assign(key, std::move(r._entry));
    return std::move(r._read);
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::txn_client::entry_of(const std::string& key) const
    -> std::shared_ptr<const redis_kv_value_entry> {
    auto it = _entries.find(key);
    return it == _entries.end() ? nullptr : it->second;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::txn_client::now_ms() const -> std::uint64_t {
    return _front_end.data().txn_now_ms();
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::txn_client::allocate_timestamps(
    std::size_t n, std::chrono::milliseconds timeout) -> timestamp_range
requires k_snapshot
{
    return _front_end.txn_allocate_timestamps(n, timeout);
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::txn_client::read_at(const std::string& key,
                                                                 std::uint64_t ts,
                                                                 std::chrono::milliseconds timeout)
    -> txn_read_result<std::string>
requires k_snapshot
{
    return keep(key, _front_end.txn_read_at(key, ts, timeout));
}

/// The host's oracle when it leads the oracle group, else the leader's
/// gateway over `KYTHIRA.TXN TS`, which serves it from its own host and
/// never forwards again. Also the host's timestamp forwarder, so a plain
/// write on a node that does not lead the oracle gets its commit timestamp.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::txn_allocate_timestamps(
    std::size_t n, std::chrono::milliseconds timeout) -> timestamp_range {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    auto left = [&deadline] {
        return std::max(std::chrono::duration_cast<std::chrono::milliseconds>(
                            deadline - std::chrono::steady_clock::now()),
                        std::chrono::milliseconds{1});
    };
    // The oracle group is key space 0's (task 44), whichever database the
    // caller is in.
    const redis_gateway_detail::database_scope oracle(nullptr, nullptr, 0);
    std::string last = "no reachable timestamp oracle";
    for (;;) {
        std::optional<node_id_type> hint;
        if (auto* remote = data().remote(); remote != nullptr) {
            // A front end without data holds no replica of the oracle group,
            // and the group has no key to route by: ask the data nodes in
            // turn, and the oracle's leader answers (task 16).
            for (const auto& address : remote->data_addresses()) {
                auto reply = data_call(address, {"KYTHIRA.TXN", "TS", std::to_string(n)});
                if (!reply) {
                    continue;
                }
                auto parsed = redis_gateway_detail::parse_peer_reply(*reply);
                if (parsed._kind == redis_gateway_detail::peer_reply::kind::bulk) {
                    return redis_gateway_detail::decode_timestamp_range(parsed._body);
                }
                last = parsed._body;
            }
        } else {
            try {
                return data().allocate_timestamps(n, left()).get();
            } catch (const shard_not_leader_exception<group_id_type, node_id_type>& e) {
                hint = e.leader_hint();
            } catch (const timestamp_oracle_unavailable_exception& e) {
                last = e.what();
            }
        }
        if (hint && *hint != data().self()) {
            if (auto reply =
                    forward_argv({"KYTHIRA.TXN", "TS", std::to_string(n)}, *hint, "KYTHIRA.TXN")) {
                auto parsed = redis_gateway_detail::parse_peer_reply(*reply);
                using kind = redis_gateway_detail::peer_reply::kind;
                if (parsed._kind == kind::bulk) {
                    return redis_gateway_detail::decode_timestamp_range(parsed._body);
                }
                if (parsed._kind != kind::error ||
                    parsed._body.find("retry") == std::string::npos) {
                    throw timestamp_oracle_unavailable_exception(
                        "peer gateway refused a timestamp request: " + parsed._body);
                }
                last = parsed._body;
            }
        }
        if (!_running.load() || std::chrono::steady_clock::now() >= deadline) {
            throw timestamp_oracle_unavailable_exception("redis gateway: " + last);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{10});
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::txn_read_at_local(const std::string& key,
                                                               std::uint64_t ts,
                                                               std::chrono::milliseconds timeout)
    -> std::optional<redis_gateway_detail::txn_typed_read> {
    if constexpr (!k_snapshot) {
        return std::nullopt;
    } else {
        auto desc = data().route(key);
        if (!desc) {
            return std::nullopt;
        }
        const auto group = desc->group_id();
        if (auto* node = data().local_replica(group); node == nullptr || !node->is_leader()) {
            return std::nullopt;
        }
        try {
            // Every entry committed before the read began is applied here
            // when this returns, so a commit at or below `ts` shows as a
            // version or as its intent (Requirement 8.5). Through the host,
            // which holds the group alive for the round.
            (void)data().read_barrier(key, timeout).get();
            auto looked = data().with_local_state_machine(
                group,
                [&](state_machine_type& sm, const auto& d)
                    -> std::optional<
                        std::pair<entry_handle, std::optional<intent_view<std::string>>>> {
                    if (!d._range.contains(key)) {
                        return std::nullopt;  // a split or merge moved it
                    }
                    if (ts < sm.safe_point()) {
                        // Versions this read needs may be gone.
                        throw snapshot_too_old_exception(ts, sm.safe_point());
                    }
                    return std::pair{sm.inner().read_at(key, ts), sm.intent_on(key)};
                });
            if (!looked || !*looked) {
                return std::nullopt;
            }
            auto& [entry, intent] = **looked;
            redis_gateway_detail::txn_typed_read out;
            out._read._intent = std::move(intent);
            // As a plain GET: a version whose TTL has run out is a miss.
            if (entry && !is_expired(*entry)) {
                const auto view = value_access::read({}, *entry)->view();
                out._read._value = std::vector<std::byte>(view.begin(), view.end());
                out._entry = entry;
            }
            return out;
        } catch (const snapshot_too_old_exception&) {
            throw;
        } catch (const std::exception&) {
            // Lost leadership mid-read: the caller finds the new leader.
            return std::nullopt;
        }
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::txn_read_at(const std::string& key, std::uint64_t ts,
                                                         std::chrono::milliseconds timeout)
    -> redis_gateway_detail::txn_typed_read {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    auto left = [&deadline] {
        return std::max(std::chrono::duration_cast<std::chrono::milliseconds>(
                            deadline - std::chrono::steady_clock::now()),
                        std::chrono::milliseconds{1});
    };
    std::string last = "no reachable leader for the key's shard";
    for (;;) {
        if (auto local = txn_read_at_local(key, ts, left())) {
            return std::move(*local);
        }
        // Each node the routes name, as txn_read walks them: the leader
        // alone was the first voter of a row that lost its hint, which may
        // be a node that left the data layer.
        const auto [ks, bare] = redis_txn_keyspace::owner(key, data().keyspace());
        auto* d = data_of(ks);
        const auto targets = d != nullptr ? d->txn_targets(bare) : std::vector<node_id_type>{};
        for (const auto& to : targets) {
            if (to == d->self()) {
                continue;
            }
            auto reply =
                forward_argv({"KYTHIRA.TXN", "READAT", std::to_string(ts), key}, to, "KYTHIRA.TXN");
            if (!reply) {
                continue;
            }
            auto parsed = redis_gateway_detail::parse_peer_reply(*reply);
            using kind = redis_gateway_detail::peer_reply::kind;
            if (parsed._kind == kind::bulk) {
                d->txn_answered(bare, to);
                return redis_gateway_detail::decode_txn_read(parsed._body);
            }
            if (parsed._kind == kind::error) {
                if (auto too_old = redis_gateway_detail::parse_too_old(parsed._body)) {
                    throw *too_old;
                }
            }
            if (parsed._kind != kind::error || parsed._body.find("retry") == std::string::npos) {
                throw std::runtime_error("peer gateway refused a transaction read: " +
                                         parsed._body);
            }
            last = parsed._body;
        }
        if (d != nullptr) {
            d->txn_unanswered(bare);
        }
        if (!_running.load() || std::chrono::steady_clock::now() >= deadline) {
            throw std::runtime_error("redis gateway: " + last);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{10});
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::attach_keyspace(Host& host, redis_keyspace keyspace)
    -> void {
    if (keyspace == _data.keyspace()) {
        throw std::invalid_argument("redis gateway: the other keyspace's host must differ");
    }
    _other_data = std::make_unique<redis_data_access<Host>>(host, keyspace);
    // A front end without data reaches both keyspaces' groups on the data
    // nodes, so each host's data-layer calls name their keyspace there.
    if (_data.remote() != nullptr) {
        for (auto* d : {&_data, _other_data.get()}) {
            typename redis_data_access<Host>::remote_type::options opts;
            opts.timeout = _config._command_timeout;
            d->attach_remote(
                _config._data_nodes,
                [this, name = std::string(redis_keyspace_name(d->keyspace()))](
                    const std::string& address, const std::vector<std::string>& argv) {
                    if (argv.size() >= 2 && argv[0] == "KYTHIRA.DATA" &&
                        (argv[1] == "ROUTE" || argv[1] == "ROUTES" || argv[1] == "PROPOSE" ||
                         argv[1] == "READ")) {
                        auto named = argv;
                        named.push_back(name);
                        return data_call(address, named);
                    }
                    return data_call(address, argv);
                },
                opts);
        }
    }
    if constexpr (k_transactional) {
        // Each host's resolver names keys in its own frame; a primary of
        // the other host, or a shard led elsewhere, goes through txn_send.
        for (auto* d : {&_data, _other_data.get()}) {
            const auto frame = d->keyspace();
            const auto send = [this, frame](const std::vector<std::string>& keys,
                                            const std::vector<std::byte>& envelope,
                                            std::chrono::milliseconds timeout) {
                return txn_send(frame, keys, envelope, timeout);
            };
            d->host().set_foreign_txn(
                [](const std::string& key) { return redis_txn_keyspace::is_foreign(key); }, send);
            d->host().set_txn_forwarder(send);
        }
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::data_of(redis_keyspace ks) noexcept
    -> redis_data_access<Host>* {
    // A database key space's tag (task 44) names it whatever the scope.
    if (const auto k = redis_keyspace_space(ks)) {
        if (*k != 0) {
            return space_data(*k);
        }
        if (_data.keyspace() == redis_keyspace::ordered) {
            return &_data;
        }
        return _other_data && _other_data->keyspace() == redis_keyspace::ordered ? _other_data.get()
                                                                                 : nullptr;
    }
    // A command in another database (task 44): that database's key space
    // stands for the ordered keyspace.
    if (const auto& db = redis_gateway_detail::t_database;
        db._owner == static_cast<const void*>(this) &&
        static_cast<redis_data_access<Host>*>(db._access)->keyspace() == ks) {
        return static_cast<redis_data_access<Host>*>(db._access);
    }
    if (ks == _data.keyspace()) {
        return &_data;
    }
    if (_other_data && _other_data->keyspace() == ks) {
        return _other_data.get();
    }
    return nullptr;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::moving_from() const noexcept
    -> std::optional<redis_keyspace> {
    const auto v = _move_source.load(std::memory_order_acquire);
    return v < 0 ? std::nullopt : std::optional(static_cast<redis_keyspace>(v));
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::serve_keyspace(redis_keyspace serving,
                                                            std::optional<redis_keyspace> source)
    -> void {
    auto* d = data_of(serving);
    if (d == nullptr || (source && (*source == serving || data_of(*source) == nullptr))) {
        throw std::invalid_argument("redis gateway: this node has no host for that keyspace");
    }
    const auto src = source ? static_cast<int>(*source) : -1;
    if (d == _serving.load(std::memory_order_acquire)) {
        _move_source.store(src, std::memory_order_release);
        return;
    }
    // A new serving host: wait for the commands running on the old one,
    // which hold `_serving_mu` shared, so none of them writes the source
    // after this node confirms the switch. Bounded, so a stuck command
    // cannot hold a catalog write up for ever.
    std::unique_lock lock(_serving_mu, std::defer_lock);
    if (!lock.try_lock_for(
            std::max(_config._command_timeout * 2, std::chrono::milliseconds{1000}))) {
        _logger.log(log_level::warning,
                    "redis keyspace: commands on the old host did not finish; switching anyway");
    }
    // The source first: a command that sees the new host also moves keys.
    _move_source.store(src, std::memory_order_release);
    _serving.store(d, std::memory_order_release);
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::move_key(const std::string& key) -> bool {
    if constexpr (!k_transactional) {
        (void)key;
        return false;
    } else {
        namespace tk = redis_txn_keyspace;
        // A few tries: two movers of one key conflict, and the loser finds
        // the key gone when it reads again.
        for (int attempt = 0; attempt < 5; ++attempt) {
            const auto source = moving_from();
            txn_client client(*this);
            if (!source || *source == client.frame() ||
                !_keyspace_moves_allowed.load(std::memory_order_acquire)) {
                return false;
            }
            txn_options o;
            o.isolation = txn_isolation::read_committed;
            o.lock_ttl = _config._txn_lock_ttl;
            if (_config._command_timeout.count() > 0) {
                o.timeout = _config._command_timeout;
            }
            o.max_retries = _config._txn_max_retries;
            coordinator_type coordinator(client);
            coordinator.begin(o);
            const auto from = tk::foreign(*source, key);
            auto value = coordinator.get(from);
            if (!value) {
                coordinator.rollback();
                return false;
            }
            auto entry = client.entry_of(from);
            if (!entry) {
                // A shard that answered without the typed extension: a
                // string whose deadline it did not say.
                auto e = std::make_shared<redis_kv_value_entry>();
                e->_value = std::move(*value);
                entry = std::move(e);
            }
            const auto now = now_ms();
            coordinator.put(key, redis_txn_write_record(key, entry, now));
            coordinator.put(from, make_redis_move_out_record(key, now));
            const auto outcome = coordinator.commit();
            if (outcome._kind == txn_outcome_kind::committed) {
                ++_stats._keyspace_moves;
                emit("redis.keyspace.moves", "move");
                return true;
            }
            if (outcome._kind == txn_outcome_kind::aborted &&
                outcome._reason == txn_abort_reason::validation_failed) {
                return false;  // another mover took it first
            }
            if (outcome._kind == txn_outcome_kind::unknown) {
                throw std::runtime_error("the move's outcome is unknown");
            }
            std::this_thread::sleep_for(std::chrono::milliseconds{5 * (attempt + 1)});
        }
        throw std::runtime_error("the move kept conflicting");
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::promote_keys(session& s, std::string_view upper,
                                                          const resp_command& cmd)
    -> std::optional<std::string> {
    if (!moving_from() || s._internal) {
        return std::nullopt;
    }
    // Switching: some gateway may still write the source, so no key moves
    // yet; a command waits until every gateway has switched (copying).
    const auto deadline = std::chrono::steady_clock::now() +
                          std::max(_config._command_timeout, std::chrono::milliseconds{500});
    while (moving_from() && !_keyspace_moves_allowed.load(std::memory_order_acquire)) {
        if (std::chrono::steady_clock::now() >= deadline) {
            return s._writer.error(
                "TRYAGAIN the gateways are switching keyspaces; retry in a moment");
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{5});
    }
    if (!moving_from()) {
        return std::nullopt;
    }
    std::vector<std::string> keys;
    const auto collect = [&keys](std::string_view name, const resp_command& c) {
        const auto* info = find_redis_command(name);
        if (info == nullptr || info->status != redis_command_status::shipped) {
            return;
        }
        for (const auto k : redis_cluster::command_keys(*info, c._argv)) {
            keys.emplace_back(k);
        }
    };
    if (upper == "EXEC") {
        for (const auto& q : s._queued) {
            if (!q._argv.empty()) {
                collect(resp_to_upper(q._argv[0]), q);
            }
        }
    } else if (upper == "FLUSHDB" || upper == "FLUSHALL" || upper == "KYTHIRA.DELPREFIX") {
        // These walk one host; until the move finishes the keys are in two.
        return s._writer.error(
            "TRYAGAIN a keyspace migration is moving keys; retry when it has finished");
    } else if (!s._in_multi) {
        collect(upper, cmd);
    }
    std::sort(keys.begin(), keys.end());
    keys.erase(std::unique(keys.begin(), keys.end()), keys.end());
    for (const auto& k : keys) {
        try {
            std::ignore = move_key(k);
        } catch (const std::exception& e) {
            // A front end without data may hold a catalog copy from just
            // before a cut-over, whose source groups are gone: read it
            // afresh, and with the migration over every key is in the
            // target already.
            if (_data.remote() != nullptr) {
                (void)catalog().read(std::chrono::milliseconds{0});
                keyspace_sync(true);
                if (!moving_from()) {
                    return std::nullopt;
                }
            }
            return s._writer.error(std::string("TRYAGAIN moving the key between keyspaces: ") +
                                   e.what());
        }
    }
    return std::nullopt;
}

/// Local leader first; otherwise the leader's gateway over the forward link,
/// which runs the op on its own host and never forwards it again. A peer
/// that answers with the retry error (it lost leadership on the way) is
/// asked again after a pause, until the timeout.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::txn_send(redis_keyspace frame,
                                                      const std::vector<std::string>& keys,
                                                      const std::vector<std::byte>& envelope,
                                                      std::chrono::milliseconds timeout)
    -> std::vector<std::byte> {
    namespace tk = redis_txn_keyspace;
    if (keys.empty()) {
        throw std::invalid_argument("redis gateway: a transaction op names no key");
    }
    const auto ks = tk::owner(keys.front(), frame).first;
    auto* d = data_of(ks);
    if (d == nullptr) {
        throw std::runtime_error("redis gateway: no host here serves that keyspace");
    }
    // With two hosts a peer is told which one, since its serving host may
    // not be this one's during a migration's switch.
    // A database's key space (task 44) is always named.
    const auto named = _other_data || redis_keyspace_space(ks) ? std::optional(ks) : std::nullopt;
    if (tk::same_host(ks, frame)) {
        return txn_send_to(*d, named, keys, envelope, timeout);
    }
    std::vector<std::string> bare;
    bare.reserve(keys.size());
    for (const auto& k : keys) {
        bare.push_back(tk::owner(k, frame).second);
    }
    const auto applied =
        txn_send_to(*d, named, bare, tk::envelope_bytes_for(envelope, frame, ks), timeout);
    return tk::result_bytes_for(applied, ks, frame);
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::txn_send_to(redis_data_access<Host>& d,
                                                         std::optional<redis_keyspace> ks,
                                                         const std::vector<std::string>& keys,
                                                         const std::vector<std::byte>& envelope,
                                                         std::chrono::milliseconds timeout)
    -> std::vector<std::byte> {
    if constexpr (!k_transactional) {
        throw std::logic_error("redis gateway: transactions need a transactional host");
    } else {
        if (keys.empty()) {
            throw std::invalid_argument("redis gateway: a transaction op names no key");
        }
        const auto deadline = std::chrono::steady_clock::now() + timeout;
        auto left = [&deadline] {
            return std::max(std::chrono::duration_cast<std::chrono::milliseconds>(
                                deadline - std::chrono::steady_clock::now()),
                            std::chrono::milliseconds{1});
        };
        std::string last = "no reachable leader for the shard";
        for (;;) {
            if (!_running.load()) {
                throw std::runtime_error("redis gateway: stopping");
            }
            std::optional<node_id_type> hint;
            try {
                auto f = d.propose_txn(keys, envelope, left());
                if (!f.wait(left())) {
                    throw std::runtime_error("redis gateway: transaction op timed out");
                }
                auto applied = std::move(f).get();
                note_written(keys);
                return applied;
            } catch (const shard_not_leader_exception<group_id_type, node_id_type>& e) {
                hint = e.leader_hint();
            } catch (const unknown_shard_exception<group_id_type>&) {
                // No replica here: ask whoever the routing row names.
            }
            // The refusal's hint first, then each node the routes name: a
            // front end without data hears no leader in a peer's retry
            // answer, so it walks the group's voters (task 33).
            std::vector<node_id_type> targets;
            if (hint) {
                targets.push_back(*hint);
            }
            for (const auto& t : d.txn_targets(keys.front())) {
                if (std::ranges::find(targets, t) == targets.end()) {
                    targets.push_back(t);
                }
            }
            for (const auto& to : targets) {
                if (to == d.self()) {
                    continue;
                }
                std::vector<std::string> argv{"KYTHIRA.TXN", "SEND"};
                if (ks) {
                    argv[1] = "SENDTO";
                    argv.emplace_back(redis_keyspace_name(*ks));
                }
                argv.push_back(redis_gateway_detail::to_string(envelope));
                argv.insert(argv.end(), keys.begin(), keys.end());
                if (auto reply = forward_argv(argv, to, "KYTHIRA.TXN")) {
                    auto parsed = redis_gateway_detail::parse_peer_reply(*reply);
                    using kind = redis_gateway_detail::peer_reply::kind;
                    if (parsed._kind == kind::bulk) {
                        d.txn_answered(keys.front(), to);
                        return redis_gateway_detail::to_bytes(parsed._body);
                    }
                    if (parsed._kind == kind::error &&
                        parsed._body.rfind("KYTHIRA.MOVED", 0) == 0) {
                        throw redis_gateway_detail::txn_moved_error(parsed._body);
                    }
                    // A node that runs no front end cannot be the shard
                    // leader's gateway: the address this node used for the
                    // leader reached another node (a gateway apart from its
                    // front ends), so the route or the address is stale.
                    // Ask again after a pause, as for a leader that moved.
                    const bool misdirected =
                        parsed._kind == kind::error &&
                        parsed._body.find("this node runs no front end") != std::string::npos;
                    if (!misdirected && (parsed._kind != kind::error ||
                                         parsed._body.find("retry") == std::string::npos)) {
                        throw std::runtime_error("peer gateway refused a transaction op: " +
                                                 parsed._body);
                    }
                    last = "node " + node_id_traits<node_id_type>::to_text(to) + " at " +
                           forward_endpoint(to).value_or("?") + ": " + parsed._body;
                }
            }
            // Nobody took it: the route may name nodes that left the data
            // layer, so it is fetched afresh before the next round.
            d.txn_unanswered(keys.front());
            if (std::chrono::steady_clock::now() >= deadline) {
                throw std::runtime_error("redis gateway: " + last);
            }
            std::this_thread::sleep_for(std::chrono::milliseconds{10});
        }
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::txn_read_local(redis_keyspace frame,
                                                            const std::string& key)
    -> std::optional<redis_gateway_detail::txn_typed_read> {
    const auto [ks, bare] = redis_txn_keyspace::owner(key, frame);
    auto* d = data_of(ks);
    if (d == nullptr) {
        return std::nullopt;
    }
    auto out = txn_read_local_on(*d, bare);
    if (out && !redis_txn_keyspace::same_host(ks, frame) && out->_read._intent) {
        out->_read._intent->_primary =
            redis_txn_keyspace::relative(out->_read._intent->_primary, ks, frame);
    }
    return out;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::txn_read_local_on(redis_data_access<Host>& d,
                                                               const std::string& key)
    -> std::optional<redis_gateway_detail::txn_typed_read> {
    if constexpr (!k_transactional) {
        return std::nullopt;
    } else {
        auto desc = d.route(key);
        if (!desc) {
            return std::nullopt;
        }
        auto* node = d.local_replica(desc->group_id());
        if (node == nullptr || !node->is_leader()) {
            return std::nullopt;
        }
        // A caught-up leader only, as read_local(): a new leader's state may
        // not hold every write its predecessor acknowledged.
        // The entry, its read context and any intent under the node lock;
        // the bytes after it, as read_local() does.
        auto looked = node->with_leader_state_machine([&](auto& sm) {
            return std::tuple{redis_gateway_detail::kv_of(sm).lookup(key),
                              value_access::context_of(sm), sm.intent_on(key)};
        });
        if (!looked) {
            return std::nullopt;
        }
        auto& [entry, context, intent] = *looked;
        redis_gateway_detail::txn_typed_read out;
        out._read._intent = std::move(intent);
        // A leader whose node lacks the bytes answers a miss, as a plain
        // GET on it does (read_local()).
        if (entry && !is_expired(*entry) && value_access::servable(*entry)) {
            if (auto bytes = value_access::read(context, *entry)) {
                const auto view = bytes->view();
                out._read._value = std::vector<std::byte>(view.begin(), view.end());
                if constexpr (!k_string_only_store) {
                    out._entry = entry;
                }
            }
        }
        return out;
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::txn_read(redis_keyspace frame, const std::string& key,
                                                      std::chrono::milliseconds timeout)
    -> redis_gateway_detail::txn_typed_read {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    std::string last = "no reachable leader for the key's shard";
    // With two hosts the peer is told which one, in that host's own frame,
    // and the intent's primary is named back in this one.
    const auto [ks, bare] = redis_txn_keyspace::owner(key, frame);
    const bool named = _other_data != nullptr || redis_keyspace_space(ks).has_value();
    for (;;) {
        if (auto local = txn_read_local(frame, key)) {
            return std::move(*local);
        }
        auto* d = data_of(ks);
        // Each node the routes name, as txn_send_to walks them.
        const auto targets = d != nullptr ? d->txn_targets(bare) : std::vector<node_id_type>{};
        for (const auto& to : targets) {
            if (to == d->self()) {
                continue;
            }
            auto reply = named ? forward_argv({"KYTHIRA.TXN", "READFROM",
                                               std::string(redis_keyspace_name(ks)), bare},
                                              to, "KYTHIRA.TXN")
                               : forward_argv({"KYTHIRA.TXN", "READ", key}, to, "KYTHIRA.TXN");
            if (!reply) {
                continue;
            }
            auto parsed = redis_gateway_detail::parse_peer_reply(*reply);
            using kind = redis_gateway_detail::peer_reply::kind;
            if (parsed._kind == kind::bulk) {
                d->txn_answered(bare, to);
                auto read = redis_gateway_detail::decode_txn_read(parsed._body);
                if (ks != frame && read._read._intent) {
                    read._read._intent->_primary =
                        redis_txn_keyspace::relative(read._read._intent->_primary, ks, frame);
                }
                return read;
            }
            if (parsed._kind != kind::error || parsed._body.find("retry") == std::string::npos) {
                throw std::runtime_error("peer gateway refused a transaction read: " +
                                         parsed._body);
            }
            last = parsed._body;
        }
        if (d != nullptr) {
            d->txn_unanswered(bare);  // as txn_send_to does
        }
        if (!_running.load() || std::chrono::steady_clock::now() >= deadline) {
            throw std::runtime_error("redis gateway: " + last);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{10});
    }
}

/// Reading an MGET's keys one `KYTHIRA.TXN READ` each cost a round trip per
/// key, which on a front end without data is every key. Here the keys this
/// node's leaders hold are read in place, and the rest go one `READMANY`
/// per shard (and per `k_read_many_keys`) to the node the routes name for
/// it. The batch is a fast path only: a key it did not answer (no reply, a
/// retry error, a peer from before READMANY, a shard that moved) is read
/// through `txn_read`, which waits for a leader as before.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::txn_read_many(redis_keyspace frame,
                                                           const std::vector<std::string>& keys,
                                                           std::chrono::milliseconds timeout)
    -> std::vector<redis_gateway_detail::txn_typed_read> {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    std::vector<std::optional<redis_gateway_detail::txn_typed_read>> got(keys.size());
    // Each batch: the host, the shard, and the keys' indices into `keys`.
    std::map<std::pair<redis_keyspace, group_id_type>, std::vector<std::size_t>> batches;
    for (std::size_t i = 0; i < keys.size(); ++i) {
        if (auto local = txn_read_local(frame, keys[i])) {
            got[i] = std::move(*local);
            continue;
        }
        const auto [ks, bare] = redis_txn_keyspace::owner(keys[i], frame);
        auto* d = data_of(ks);
        if (d == nullptr) {
            continue;
        }
        if (auto desc = d->route(bare)) {
            batches[{ks, desc->group_id()}].push_back(i);
        }
    }
    using kind = redis_gateway_detail::peer_reply::kind;
    for (const auto& [where, indices] : batches) {
        const auto ks = where.first;
        auto* d = data_of(ks);
        for (std::size_t start = 0; start < indices.size(); start += k_read_many_keys) {
            const auto end = std::min(indices.size(), start + k_read_many_keys);
            // Named in the shard's own host frame, as READFROM is.
            std::vector<std::string> argv{"KYTHIRA.TXN", "READMANY",
                                          std::string(redis_keyspace_name(ks))};
            for (auto j = start; j < end; ++j) {
                argv.push_back(redis_txn_keyspace::owner(keys[indices[j]], frame).second);
            }
            const auto& first = argv[3];
            for (const auto& to : d->txn_targets(first)) {
                if (to == d->self()) {
                    continue;
                }
                if (std::chrono::steady_clock::now() >= deadline) {
                    break;
                }
                auto reply = forward_argv(argv, to, "KYTHIRA.TXN");
                if (!reply) {
                    continue;
                }
                auto parsed = redis_gateway_detail::parse_peer_reply(*reply);
                if (parsed._kind != kind::bulk) {
                    // Not the leader (retry), or a peer that has no
                    // READMANY: the next target, then key by key.
                    continue;
                }
                std::vector<redis_gateway_detail::txn_typed_read> reads;
                try {
                    reads = redis_gateway_detail::decode_txn_reads(parsed._body, end - start);
                } catch (const std::exception& e) {
                    _logger.log(log_level::warning, "redis gateway: bad READMANY reply",
                                {{"error", e.what()}});
                    break;
                }
                d->txn_answered(first, to);
                for (auto j = start; j < end; ++j) {
                    auto& r = reads[j - start];
                    if (ks != frame && r._read._intent) {
                        r._read._intent->_primary =
                            redis_txn_keyspace::relative(r._read._intent->_primary, ks, frame);
                    }
                    got[indices[j]] = std::move(r);
                }
                break;
            }
        }
    }
    std::vector<redis_gateway_detail::txn_typed_read> out;
    out.reserve(keys.size());
    for (std::size_t i = 0; i < keys.size(); ++i) {
        if (got[i]) {
            out.push_back(std::move(*got[i]));
            continue;
        }
        const auto left = std::max(std::chrono::duration_cast<std::chrono::milliseconds>(
                                       deadline - std::chrono::steady_clock::now()),
                                   std::chrono::milliseconds{1});
        out.push_back(txn_read(frame, keys[i], left));
    }
    return out;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::resolve_lock(const std::string& key,
                                                          const txn_id& holder,
                                                          const std::string& primary) -> bool {
    if constexpr (!k_transactional) {
        return false;
    } else {
        try {
            txn_client client(*this);
            coordinator_type coordinator(client, txn_options{.timeout = _config._command_timeout});
            const auto status =
                coordinator.resolve_intent(key, intent_view<std::string>{holder, primary, 0});
            if (status == txn_record_status::pending) {
                return false;
            }
            ++_stats._txn_lock_resolves;
            emit("redis.txn.lock_resolves", "resolve");
            return true;
        } catch (const std::exception& e) {
            _logger.log(log_level::debug, "redis gateway: resolving a lock failed",
                        {{"txn", holder.to_string()}, {"error", e.what()}});
            return false;
        }
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::is_txn_command(std::string_view upper,
                                                            const resp_command& cmd) const -> bool {
    return upper == "MSET" || upper == "MGET" || upper == "MULTI" || upper == "EXEC" ||
           upper == "DISCARD" || upper == "WATCH" || upper == "UNWATCH" ||
           upper == "KYTHIRA.ISOLATION" || upper == "KYTHIRA.TXN" ||
           (upper == "DEL" && cmd._argv.size() > 2);
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::isolation_of(const session& s) const -> txn_isolation {
    return s._isolation.value_or(_config._txn_isolation);
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::make_options(const session& s) const -> txn_options {
    txn_options o;
    o.isolation = isolation_of(s);
    o.lock_ttl = _config._txn_lock_ttl;
    if (_config._command_timeout.count() > 0) {
        o.timeout = _config._command_timeout;
    }
    o.max_retries = _config._txn_max_retries;
    return o;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::set_command(const std::string& key,
                                                         std::string_view value,
                                                         std::uint64_t expire_at_ms) const
    -> std::vector<std::byte> {
    redis_kv_set_command set;
    set._key = key;
    set._value = redis_gateway_detail::to_bytes(value);
    set._expire_at_ms = expire_at_ms;
    return encode_redis_kv_command(set);
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::outcome_error(session& s,
                                                           const txn_outcome<std::string>& outcome)
    -> std::string {
    switch (outcome._kind) {
        case txn_outcome_kind::committed:
            ++_stats._txn_committed;
            emit("redis.txn.committed", to_string(isolation_of(s)));
            return {};
        case txn_outcome_kind::aborted: {
            ++_stats._txn_aborted;
            emit("redis.txn.aborted", to_string(isolation_of(s)));
            std::string why;
            switch (outcome._reason) {
                case txn_abort_reason::write_conflict:
                    why = "write conflict" + (outcome._conflict_key
                                                  ? " on '" + *outcome._conflict_key + "'"
                                                  : std::string{});
                    break;
                case txn_abort_reason::expired:
                    why = "its locks expired before the commit point";
                    break;
                case txn_abort_reason::unroutable:
                    why = "a key is owned by no shard";
                    break;
                case txn_abort_reason::snapshot_too_old:
                    why = "its snapshot is older than a shard's safe point";
                    break;
                case txn_abort_reason::read_conflict:
                    why = "a key it read changed after it started" +
                          (outcome._conflict_key ? " ('" + *outcome._conflict_key + "')"
                                                 : std::string{});
                    break;
                default:
                    why = "a shard did not prepare" +
                          (outcome._detail.empty() ? std::string{} : " (" + outcome._detail + ")");
                    break;
            }
            return s._writer.error("ERR transaction aborted: " + why + "; nothing applied, retry");
        }
        case txn_outcome_kind::unknown:
            ++_stats._txn_unknown;
            emit("redis.txn.unknown", to_string(isolation_of(s)));
            // Never a retry hint: the writes may have applied.
            return s._writer.error("ERR transaction " + outcome._txn.to_string() +
                                   " outcome unknown; it may have applied (" + outcome._detail +
                                   ")");
    }
    return s._writer.error("ERR transaction outcome unrecognised");
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::execute_txn_command(session& s, std::string_view upper,
                                                                 const resp_command& cmd)
    -> std::string {
    auto wrong_args = [&] {
        std::string lower = cmd._argv[0];
        for (auto& c : lower) {
            c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        }
        return s._writer.error("ERR wrong number of arguments for '" + lower + "' command");
    };
    if (upper == "KYTHIRA.TXN") {
        return handle_internal_txn(s, cmd);
    }
    if (upper == "WATCH" || upper == "UNWATCH") {
        // Requirement 11.4: only under mvcc::on, which needs the timestamp
        // oracle of tier 2 and the read validation of tier 3.
        if constexpr (k_snapshot) {
            return handle_watch(s, cmd);
        } else {
            return s._writer.error("ERR " + std::string(upper) +
                                   " needs a build with mvcc::on (multi-version transactions)");
        }
    }
    if (upper == "MULTI") {
        if (cmd._argv.size() != 1) {
            return wrong_args();
        }
        if (auto e = authorize(s, "MULTI", {})) {
            return *e;
        }
        if (s._in_multi) {
            return s._writer.error("ERR MULTI calls can not be nested");
        }
        s._in_multi = true;
        s._multi_failed = false;
        s._multi_slot.reset();
        s._queued.clear();
        return s._writer.simple_string("OK");
    }
    if (upper == "DISCARD") {
        // Authorized before the state check, as in Redis: a user without
        // @transaction gets NOPERM, not "without MULTI".
        if (auto e = authorize(s, upper, {})) {
            return *e;
        }
        if (!s._in_multi) {
            return s._writer.error("ERR DISCARD without MULTI");
        }
        s._in_multi = false;
        s._multi_failed = false;
        s._queued.clear();
        s._watched.clear();  // as Redis: DISCARD unwatches
        s._watch_ts = 0;
        return s._writer.simple_string("OK");
    }
    if (upper == "EXEC") {
        if (auto e = authorize(s, upper, {})) {
            return *e;
        }
        if (!s._in_multi) {
            return s._writer.error("ERR EXEC without MULTI");
        }
        s._in_multi = false;
        if (s._multi_failed) {
            s._multi_failed = false;
            s._queued.clear();
            s._watched.clear();
            s._watch_ts = 0;
            return s._writer.error("EXECABORT Transaction discarded because of previous errors.");
        }
        return handle_exec(s);
    }
    if (upper == "KYTHIRA.ISOLATION") {
        if (cmd._argv.size() > 2) {
            return wrong_args();
        }
        return handle_isolation(s, cmd);
    }
    if (upper == "MSET") {
        if (cmd._argv.size() < 3 || cmd._argv.size() % 2 == 0) {
            return wrong_args();
        }
        return handle_mset(s, cmd);
    }
    if (upper == "MGET") {
        if (cmd._argv.size() < 2) {
            return wrong_args();
        }
        return handle_mget(s, cmd);
    }
    return handle_multi_del(s, cmd);
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_isolation(session& s, const resp_command& cmd)
    -> std::string {
    if (auto e = authorize(s, "KYTHIRA.ISOLATION", {})) {
        return *e;
    }
    if (cmd._argv.size() == 1) {
        return s._writer.bulk(to_string(isolation_of(s)));
    }
    auto level = parse_txn_isolation(cmd._argv[1]);
    if (!level) {
        return s._writer.error("ERR unknown isolation level '" + cmd._argv[1] + "'");
    }
    const auto offered = coordinator_type::offered_isolations();
    if (std::find(offered.begin(), offered.end(), *level) == offered.end()) {
        return s._writer.error(std::string("ERR ") +
                               isolation_unsupported_exception(*level, offered).what());
    }
    s._isolation = level;
    return s._writer.simple_string("OK");
}

/// `WATCH key [key ...]` and `UNWATCH` on the snapshot build (task 16).
///
/// The first `WATCH` takes an oracle timestamp; the next `EXEC` runs as a
/// serializable transaction started there, with every watched key in its
/// read set, so it commits only if none of them has a version newer than
/// that timestamp (and none is held by another transaction) when it
/// prepares. A later `WATCH` adds keys under the same timestamp, which is
/// stricter than Redis (a change between the two `WATCH`es also counts).
/// The reads queued in the `MULTI` are at that timestamp too, and an
/// `EXEC` with no writes is a read-only transaction: it commits without a
/// prepare, its reads one consistent snapshot as of the `WATCH`.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_watch(session& s, const resp_command& cmd)
    -> std::string {
    const auto upper = resp_to_upper(cmd._argv[0]);
    if (upper == "UNWATCH") {
        if (cmd._argv.size() != 1) {
            return s._writer.error("ERR wrong number of arguments for 'unwatch' command");
        }
        if (auto e = authorize(s, "UNWATCH", {})) {
            return *e;
        }
        s._watched.clear();
        s._watch_ts = 0;
        return s._writer.simple_string("OK");
    }
    if (cmd._argv.size() < 2) {
        return s._writer.error("ERR wrong number of arguments for 'watch' command");
    }
    std::vector<std::string_view> keys(cmd._argv.begin() + 1, cmd._argv.end());
    if (auto e = authorize(s, "WATCH", keys)) {
        return *e;
    }
    if (s._watch_ts == 0) {
        try {
            s._watch_ts = txn_allocate_timestamps(1, _config._command_timeout)._first;
        } catch (const std::exception& e) {
            return s._writer.error(std::string("ERR WATCH could not take a timestamp: ") +
                                   e.what() + ", retry");
        }
    }
    for (std::size_t i = 1; i < cmd._argv.size(); ++i) {
        s._watched.insert(cmd._argv[i]);
    }
    return s._writer.simple_string("OK");
}

/// One `MSET`: every pair in one transaction, all or none (Requirement 11.1).
/// Under `_immutable_values` a key already holding the same bytes is left
/// out of the write, and one holding other bytes refuses the whole command,
/// as `SET` refuses it.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_mset(session& s, const resp_command& cmd)
    -> std::string {
    if constexpr (!k_transactional) {
        return s._writer.error("ERR transactions are not built in");
    } else {
        std::vector<std::string_view> keys;
        for (std::size_t i = 1; i < cmd._argv.size(); i += 2) {
            keys.emplace_back(cmd._argv[i]);
        }
        if (auto e = authorize(s, "MSET", keys)) {
            return *e;
        }
        for (std::size_t i = 2; i < cmd._argv.size(); i += 2) {
            if (cmd._argv[i].size() > _config._max_value_bytes) {
                ++_stats._oversize_rejections;
                emit("redis.oversize_rejections", "MSET");
                return s._writer.error("ERR value exceeds the configured maximum of " +
                                       std::to_string(_config._max_value_bytes) + " bytes");
            }
        }
        try {
            txn_client client(*this);
            coordinator_type coordinator(client);
            coordinator.begin(make_options(s));
            // A repeated key: the last value wins, as in Redis.
            std::map<std::string, std::string_view> pairs;
            for (std::size_t i = 1; i < cmd._argv.size(); i += 2) {
                pairs.insert_or_assign(cmd._argv[i], cmd._argv[i + 1]);
            }
            std::size_t bytes = 0;
            for (const auto& [key, value] : pairs) {
                if (_config._immutable_values && !redis_acl::key_is_mutable(*s._identity, key)) {
                    if (auto existing = coordinator.get(key)) {
                        if (redis_gateway_detail::to_string(*existing) == value) {
                            continue;
                        }
                        coordinator.rollback();
                        ++_stats._value_conflicts;
                        emit("redis.value_conflicts", "MSET");
                        return s._writer.error("ERR value conflict for an existing key");
                    }
                }
                coordinator.put(key, set_command(key, value, 0));
                bytes += value.size();
            }
            auto outcome = coordinator.commit();
            if (auto e = outcome_error(s, outcome); !e.empty()) {
                return e;
            }
            _stats._writes += pairs.size();
            emit("redis.writes", "MSET", static_cast<std::int64_t>(pairs.size()));
            emit("redis.bytes_written", "MSET", static_cast<std::int64_t>(bytes));
            return s._writer.simple_string("OK");
        } catch (const std::exception& e) {
            return s._writer.error(std::string("ERR transaction failed: ") + e.what() + ", retry");
        }
    }
}

/// `MGET`: a read-only transaction. Each key is read at the connection's
/// isolation; under the tier-1 levels that is per key, not one snapshot.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_mget(session& s, const resp_command& cmd)
    -> std::string {
    if constexpr (!k_transactional) {
        return s._writer.error("ERR transactions are not built in");
    } else {
        std::vector<std::string_view> keys(cmd._argv.begin() + 1, cmd._argv.end());
        if (auto e = authorize(s, "MGET", keys)) {
            return *e;
        }
        try {
            txn_client client(*this);
            coordinator_type coordinator(client);
            coordinator.begin(make_options(s));
            // One round trip per shard, not per key (coordinator.get_many).
            const std::vector<std::string> names(cmd._argv.begin() + 1, cmd._argv.end());
            auto values = coordinator.get_many(names);
            std::vector<std::string> out;
            out.reserve(keys.size());
            for (std::size_t i = 0; i < values.size(); ++i) {
                auto& value = values[i];
                // A collection answers nil, as Redis's MGET does for every
                // value that is not a string (its bytes here are empty).
                const auto entry = client.entry_of(names[i]);
                if (value && (!entry || redis_entry_type(*entry) == redis_value_type::string)) {
                    ++_stats._hits;
                    out.push_back(s._writer.bulk(std::span<const std::byte>(*value)));
                } else {
                    ++_stats._misses;
                    out.push_back(s._writer.null());
                }
            }
            coordinator.rollback();
            return s._writer.array(out);
        } catch (const std::exception& e) {
            return s._writer.error(std::string("ERR transaction failed: ") + e.what() + ", retry");
        }
    }
}

/// Multi-key `DEL`: one transaction deleting every key that was present
/// when read, and the count of those, as Redis replies.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_multi_del(session& s, const resp_command& cmd)
    -> std::string {
    if constexpr (!k_transactional) {
        return s._writer.error("ERR transactions are not built in");
    } else {
        std::vector<std::string_view> keys(cmd._argv.begin() + 1, cmd._argv.end());
        if (auto e = authorize(s, "DEL", keys)) {
            return *e;
        }
        try {
            txn_client client(*this);
            coordinator_type coordinator(client);
            coordinator.begin(make_options(s));
            // Each distinct key read once, all in one batch (get_many).
            const std::set<std::string> named(cmd._argv.begin() + 1, cmd._argv.end());
            const std::vector<std::string> distinct(named.begin(), named.end());
            const auto values = coordinator.get_many(distinct);
            std::set<std::string> present;
            for (std::size_t i = 0; i < distinct.size(); ++i) {
                if (values[i].has_value()) {
                    const auto& key = distinct[i];
                    present.insert(key);
                    coordinator.put(key, encode_redis_kv_command(redis_kv_del_command{key}));
                }
            }
            auto outcome = coordinator.commit();
            if (auto e = outcome_error(s, outcome); !e.empty()) {
                return e;
            }
            _stats._deletes += present.size();
            emit("redis.deletes", "DEL", static_cast<std::int64_t>(present.size()));
            for (const auto& key : present) {
                if (auto desc = data().route(key)) {
                    forget_lru(desc->group_id(), key);
                }
            }
            return s._writer.integer(static_cast<std::int64_t>(present.size()));
        } catch (const std::exception& e) {
            return s._writer.error(std::string("ERR transaction failed: ") + e.what() + ", retry");
        }
    }
}

/// Inside `MULTI`: check and queue. A refused command dooms the `EXEC`
/// (EXECABORT), as in Redis: one `EXEC` cannot run (a server, connection
/// or keyspace-wide command), a wrong argument count, or a refused
/// authorization. Every other error is that command's element of the
/// `EXEC` reply, as Redis reports a runtime error (task 11).
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::queue_in_multi(session& s, std::string_view upper,
                                                            const resp_command& cmd)
    -> std::string {
    auto refuse = [&](std::string reply) {
        s._multi_failed = true;
        return reply;
    };
    const auto* info = find_redis_command(upper);
    const bool keyed_group =
        info != nullptr &&
        (info->group == "string" || info->group == "generic" || info->group == "hash" ||
         info->group == "set" || info->group == "list" || info->group == "sortedset" ||
         info->group == "geo" || info->group == "stream" || info->group == "bitmap" ||
         info->group == "hyperloglog" || info->group == "json" ||
         redis_probabilistic_group(info->group));
    // A script runs against the transaction's view at EXEC (task 26).
    const bool script = info != nullptr && _config._scripting && k_redis_has_scripting &&
                        !k_string_only_store &&
                        (info->id == static_cast<std::uint16_t>(redis_command_id::eval) ||
                         info->id == static_cast<std::uint16_t>(redis_command_id::evalsha) ||
                         info->id == static_cast<std::uint16_t>(redis_command_id::eval_ro) ||
                         info->id == static_cast<std::uint16_t>(redis_command_id::evalsha_ro) ||
                         info->id == static_cast<std::uint16_t>(redis_command_id::fcall) ||
                         info->id == static_cast<std::uint16_t>(redis_command_id::fcall_ro));
    // PING and ECHO touch no data and answer the same inside EXEC; Redis
    // queues them, and clients put them in a transaction to check the
    // connection (go-redis's TxPipeline "supports custom command"). Redis
    // queues MONITOR too, for EXEC to refuse (task 45). The server
    // commands that only read this node's state (INFO, TIME, CONFIG GET,
    // COMMAND, LOLWUT) answer at EXEC as they would outside it; ioredis
    // queues INFO and CONFIG GET while it connects.
    const bool config_get =
        upper == "CONFIG" && cmd._argv.size() >= 2 && resp_to_upper(cmd._argv[1]) == "GET";
    const bool keyless =
        info != nullptr && !k_string_only_store &&
        (upper == "PING" || upper == "ECHO" || upper == "MONITOR" || upper == "INFO" ||
         upper == "TIME" || upper == "COMMAND" || upper == "LOLWUT" || upper == "LASTSAVE" ||
         upper == "BGSAVE" || upper == "BGREWRITEAOF" || config_get);
    // SELECT moves the transaction's later commands to another database
    // (task 44); EXEC runs it, and a wrong index is that element's error.
    const bool select = upper == "SELECT" && _config._transactions && !k_string_only_store;
    const bool queueable =
        script || keyless || select ||
        (keyed_group && serves(info) && (info->flags & redis_command_flag::no_multi) == 0 &&
         // A blocking command runs without blocking at EXEC (task 24,
         // Requirement 27.5), where the build accepts it at all.
         // XREAD blocks only with BLOCK, which EXEC ignores.
         ((info->flags & redis_command_flag::blocking) == 0 || _config._blocking ||
          info->id == static_cast<std::uint16_t>(redis_command_id::xread) ||
          info->id == static_cast<std::uint16_t>(redis_command_id::xreadgroup)) &&
         (info->first_key > 0 || (info->flags & redis_command_flag::movablekeys) != 0 ||
          info->id == static_cast<std::uint16_t>(redis_command_id::xinfo) ||
          info->id == static_cast<std::uint16_t>(redis_command_id::xgroup)) &&
         !k_string_only_store);
    if (!queueable) {
        return refuse(s._writer.error("ERR " + std::string(upper) +
                                      " is not supported inside MULTI on this gateway"));
    }
    const auto argc = static_cast<std::ptrdiff_t>(cmd._argv.size());
    const bool arity_ok =
        (info->arity > 0 && argc == info->arity) || (info->arity < 0 && argc >= -info->arity);
    if (!arity_ok || (upper == "MSET" && argc % 2 == 0)) {
        std::string lower = cmd._argv[0];
        for (auto& c : lower) {
            c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        }
        return refuse(s._writer.error("ERR wrong number of arguments for '" + lower + "' command"));
    }
    // The registry's key positions; a command with movable keys has its
    // keys checked when EXEC runs it, as that command's error.
    std::vector<std::string_view> keys;
    if (info->first_key > 0) {
        const auto first = std::ptrdiff_t{info->first_key};
        const auto last_key = std::ptrdiff_t{info->last_key};
        const std::ptrdiff_t last = last_key < 0 ? argc + last_key : last_key;
        const std::ptrdiff_t step = std::max<std::ptrdiff_t>(std::ptrdiff_t{info->step}, 1);
        for (std::ptrdiff_t i = first; i <= last && i < argc; i += step) {
            keys.emplace_back(cmd._argv[static_cast<std::size_t>(i)]);
        }
    }
    if (auto e = authorize(s, upper, keys)) {
        return refuse(*e);
    }
    s._queued.push_back(cmd);
    return s._writer.simple_string("QUEUED");
}

/// `EXEC`: the queued commands as one transaction (task 11, design
/// Component 5). Each runs through its usual handler against the
/// transaction's view: reads see what the transaction read with its own
/// earlier writes on top, as a Redis `MULTI` does, and writes are `exec`
/// records the same appliers `apply()` runs evaluate against the view, so
/// each reply is known before the commit. The commit then installs each
/// changed key's resulting value (redis_txn_view.hpp); if it does not
/// commit, `EXEC` answers with that error instead of the array, and
/// nothing applied. A command's own error (a value conflict under
/// `_immutable_values`, `WRONGTYPE`, a syntax error) is its element and
/// writes nothing, the way Redis reports a runtime error inside `EXEC`.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_exec(session& s) -> std::string {
    auto queued = std::move(s._queued);
    s._queued.clear();
    // EXEC unwatches whatever its outcome, as in Redis.
    const auto watched = std::exchange(s._watched, {});
    const auto watch_ts = std::exchange(s._watch_ts, 0);
    if constexpr (!k_transactional || k_string_only_store) {
        return s._writer.error("ERR transactions are not built in");
    } else {
        try {
            txn_client client(*this);
            coordinator_type coordinator(client);
            auto options = make_options(s);
            if (!watched.empty()) {
                // The whole EXEC runs as a serializable transaction that
                // started at the first WATCH: its reads are at that point,
                // and its commit fails validation if a watched key changed
                // since (task 16). Not retried: the watch is what failed.
                options.isolation = txn_isolation::serializable;
                options.start_ts = watch_ts;
                options.max_retries = 0;
            }
            coordinator.begin(options);
            for (const auto& key : watched) {
                coordinator.watch(key);
            }
            auto view = make_txn_view(coordinator, client);
            // Other databases' views (task 44): `SELECT` inside the
            // transaction moves its later commands there, and `MOVE` and
            // `COPY … DB` reach one. Each reads and writes its keys bare,
            // named in their key space through the one coordinator.
            const auto base_space = database_space(s._db);
            std::map<std::uint32_t, std::unique_ptr<redis_txn_view>> others;
            const auto view_of = [&](std::uint32_t space) -> redis_txn_view* {
                if (space == base_space) {
                    return &view;
                }
                auto& v = others[space];
                if (!v) {
                    const auto tag = redis_space_keyspace(space);
                    v = std::make_unique<redis_txn_view>(
                        [&coordinator, &client, tag](const std::string& key) {
                            const auto named = redis_txn_keyspace::foreign(tag, key);
                            auto value = coordinator.get(named);
                            if (!value) {
                                return redis_txn_view::entry_handle{};
                            }
                            if (auto entry = client.entry_of(named)) {
                                return entry;
                            }
                            auto entry = std::make_shared<redis_kv_value_entry>();
                            entry->_value = std::move(*value);
                            return redis_txn_view::entry_handle{std::move(entry)};
                        });
                }
                return v.get();
            };
            // The scope a database's commands run in.
            const auto access_of = [this](std::uint32_t space) -> void* {
                if (space == 0) {
                    return _serving.load(std::memory_order_acquire);
                }
                return space_data(space);
            };
            std::optional<redis_gateway_detail::database_scope> in_db;
            auto db = s._db;
            std::vector<std::string> replies;
            replies.reserve(queued.size());
            s._txn_view = &view;
            s._txn_space_view = view_of;
            const auto done = [&s] {
                s._txn_view = nullptr;
                s._txn_space_view = nullptr;
            };
            try {
                for (const auto& cmd : queued) {
                    const auto upper = resp_to_upper(cmd._argv[0]);
                    if (upper == "SELECT") {
                        // The connection's database from here on, and
                        // after EXEC once the transaction commits.
                        const auto parsed =
                            redis_databases::parse_index(cmd._argv[1], databases_served());
                        if (parsed._error) {
                            replies.push_back(s._writer.error(
                                parsed._error == redis_databases::index_error::not_an_integer
                                    ? "ERR value is not an integer or out of range"
                                    : "ERR DB index is out of range"));
                            continue;
                        }
                        {
                            const redis_gateway_detail::database_scope node_wide(nullptr, nullptr,
                                                                                 0);
                            if (auto e = select_database(s, parsed._db)) {
                                replies.push_back(*e);
                                continue;
                            }
                        }
                        db = parsed._db;
                        const auto space = database_space(db);
                        in_db.reset();
                        if (space != base_space) {
                            in_db.emplace(this, access_of(space), space);
                        }
                        s._txn_view = view_of(space);
                        replies.push_back(s._writer.simple_string("OK"));
                        continue;
                    }
                    replies.push_back(execute_command(s, upper, cmd));
                    // A read the transaction could not make: a reply built
                    // around it is not the transaction's.
                    if (auto failed = view.failure()) {
                        std::rethrow_exception(failed);
                    }
                    for (const auto& [space, v] : others) {
                        if (auto failed = v->failure()) {
                            std::rethrow_exception(failed);
                        }
                    }
                }
            } catch (...) {
                done();
                throw;
            }
            done();
            in_db.reset();
            if (auto refused = stage_txn_writes(s, coordinator, view)) {
                coordinator.rollback();
                return *refused;
            }
            for (const auto& [space, v] : others) {
                const redis_gateway_detail::database_scope there(this, access_of(space), space);
                if (auto refused =
                        stage_txn_writes(s, coordinator, *v, redis_space_keyspace(space))) {
                    coordinator.rollback();
                    return *refused;
                }
            }

            auto outcome = coordinator.commit();
            // A watched key that changed fails one of two ways: read
            // validation (`read_conflict`), or, when the MULTI also writes
            // that key, first-committer-wins finding a version newer than
            // the WATCH (`write_conflict` with no holder). Both mean what
            // Redis means by a null array: a watched key changed, nothing
            // applied. A conflict with a live holder is not this: that is
            // a lock, already retried, and keeps its error.
            const bool watched_changed =
                outcome._reason == txn_abort_reason::read_conflict ||
                (outcome._reason == txn_abort_reason::write_conflict &&
                 !outcome._holder.has_value() && outcome._conflict_key.has_value() &&
                 watched.contains(*outcome._conflict_key));
            if (!watched.empty() && outcome._kind == txn_outcome_kind::aborted && watched_changed) {
                ++_stats._txn_aborted;
                emit("redis.txn.aborted", "watch");
                return s._writer.null_array();
            }
            if (auto e = outcome_error(s, outcome); !e.empty()) {
                return e;
            }
            s._db = db;
            const auto account = [&](const redis_txn_view& v) {
                for (const auto& [key, entry] : v.writes()) {
                    if (entry) {
                        ++_stats._writes;
                    } else {
                        ++_stats._deletes;
                    }
                    if (auto desc = data().route(key)) {
                        if (entry) {
                            touch_lru(desc->group_id(), key);
                        } else {
                            forget_lru(desc->group_id(), key);
                        }
                    }
                }
            };
            account(view);
            for (const auto& [space, v] : others) {
                const redis_gateway_detail::database_scope there(this, access_of(space), space);
                account(*v);
            }
            return s._writer.array(replies);

        } catch (const std::exception& e) {
            return s._writer.error(std::string("ERR transaction failed: ") + e.what() + ", retry");
        }
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::make_txn_view(coordinator_type& coordinator,
                                                           txn_client& client) -> redis_txn_view {
    return redis_txn_view([&coordinator, &client](const std::string& key) {
        auto value = coordinator.get(key);
        if (!value) {
            return redis_txn_view::entry_handle{};
        }
        if (auto entry = client.entry_of(key)) {
            return entry;
        }
        // A shard that answered without the typed extension: a string
        // whose deadline that gateway does not say.
        auto entry = std::make_shared<redis_kv_value_entry>();
        entry->_value = std::move(*value);
        return redis_txn_view::entry_handle{std::move(entry)};
    });
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::stage_txn_writes(
    session& s, coordinator_type& coordinator, const redis_txn_view& view,
    std::optional<redis_keyspace> foreign_space) -> std::optional<std::string> {
    const auto now = now_ms();
    for (const auto& [key, entry] : view.writes()) {
        if (entry && redis_entry_type(*entry) != redis_value_type::string) {
            // A collection commits as `KYTHIRA.INSTALL`, an `exec` record
            // only a group past the gate applies. A group with no replica
            // here is checked by the commands that made the collection.
            if (auto refused = format_refusal(s, key, k_redis_typed_values_level)) {
                return refused;
            }
        }
        // Another database's view (task 44) names its keys bare; the
        // transaction names them in their key space.
        coordinator.put(foreign_space ? redis_txn_keyspace::foreign(*foreign_space, key) : key,
                        redis_txn_write_record(key, entry, now));
    }
    return std::nullopt;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::txn_view_exec(session& s, std::string_view name,
                                                           const std::string& key,
                                                           redis_command_id id,
                                                           const std::vector<std::string>& args,
                                                           const std::string& mutable_bits)
    -> std::string {
    const auto t = now_ms();
    const auto record = make_redis_exec_record(key, static_cast<std::uint16_t>(id), args, t,
                                               _config._immutable_values, mutable_bits);
    auto reply = apply_redis_exec(*s._txn_view, record, t);
    if (!reply) {
        return s._writer.error("ERR unknown command id " +
                               std::to_string(static_cast<unsigned>(id)));
    }
    if (reply->is_error() && reply->_text.rfind("ERR value conflict", 0) == 0) {
        ++_stats._value_conflicts;
        emit("redis.value_conflicts", name);
    }
    return render_redis_reply(*reply, s._writer.version());
}

/// `MSET` and `MGET` against a transaction's view. `MSET` under
/// `_immutable_values` refuses the whole command when a key outside the
/// user's mutable prefixes holds other bytes, as outside a transaction.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::txn_view_mset_mget(session& s, std::string_view upper,
                                                                const resp_command& cmd)
    -> std::string {
    auto& view = *s._txn_view;
    const auto t = now_ms();
    const auto live = [&](const redis_txn_view::entry_handle& e) {
        return e && (e->_expire_at_ms == 0 || e->_expire_at_ms > t);
    };
    if (upper == "MGET") {
        std::vector<std::string> out;
        for (std::size_t i = 1; i < cmd._argv.size(); ++i) {
            auto e = view.find(cmd._argv[i]);
            // As Redis: a key holding another type reads as nil.
            if (live(e) && redis_entry_type(*e) == redis_value_type::string) {
                out.push_back(s._writer.bulk(std::span<const std::byte>(e->_value)));
            } else {
                out.push_back(s._writer.null());
            }
        }
        return s._writer.array(out);
    }
    if (cmd._argv.size() < 3 || cmd._argv.size() % 2 == 0) {
        return s._writer.error("ERR wrong number of arguments for 'mset' command");
    }
    for (std::size_t i = 2; i < cmd._argv.size(); i += 2) {
        if (cmd._argv[i].size() > _config._max_value_bytes) {
            ++_stats._oversize_rejections;
            return s._writer.error("ERR value exceeds the configured maximum of " +
                                   std::to_string(_config._max_value_bytes) + " bytes");
        }
    }
    if (_config._immutable_values) {
        for (std::size_t i = 1; i < cmd._argv.size(); i += 2) {
            const auto& key = cmd._argv[i];
            if (redis_acl::key_is_mutable(*s._identity, key)) {
                continue;
            }
            auto e = view.find(key);
            if (live(e) && (redis_entry_type(*e) != redis_value_type::string ||
                            redis_gateway_detail::to_string(e->_value) != cmd._argv[i + 1])) {
                ++_stats._value_conflicts;
                return s._writer.error("ERR value conflict for an existing key");
            }
        }
    }
    for (std::size_t i = 1; i < cmd._argv.size(); i += 2) {
        view.put(cmd._argv[i], redis_gateway_detail::to_bytes(cmd._argv[i + 1]), 0);
    }
    return s._writer.simple_string("OK");
}

/// `KYTHIRA.TXN SEND <envelope> <key>...` and `KYTHIRA.TXN READ <key>`: the
/// coordinator's hop to a shard leader's gateway (Requirement 11.5). Only on
/// a connection authenticated as the internal identity, and never forwarded
/// again: a gateway that does not lead the shard answers with the retry
/// error and the sender asks again.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_internal_txn(session& s,
                                                                 const resp_command& cmd)
    -> std::string {
    if (!s._internal) {
        audit(s, "KYTHIRA.TXN", "internal command from a client");
        return s._writer.error("NOPERM KYTHIRA.TXN is internal to the gateways");
    }
    if (cmd._argv.size() < 3) {
        return s._writer.error("ERR wrong number of arguments for 'kythira.txn' command");
    }
    const auto sub = resp_to_upper(cmd._argv[1]);
    if constexpr (!k_transactional) {
        return s._writer.error("ERR transactions are not built in");
    } else {
        if (sub == "READ" || sub == "SEND") {
            if (auto refused = unnamed_keyspace_refusal(s)) {
                return *refused;
            }
        }
        if (sub == "READ") {
            if (cmd._argv.size() != 3) {
                return s._writer.error("ERR wrong number of arguments for 'kythira.txn' command");
            }
            auto local = txn_read_local(data().keyspace(), cmd._argv[2]);
            if (!local) {
                return s._writer.error("ERR shard has no reachable leader, retry");
            }
            return s._writer.bulk(
                redis_gateway_detail::encode_txn_read(local->_read, local->_entry.get()));
        }
        if (sub == "TS") {
            // Tier 2: timestamps from this host's oracle, never forwarded.
            std::size_t n = 0;
            const auto& arg = cmd._argv[2];
            if (cmd._argv.size() != 3 ||
                std::from_chars(arg.data(), arg.data() + arg.size(), n).ec != std::errc{} ||
                n == 0) {
                return s._writer.error("ERR wrong arguments for 'kythira.txn ts'");
            }
            try {
                auto range = data().allocate_timestamps(n, _config._command_timeout).get();
                return s._writer.bulk(redis_gateway_detail::encode_timestamp_range(range));
            } catch (const shard_not_leader_exception<group_id_type, node_id_type>&) {
                return s._writer.error("ERR not the timestamp oracle's leader, retry");
            } catch (const std::exception& e) {
                return s._writer.error(std::string("ERR timestamp oracle: ") + e.what() +
                                       ", retry");
            }
        }
        if (sub == "READAT") {
            // Tier 2: `READAT <ts> <key>`, on this replica only.
            std::uint64_t ts = 0;
            const auto& arg = cmd._argv[2];
            if (cmd._argv.size() != 4 ||
                std::from_chars(arg.data(), arg.data() + arg.size(), ts).ec != std::errc{}) {
                return s._writer.error("ERR wrong arguments for 'kythira.txn readat'");
            }
            try {
                auto local = txn_read_at_local(cmd._argv[3], ts, _config._command_timeout);
                if (!local) {
                    return s._writer.error("ERR shard has no reachable leader, retry");
                }
                return s._writer.bulk(
                    redis_gateway_detail::encode_txn_read(local->_read, local->_entry.get()));
            } catch (const snapshot_too_old_exception& e) {
                return s._writer.error(std::string(redis_gateway_detail::k_too_old_prefix) +
                                       std::to_string(e.start_ts()) + " " +
                                       std::to_string(e.safe_point()));
            }
        }
        if (sub == "READFROM") {
            // Task 33: `READFROM <keyspace> <key>`, the key in that host's
            // own frame, on this replica only.
            const auto ks =
                cmd._argv.size() == 4 ? parse_redis_keyspace(cmd._argv[2]) : std::nullopt;
            auto* d = ks ? data_of(*ks) : nullptr;
            if (d == nullptr) {
                return s._writer.error("ERR wrong arguments for 'kythira.txn readfrom'");
            }
            auto local = txn_read_local_on(*d, cmd._argv[3]);
            if (!local) {
                return s._writer.error("ERR shard has no reachable leader, retry");
            }
            return s._writer.bulk(
                redis_gateway_detail::encode_txn_read(local->_read, local->_entry.get()));
        }
        if (sub == "READMANY") {
            // `READMANY <keyspace> <key>...`: READFROM for many keys, on this
            // replica only. All or nothing: a key whose shard this node
            // does not lead makes the retry error, and the sender reads the
            // keys one by one.
            const auto ks =
                cmd._argv.size() >= 4 ? parse_redis_keyspace(cmd._argv[2]) : std::nullopt;
            auto* d = ks ? data_of(*ks) : nullptr;
            if (d == nullptr) {
                return s._writer.error("ERR wrong arguments for 'kythira.txn readmany'");
            }
            std::vector<std::string> reads;
            reads.reserve(cmd._argv.size() - 3);
            for (std::size_t i = 3; i < cmd._argv.size(); ++i) {
                auto local = txn_read_local_on(*d, cmd._argv[i]);
                if (!local) {
                    return s._writer.error("ERR shard has no reachable leader, retry");
                }
                reads.push_back(
                    redis_gateway_detail::encode_txn_read(local->_read, local->_entry.get()));
            }
            return s._writer.bulk(redis_gateway_detail::encode_txn_reads(reads));
        }
        if (sub == "SEND" || sub == "SENDTO") {
            // `SEND <envelope> <key>...`, or task 33's `SENDTO <keyspace>
            // <envelope> <key>...` for the other keyspace's host, the
            // envelope and keys in that host's own frame.
            const bool to = sub == "SENDTO";
            const std::size_t at = to ? 3 : 2;
            if (cmd._argv.size() < at + 2) {
                return s._writer.error("ERR wrong number of arguments for 'kythira.txn' command");
            }
            const auto ks =
                to ? parse_redis_keyspace(cmd._argv[2]) : std::optional(data().keyspace());
            auto* d = ks ? data_of(*ks) : nullptr;
            if (d == nullptr) {
                return s._writer.error("ERR no host here serves that keyspace, retry");
            }
            if (to) {
                if (auto refused = source_keyspace_refusal(
                        s, *ks,
                        redis_envelope_only_moves_out(
                            redis_gateway_detail::to_bytes(cmd._argv[at])))) {
                    return *refused;
                }
            }
            std::vector<std::string> keys(cmd._argv.begin() + static_cast<std::ptrdiff_t>(at + 1),
                                          cmd._argv.end());
            try {
                auto f = d->propose_txn(keys, redis_gateway_detail::to_bytes(cmd._argv[at]),
                                        _config._command_timeout);
                if (!f.wait(_config._command_timeout)) {
                    return s._writer.error("ERR timeout submitting to shard, retry");
                }
                auto applied = std::move(f).get();
                note_written(keys);
                return s._writer.bulk(std::span<const std::byte>(applied));
            } catch (
                const shard_epoch_mismatch_exception<group_id_type, std::string, node_id_type>& e) {
                return s._writer.error(std::string("KYTHIRA.MOVED ") + e.what());
            } catch (const shard_not_leader_exception<group_id_type, node_id_type>&) {
                return s._writer.error("ERR shard has no reachable leader, retry");
            } catch (const unknown_shard_exception<group_id_type>&) {
                return s._writer.error("ERR shard has no reachable leader, retry");
            } catch (const std::exception& e) {
                return s._writer.error(std::string("ERR transaction op failed: ") + e.what());
            }
        }
        return s._writer.error("ERR unknown KYTHIRA.TXN subcommand '" + cmd._argv[1] + "'");
    }
}

/// `KYTHIRA.DATA ROUTE <key>`, `ROUTES <range>` and `PROPOSE <group>
/// <version> <conf_version> <entry>`: the data-layer API of a node with a
/// replica (Requirement 18.4). Only on a connection authenticated as the
/// internal identity. A refusal is answered, never forwarded (Requirement
/// 18.3): the caller makes every hop. Each answer is a bulk string in
/// redis_data_wire.hpp's encoding; a RESP error means the call itself was
/// malformed.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::peer_role_refusal(session& s, std::string_view upper)
    -> std::optional<std::string> {
    if (!s._internal) {
        return std::nullopt;
    }
    // Requirement 19.2: authenticated calls need `gateway`; the data-layer
    // API, transaction messages and whole commands a co-located peer
    // forwards need `front_end` or `data`, or `migration`: a migration
    // node's workers use the data-layer API, and their job records are
    // catalog writes through it (redis-migration-tooling Requirement 8.2).
    // A session the internal secret authenticated has the roles the secret
    // implies.
    const auto roles = s._peer_roles.value_or(layers::role_set{layers::role::data});
    if (upper == "KYTHIRA.MEMBERS") {
        return std::nullopt;  // every member announces itself (task 18)
    }
    const auto needed = upper == "KYTHIRA.CALL"
                            ? layers::role_set{layers::role::gateway}
                            : layers::role_set{layers::role::front_end, layers::role::data,
                                               layers::role::migration};
    if (roles.intersects(needed)) {
        return std::nullopt;
    }
    audit(s, upper, "caller's layer roles " + roles.to_string() + " lack " + needed.to_string());
    return s._writer.error("NOPERM a caller with the layer roles " + roles.to_string() +
                           " may not send " + std::string(upper) + " (it needs " +
                           needed.to_string() + ")");
}

/// `KYTHIRA.CALL <state> <command> <arg>...` (task 17): the gateway holds
/// the connection, the front end runs one command as that connection and
/// keeps nothing, so the next call can go to any front end.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_call(session& s, const resp_command& cmd)
    -> std::string {
    if (!s._internal) {
        audit(s, "KYTHIRA.CALL", "internal command from a client");
        return s._writer.error("NOPERM KYTHIRA.CALL is internal to the gateways");
    }
    if (!_config._layer_roles.has(layers::role::front_end)) {
        return s._writer.error("ERR this node runs no front end (KYTHIRA_REDIS_ROLES=" +
                               _config._layer_roles.to_string() + ")");
    }
    if (cmd._argv.size() < 3) {
        return s._writer.error("ERR wrong number of arguments for 'kythira.call' command");
    }
    auto state = redis_call_wire::decode_state(cmd._argv[1]);
    if (!state || (state->isolation && *state->isolation > 3)) {
        return s._writer.error("ERR malformed connection state for 'kythira.call'");
    }
    session c;
    c._writer.set_version(state->resp_version);
    // The front end's own ACL decides the user's role and key scopes; the
    // gateway only vouches for who authenticated.
    c._identity = _acl.identity_of(state->user);
    if (!c._identity && _acl.empty() && _config._allow_anonymous && state->user == "anonymous") {
        c._identity = redis_anonymous_identity();
    }
    if (!c._identity || state->user == _config._internal_user) {
        audit(s, "KYTHIRA.CALL", "unknown or disabled user '" + state->user + "'");
        return s._writer.error("NOAUTH the connection's user is not an enabled ACL user here");
    }
    c._source = s._source + " (call)";
    c._rate_key = s._rate_key;
    if (state->isolation) {
        c._isolation = static_cast<txn_isolation>(*state->isolation);
    }
    c._in_multi = state->in_multi;
    c._multi_failed = state->multi_failed;
    c._watch_ts = state->watch_ts;
    c._watched.insert(state->watched.begin(), state->watched.end());
    for (auto& argv : state->queued) {
        c._queued.push_back(resp_command{std::move(argv)});
    }
    const auto queued_before = c._queued.size();
    resp_command inner;
    inner._argv.assign(cmd._argv.begin() + 2, cmd._argv.end());
    const auto upper = resp_to_upper(inner._argv[0]);

    redis_call_wire::call_answer answer;
    // A draining front end counts its calls, so it reports itself drained
    // only once none is running (task 18).
    ++_stats._calls_in_flight;
    ++_stats._front_end_calls_served;
    try {
        answer.reply = execute_command(c, upper, inner);
    } catch (...) {
        --_stats._calls_in_flight;
        throw;
    }
    --_stats._calls_in_flight;
    answer.queued = c._queued.size() > queued_before;
    answer.state.user = state->user;
    answer.state.resp_version = static_cast<std::uint8_t>(c._writer.version());
    if (c._isolation) {
        answer.state.isolation = static_cast<std::uint8_t>(*c._isolation);
    }
    answer.state.in_multi = c._in_multi;
    answer.state.multi_failed = c._multi_failed;
    answer.state.watch_ts = c._watch_ts;
    answer.state.watched.assign(c._watched.begin(), c._watched.end());
    return s._writer.bulk(redis_call_wire::encode_answer(answer));
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_data(session& s, const resp_command& cmd)
    -> std::string {
    if (!s._internal) {
        audit(s, "KYTHIRA.DATA", "internal command from a client");
        return s._writer.error("NOPERM KYTHIRA.DATA is internal to the gateways");
    }
    if (cmd._argv.size() < 3) {
        return s._writer.error("ERR wrong number of arguments for 'kythira.data' command");
    }
    // The scan family's pages and the usage walk (tasks 12-13) share the
    // command name with the data-layer API.
    if (const auto first = resp_to_upper(cmd._argv[1]); first == "PAGE" || first == "USAGE") {
        return handle_internal_page(s, cmd);
    }
    // The catalog group's calls (task 23) answer before the data layer has
    // loaded, and on nodes without it.
    if (resp_to_upper(cmd._argv[1]) == "CATALOG") {
        return handle_catalog_data(s, cmd);
    }
    if (!data().running()) {
        return s._writer.error("LOADING Kythira is loading the dataset in memory");
    }
    const auto sub = resp_to_upper(cmd._argv[1]);
    if (sub == "WATCH" || sub == "WOKEN") {
        return handle_block_data(s, cmd);
    }
    if (sub == "TRACK" || sub == "TRACKRENEW" || sub == "TRACKPREFIX") {
        return handle_track_data(s, cmd);
    }
    // A node without `data` answers for no group: one that left the data
    // layer (task 19) has an empty host, and its empty route table would
    // replace a caller's good routes. The caller asks another data node.
    // WATCH and WOKEN come first: a front end without data takes its
    // blocked clients' wakes from the group leaders that way.
    if (!_config._layer_roles.has(layers::role::data)) {
        return s._writer.error("TRYAGAIN this node holds no data; ask a data node");
    }
    if (sub == "SSUBSCRIBE" || sub == "SPUBLISH") {
        return handle_shard_data(s, cmd);
    }
    // The data-layer calls, each with an optional last argument naming the
    // keyspace's host: a front end running both names it (task 33).
    const bool layer_call = sub == "ROUTE" || sub == "ROUTES" || sub == "PROPOSE" || sub == "READ";
    const std::size_t args = sub == "PROPOSE" ? 6 : sub == "READ" ? 4 : 3;
    auto* host = &data();
    if (layer_call) {
        if (cmd._argv.size() != args && cmd._argv.size() != args + 1) {
            return s._writer.error("ERR wrong number of arguments for 'kythira.data' command");
        }
        if (cmd._argv.size() == args) {
            if (auto refused = unnamed_keyspace_refusal(s)) {
                return *refused;
            }
        } else {
            const auto ks = parse_redis_keyspace(cmd._argv.back());
            if (!ks) {
                return s._writer.error("ERR unknown keyspace for 'kythira.data'");
            }
            host = data_of(*ks);
            if (host == nullptr) {
                return s._writer.error("ERR keyspace " + cmd._argv.back() +
                                       " is not served here, retry");
            }
            if (sub == "PROPOSE" || sub == "READ") {
                if (auto refused = source_keyspace_refusal(s, *ks, false)) {
                    return *refused;
                }
            }
        }
    }
    // Groups cover the whole keyspace, so no row means this node knows
    // none yet (a data node that joined and was not added to a group):
    // the same refusal as above, not an answer that no group owns it.
    auto route_answer = [&](auto rows) {
        if (rows.empty()) {
            return s._writer.error("TRYAGAIN this node knows no route for that range yet");
        }
        return s._writer.bulk(redis_data_wire::encode_routes(data_routes_payload(std::move(rows))));
    };
    if (sub == "ROUTE") {
        return route_answer(host->route_row(cmd._argv[2]));
    }
    if (sub == "ROUTES") {
        auto range = redis_data_wire::decode_range(cmd._argv[2]);
        if (!range) {
            return s._writer.error("ERR malformed range for 'kythira.data routes'");
        }
        return route_answer(host->routes(*range));
    }
    if (sub == "PROPOSE") {
        return s._writer.bulk(data_propose(*host, cmd));
    }
    if (sub == "READ") {
        auto mode = redis_data_wire::parse_read_mode(resp_to_upper(cmd._argv[2]));
        if (!mode) {
            return s._writer.error("ERR unknown read mode for 'kythira.data read'");
        }
        return s._writer.bulk(data_read(*host, *mode, cmd._argv[3]));
    }
    return s._writer.error("ERR unknown KYTHIRA.DATA subcommand '" + cmd._argv[1] + "'");
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::data_routes_payload(
    std::vector<typename Host::descriptor_type> routes)
    -> redis_data_wire::routes_payload<group_id_type, node_id_type> {
    redis_data_wire::routes_payload<group_id_type, node_id_type> out;
    std::set<node_id_type> seen;
    auto add = [&](const node_id_type& n) {
        if (!seen.insert(n).second) {
            return;
        }
        if (auto endpoint = forward_endpoint(n)) {
            out.addresses.emplace_back(n, std::move(*endpoint));
        }
    };
    for (const auto& d : routes) {
        for (const auto& v : d._voters) {
            add(v);
        }
        for (const auto& l : d._learners) {
            add(l);
        }
        if (d._leader_hint) {
            add(*d._leader_hint);
        }
    }
    out.routes = std::move(routes);
    return out;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::data_propose(redis_data_access<Host>& d,
                                                          const resp_command& cmd) -> std::string {
    using redis_data_wire::propose_status;
    std::uint64_t group = 0;
    shard_epoch epoch{};
    auto number = [](const std::string& a, std::uint64_t& v) {
        return std::from_chars(a.data(), a.data() + a.size(), v).ec == std::errc{};
    };
    if (!number(cmd._argv[2], group) || !number(cmd._argv[3], epoch._version) ||
        !number(cmd._argv[4], epoch._conf_version)) {
        return redis_data_wire::encode_propose_status(propose_status::failed,
                                                      "malformed group or epoch");
    }
    const auto group_id = static_cast<group_id_type>(group);
    // A refusal that only says "not now" (a split or merge in flight, this
    // replica's epoch behind the caller's): name this node as the leader to
    // ask again, after the caller's pause.
    auto again = [&d] {
        return redis_data_wire::encode_propose_not_leader(std::optional<node_id_type>{d.self()});
    };
    try {
        auto f = d.propose_to(group_id, epoch, redis_gateway_detail::to_bytes(cmd._argv[5]),
                              _config._command_timeout);
        if (!f.wait(_config._command_timeout)) {
            return redis_data_wire::encode_propose_status(propose_status::timeout);
        }
        const auto result = std::move(f).get();
        note_written_entry(redis_gateway_detail::to_bytes(cmd._argv[5]));
        if (_notify_flags.load(std::memory_order_relaxed) != 0) {
            notify_committed(redis_gateway_detail::to_bytes(cmd._argv[5]), result);
        }
        return redis_data_wire::encode_propose_ok(
            std::string_view(reinterpret_cast<const char*>(result.data()), result.size()));
    } catch (const shard_epoch_mismatch_exception<group_id_type, std::string, node_id_type>& e) {
        return redis_data_wire::encode_propose_stale(data_routes_payload(e.current_descriptors()));
    } catch (const cross_shard_command_exception<group_id_type, std::string>& e) {
        // The entry's key left the group (a split the caller has not seen).
        auto routes = d.route_row(e.key());
        if (routes.empty()) {
            return redis_data_wire::encode_propose_status(propose_status::unrouted);
        }
        return redis_data_wire::encode_propose_stale(data_routes_payload(std::move(routes)));
    } catch (const shard_not_leader_exception<group_id_type, node_id_type>& e) {
        return redis_data_wire::encode_propose_not_leader(e.leader_hint());
    } catch (const unknown_shard_exception<group_id_type>&) {
        return redis_data_wire::encode_propose_status(propose_status::unknown_group);
    } catch (const unrouted_key_exception<std::string>&) {
        return redis_data_wire::encode_propose_status(propose_status::unrouted);
    } catch (const key_locked_exception<std::string>& e) {
        return redis_data_wire::encode_propose_locked(e.key(), e.holder(), e.primary());
    } catch (const shard_busy_exception<group_id_type>&) {
        return again();
    } catch (const shard_merging_exception<group_id_type>&) {
        return again();
    } catch (const shard_epoch_ahead_exception<group_id_type>&) {
        return again();
    } catch (const std::exception& e) {
        return redis_data_wire::encode_propose_status(propose_status::failed, e.what());
    }
}

/// A read on this node's own replica, never another node's (Requirement
/// 18.3): the front end that asked makes every hop. The same lookup a
/// co-located `GET` makes (redis_data_access.hpp), so the reply bytes match
/// whichever layout serves them (Requirement 18.6). The deadline travels
/// with the value: the front end decides expiry on its clock, as a
/// co-located node does on its own.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::data_read(redis_data_access<Host>& d,
                                                       redis_data_wire::read_mode mode,
                                                       const std::string& key) -> std::string {
    using redis_data_wire::read_status;
    auto& local = d.local();
    auto read = [&](auto&& barrier) {
        return local.read(key, mode == redis_data_wire::read_mode::any_replica,
                          std::forward<decltype(barrier)>(barrier));
    };
    auto outcome =
        mode == redis_data_wire::read_mode::linearizable
            // read_local()'s no-op: a sweep naming the key with deadline 0.
            ? read([&] {
                  try {
                      auto f = local.propose(
                          key, encode_redis_kv_command(redis_kv_sweep_command{{{key, 0}}}),
                          _config._command_timeout);
                      if (!f.wait(_config._command_timeout)) {
                          return false;
                      }
                      (void)std::move(f).get();
                      return true;
                  } catch (const std::exception&) {
                      return false;
                  }
              })
            : read(nullptr);
    switch (outcome._status) {
        case redis_data_status::ok:
            break;
        case redis_data_status::loading:
            return redis_data_wire::encode_read_status(read_status::loading);
        case redis_data_status::unrouted:
            return redis_data_wire::encode_read_status(read_status::unrouted);
        case redis_data_status::barrier_failed:
            return redis_data_wire::encode_read_status(read_status::barrier_failed);
        case redis_data_status::not_replicated:
            return redis_data_wire::encode_read_elsewhere(read_status::not_replicated,
                                                          outcome._leader);
        case redis_data_status::no_leader:
            return redis_data_wire::encode_read_elsewhere(read_status::not_leader, outcome._leader);
    }
    if (!outcome._entry) {
        return redis_data_wire::encode_read_miss();
    }
    auto bytes = value_access::read(outcome._context, *outcome._entry);
    if (!bytes) {
        return redis_data_wire::encode_read_miss();  // as read_local(): unvouched bytes
    }
    const auto view = bytes->view();
    const std::string_view value(reinterpret_cast<const char*>(view.data()), view.size());
    if constexpr (!k_string_only_store) {
        // A hash, set or list travels whole, so the front end evaluates the
        // typed read as a co-located one would.
        if (const auto type = redis_entry_type(*outcome._entry); type != redis_value_type::string) {
            std::vector<std::byte> body;
            redis_kv_detail::put_collection_body(body, *outcome._entry);
            return redis_data_wire::encode_read_value(
                outcome._entry->_expire_at_ms, value, static_cast<std::uint8_t>(type),
                std::string_view(reinterpret_cast<const char*>(body.data()), body.size()));
        }
    }
    return redis_data_wire::encode_read_value(outcome._entry->_expire_at_ms, value);
}

// ─────────────────────────────────────────────────────────────────────────────
// keyspace migration (.kiro/specs/redis-general-data-types/ task 33)
// ─────────────────────────────────────────────────────────────────────────────

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::unnamed_keyspace_refusal(session& s)
    -> std::optional<std::string> {
    if (!_other_data) {
        return std::nullopt;
    }
    const auto serving = serving_keyspace();
    if (moving_from()) {
        return s._writer.error(
            "TRYAGAIN a keyspace migration is running; front ends without data wait for it "
            "to finish");
    }
    if (serving != _data.keyspace()) {
        return s._writer.error("TRYAGAIN the cluster serves the " +
                               std::string(redis_keyspace_name(serving)) +
                               " keyspace now; restart front ends with KYTHIRA_REDIS_KEYSPACE=" +
                               std::string(redis_keyspace_name(serving)));
    }
    return std::nullopt;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::source_keyspace_refusal(session& s, redis_keyspace ks,
                                                                     bool moves_out)
    -> std::optional<std::string> {
    if (!_other_data || moves_out || moving_from() != ks ||
        !_keyspace_moves_allowed.load(std::memory_order_acquire)) {
        return std::nullopt;
    }
    return s._writer.error("TRYAGAIN the " + std::string(redis_keyspace_name(ks)) +
                           " keyspace's keys are moving out; serve the target");
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::keyspace_sync(bool force) -> void {
    namespace kp = redis_keyspace_plan;
    // The node's own hosts, whichever database the calling command is in
    // (task 44): under a database's scope `ordered` names that database's
    // host, which must never become the serving one.
    const redis_gateway_detail::database_scope node_wide(nullptr, nullptr, 0);
    // A front end without data reads the catalog through the data nodes,
    // its copy refreshed once it is older than the catalog's maximum age.
    if (!_other_data) {
        return;
    }
    auto& cat = catalog();
    if (!_config._catalog) {
        (void)cat.read(_config._catalog_max_age);
    }
    const auto version = cat.version();
    std::lock_guard lock(_keyspace_mu);
    if (version == 0 || (!force && version == _keyspace_seen)) {
        return;
    }
    const auto st = cat.read(_config._catalog_max_age);
    if (!st) {
        return;
    }
    const auto plan = kp::read_plan(
        [&st](const char* name) { return st->get(redis_catalog::section::keyspace, name); },
        _data.keyspace());
    // This node's replicas of the target's groups, before anything is
    // served there.
    if (plan._target) {
        auto& host = data_of(*plan._target)->host();
        const auto self = node_id_traits<node_id_type>::to_text(_data.self());
        for (const auto& g : plan._groups) {
            if (std::find(g._voters.begin(), g._voters.end(), self) == g._voters.end() ||
                host.has_group(g._id)) {
                continue;
            }
            typename Host::descriptor_type d;
            d._group_id = g._id;
            d._range = shard_range<std::string>{._start = g._start, ._end = g._end};
            for (const auto& v : g._voters) {
                if (auto id = node_id_traits<node_id_type>::from_text(v)) {
                    d._voters.push_back(*id);
                }
            }
            try {
                host.create_group(d);
                _logger.log(log_level::info, "redis keyspace: founded a target group",
                            {{"group", std::to_string(g._id)},
                             {"keyspace", std::string(redis_keyspace_name(*plan._target))}});
            } catch (const std::exception& e) {
                _logger.log(log_level::warning, "redis keyspace: could not found a target group",
                            {{"group", std::to_string(g._id)}, {"error", e.what()}});
                return;  // retried on the next pass
            }
        }
    }
    // A cut-over's emptied groups, on whichever host is not serving.
    if (!plan._target) {
        for (auto* d : {&_data, _other_data.get()}) {
            if (d->keyspace() == plan._active) {
                continue;
            }
            for (const auto id : plan._retired) {
                if (d->host().has_group(id)) {
                    std::ignore = d->host().destroy_group(id, tombstone_reason::admin);
                }
            }
        }
    }
    // Moves start only once every gateway has switched (copying), so no
    // gateway still writes a key in the source when it moves.
    _keyspace_moves_allowed.store(
        plan._target && (plan._phase == kp::phase::copying || plan._phase == kp::phase::paused),
        std::memory_order_release);
    serve_keyspace(plan.serving(), plan.source());
    _keyspace_copying.store(plan._target && plan._phase == kp::phase::copying,
                            std::memory_order_release);
    _keyspace_seen = st->_version;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::run_copier() -> std::size_t {
    const auto source = moving_from();
    if (!source || !_keyspace_copying.load(std::memory_order_acquire)) {
        return 0;
    }
    auto* d = data_of(*source);
    if (d == nullptr || !d->running()) {
        return 0;
    }
    std::size_t moved = 0;
    const auto now = now_ms();
    for (const auto& group : d->local_groups()) {
        auto* node = d->local_replica(group);
        auto desc = d->local_route(group);
        if (node == nullptr || !node->is_leader() || !desc) {
            continue;
        }
        // The first keys left: those moved are gone, so each pass starts
        // again at the front.
        std::vector<std::pair<std::string, std::uint64_t>> keys;
        node->with_state_machine([&](auto& sm) {
            redis_gateway_detail::kv_of(sm).scan_keys(
                "", std::nullopt, [&](const std::string& key, std::uint64_t expire, auto) {
                    keys.emplace_back(key, expire);
                    return keys.size() < _config._sweep_batch;
                });
        });
        redis_kv_sweep_command sweep;
        for (const auto& [key, expire] : keys) {
            if (expire != 0 && expire <= now) {
                sweep._entries.push_back({key, expire});
                continue;
            }
            try {
                moved += move_key(key) ? 1 : 0;
            } catch (const std::exception& e) {
                _logger.log(log_level::debug, "redis keyspace: a move did not commit",
                            {{"error", e.what()}});
            }
        }
        if (!sweep._entries.empty()) {
            try {
                auto f = d->propose_to(group, desc->epoch(), encode_redis_kv_command(sweep),
                                       _config._command_timeout);
                if (f.wait(_config._command_timeout)) {
                    (void)std::move(f).get();
                }
            } catch (const std::exception& e) {
                _logger.log(log_level::debug, "redis keyspace: source sweep failed",
                            {{"error", e.what()}});
            }
        }
    }
    const auto at = std::chrono::steady_clock::now();
    if (at - _keyspace_checked >= std::chrono::seconds{1}) {
        _keyspace_checked = at;
        maybe_cut_over();
    }
    return moved;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::keyspace_keys(redis_keyspace ks)
    -> std::optional<std::uint64_t> {
    auto* d = data_of(ks);
    // A front end without data knows no group's count, and its empty host
    // would read as an empty keyspace: only data nodes count (and cut over).
    if (d == nullptr || d->remote() != nullptr) {
        return std::nullopt;
    }
    std::uint64_t total = 0;
    for (const auto& r : d->all_routes()) {
        if (d->local_replica(r.group_id()) != nullptr) {
            total += d->with_local_state_machine(r.group_id(), [](auto& sm, const auto&) {
                          return static_cast<std::uint64_t>(
                              redis_gateway_detail::kv_of(sm).approximate_key_count());
                      }).value_or(0);
            continue;
        }
        const auto to = d->leader_of(d->key_in(r));
        if (!to || *to == d->self()) {
            return std::nullopt;
        }
        auto reply =
            call_peer(*to, {"KYTHIRA.KEYSPACE", "COUNT", std::string(redis_keyspace_name(ks)),
                            std::to_string(r.group_id())});
        if (!reply || reply->empty() || reply->front() != ':') {
            return std::nullopt;
        }
        try {
            total += std::stoull(reply->substr(1));
        } catch (const std::exception&) {
            return std::nullopt;
        }
    }
    return total;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::maybe_cut_over() -> void {
    namespace kp = redis_keyspace_plan;
    const auto source = moving_from();
    if (!source) {
        return;
    }
    const auto left = keyspace_keys(*source);
    if (!left || *left != 0) {
        return;
    }
    auto& cat = catalog();
    const auto st = cat.read(std::chrono::milliseconds{0});
    if (!st) {
        return;
    }
    const auto plan = kp::read_plan(
        [&st](const char* name) { return st->get(redis_catalog::section::keyspace, name); },
        _data.keyspace());
    if (!plan._target || plan._phase != kp::phase::copying || plan._active != *source) {
        return;
    }
    std::vector<std::uint64_t> retired;
    for (const auto& r : data_of(*source)->all_routes()) {
        retired.push_back(r.group_id());
    }
    redis_catalog::batch b;
    b._expect = st->_version;
    using redis_catalog::delete_op;
    using redis_catalog::put_op;
    constexpr auto sec = redis_catalog::section::keyspace;
    b._ops.emplace_back(put_op{sec, "active", std::string(redis_keyspace_name(*plan._target))});
    b._ops.emplace_back(put_op{sec, "retired", kp::encode_ids(retired)});
    b._ops.emplace_back(delete_op{sec, "target"});
    b._ops.emplace_back(delete_op{sec, "state"});
    b._ops.emplace_back(delete_op{sec, "groups"});
    _logger.log(log_level::info, "redis keyspace: the source is empty; cutting over",
                {{"from", std::string(redis_keyspace_name(*source))},
                 {"to", std::string(redis_keyspace_name(*plan._target))}});
    if (auto e = keyspace_write(b)) {
        _logger.log(log_level::warning, "redis keyspace: cut-over not confirmed", {{"error", *e}});
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// databases (.kiro/specs/redis-general-data-types/ task 44)
// ─────────────────────────────────────────────────────────────────────────────

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::space_data(std::uint32_t space) noexcept
    -> redis_data_access<Host>* {
    if (space == 0) {
        return _serving.load(std::memory_order_acquire);
    }
    if (space >= redis_databases::k_max_databases) {
        return nullptr;
    }
    return _space_ptr.at(space).load(std::memory_order_acquire);
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::database_sync(bool force) -> void {
    namespace kd = redis_databases;
    if (!_config._database_host || !_config._catalog) {
        return;
    }
    auto& cat = catalog();
    const auto version = cat.version();
    std::lock_guard lock(_database_mu);
    if (version == 0 || (!force && version == _database_seen)) {
        return;
    }
    const auto st = cat.read(_config._catalog_max_age);
    if (!st) {
        return;
    }
    const auto layout = kd::read_layout(
        [&st](const std::string& name) { return st->get(redis_catalog::section::keyspace, name); });
    const auto self = node_id_traits<node_id_type>::to_text(_data.self());
    bool complete = true;
    for (std::uint32_t space = 1; space < kd::k_max_databases; ++space) {
        const auto& groups = layout._groups.at(space);
        if (!groups) {
            continue;
        }
        // The key space's host here, made on the first group it needs.
        auto* d = _space_ptr.at(space).load(std::memory_order_acquire);
        if (d == nullptr) {
            Host* host = nullptr;
            try {
                host = static_cast<Host*>(_config._database_host(space));
            } catch (const std::exception& e) {
                _logger.log(log_level::warning, "redis databases: could not make a key space host",
                            {{"space", std::to_string(space)}, {"error", e.what()}});
            }
            if (host == nullptr) {
                complete = false;
                continue;
            }
            std::lock_guard spaces(_spaces_mu);
            _spaces.push_back(std::make_unique<redis_data_access<Host>>(*host, _data.keyspace()));
            d = _spaces.back().get();
            if constexpr (k_transactional) {
                // The host's resolver reaches a primary it does not lead
                // in its own key space, as the first host's does; its
                // thread has no scope, so the forwarder sets one.
                // Its frame is its tag, so a key of another database
                // (MOVE, COPY … DB) travels named.
                const auto send = [this, d, space](const std::vector<std::string>& keys,
                                                   const std::vector<std::byte>& envelope,
                                                   std::chrono::milliseconds timeout) {
                    const redis_gateway_detail::database_scope in_space(this, d, space);
                    return txn_send(redis_space_keyspace(space), keys, envelope, timeout);
                };
                d->host().set_txn_forwarder(send);
                d->host().set_foreign_txn(
                    [](const std::string& key) { return redis_txn_keyspace::is_foreign(key); },
                    send);
                // Key space 0's host checks a primary of another database
                // the same way, once any exists (attach_keyspace set it
                // already on a node with both keyspaces).
                if (!_other_data) {
                    _data.host().set_foreign_txn(
                        [](const std::string& key) { return redis_txn_keyspace::is_foreign(key); },
                        [this, frame = _data.keyspace()](const std::vector<std::string>& keys,
                                                         const std::vector<std::byte>& envelope,
                                                         std::chrono::milliseconds timeout) {
                            return txn_send(frame, keys, envelope, timeout);
                        });
                }
                if constexpr (k_snapshot) {
                    // The oracle group is the first host's.
                    d->host().set_timestamp_forwarder(
                        [this](std::size_t n, std::chrono::milliseconds timeout) {
                            return txn_allocate_timestamps(n, timeout);
                        });
                }
            }
            _space_ptr.at(space).store(d, std::memory_order_release);
        }
        for (const auto& g : *groups) {
            if (d->host().has_group(g._id)) {
                continue;
            }
            typename Host::descriptor_type desc;
            desc._group_id = g._id;
            desc._range = shard_range<std::string>{._start = g._start, ._end = g._end};
            for (const auto& v : g._voters) {
                if (auto id = node_id_traits<node_id_type>::from_text(v)) {
                    desc._voters.push_back(*id);
                }
            }
            // A node outside the group routes to it, as database 0's
            // joined nodes do.
            if (std::find(g._voters.begin(), g._voters.end(), self) == g._voters.end()) {
                if (!d->host().resolve(g._start.value_or(std::string{}))) {
                    std::ignore = d->host().learn_descriptors({desc});
                }
                continue;
            }
            try {
                d->host().create_group(desc);
                _logger.log(log_level::info, "redis databases: founded a key space's group",
                            {{"group", std::to_string(g._id)}, {"space", std::to_string(space)}});
            } catch (const std::exception& e) {
                complete = false;
                _logger.log(log_level::warning, "redis databases: could not found a group",
                            {{"group", std::to_string(g._id)}, {"error", e.what()}});
            }
        }
    }
    for (std::uint32_t db = 0; db < kd::k_max_databases; ++db) {
        _db_space.at(db).store(layout._space.at(db), std::memory_order_release);
    }
    // A group that failed is retried on the next pass.
    if (complete) {
        _database_seen = st->_version;
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::current_database() const noexcept -> std::uint32_t {
    const auto& scope = redis_gateway_detail::t_database;
    const std::uint32_t space = scope._owner == static_cast<const void*>(this) ? scope._space : 0;
    for (std::uint32_t db = 0; db < redis_databases::k_max_databases; ++db) {
        if (_db_space.at(db).load(std::memory_order_acquire) == space) {
            return db;
        }
    }
    return 0;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::databases_served() -> std::uint32_t {
    if (!_config._database_host || !_config._catalog ||
        _serving.load(std::memory_order_acquire)->keyspace() == redis_keyspace::slot) {
        return 1;
    }
    const auto st = catalog().read(_config._catalog_max_age);
    if (!st) {
        return 1;
    }
    const auto level_text = st->get(redis_catalog::section::setting,
                                    std::string(redis_catalog::k_catalog_format_level_setting));
    const auto level =
        level_text ? redis_keyspace_plan::detail::parse_u64(*level_text) : std::nullopt;
    if (!level || *level < k_redis_database_level) {
        return 1;
    }
    return std::min(_config._databases, redis_databases::k_max_databases);
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::select_database(session& s, std::uint32_t db)
    -> std::optional<std::string> {
    namespace kd = redis_databases;
    // Founding and syncing work on the node's own hosts, not the calling
    // command's database.
    const redis_gateway_detail::database_scope node_wide(nullptr, nullptr, 0);
    if (db == 0 && database_space(0) == 0) {
        return std::nullopt;
    }
    // The slot keyspace has database 0 only, as a Redis Cluster
    // (Requirement 43.3).
    if (_serving.load(std::memory_order_acquire)->keyspace() == redis_keyspace::slot) {
        return s._writer.error("ERR SELECT is not allowed in cluster mode");
    }
    if (!_config._database_host || !_config._catalog) {
        // A front end without data, a disk-backed cache or an engine
        // node: database 0 only.
        return s._writer.error("ERR DB index is out of range");
    }
    auto& cat = catalog();
    auto st = cat.read(_config._catalog_max_age);
    if (!st) {
        return s._writer.error("ERR DB index is out of range");
    }
    const auto level_text = st->get(redis_catalog::section::setting,
                                    std::string(redis_catalog::k_catalog_format_level_setting));
    const auto level =
        level_text ? redis_keyspace_plan::detail::parse_u64(*level_text) : std::nullopt;
    if (!level || *level < k_redis_database_level) {
        return s._writer.error("ERR databases other than 0 need format level " +
                               std::to_string(k_redis_database_level) +
                               " (KYTHIRA.FORMAT UPGRADE " +
                               std::to_string(k_redis_database_level) + ")");
    }
    database_sync(false);
    const auto space = database_space(db);
    if (space == 0) {
        return std::nullopt;
    }
    const auto layout = kd::read_layout(
        [&st](const std::string& name) { return st->get(redis_catalog::section::keyspace, name); });
    if (!layout._groups.at(space)) {
        if (auto e = found_database(s, space, static_cast<std::uint16_t>(*level))) {
            return e;
        }
    }
    database_sync(true);
    if (space_data(space) == nullptr) {
        return s._writer.error("TRYAGAIN database " + std::to_string(db) +
                               " is not ready on this node yet");
    }
    return std::nullopt;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::found_database(session& s, std::uint32_t space,
                                                            std::uint16_t level)
    -> std::optional<std::string> {
    namespace kd = redis_databases;
    namespace kp = redis_keyspace_plan;
    constexpr auto sec = redis_catalog::section::keyspace;
    auto& cat = catalog();
    // One group over the whole key space, on database 0's first group's
    // voters: a database starts small, as Redis's does, and splits as
    // database 0's groups do.
    const auto routes = _data.all_routes();
    if (routes.empty()) {
        return s._writer.error("TRYAGAIN database 0 has no groups here yet, retry");
    }
    kp::group g;
    const auto local = kd::local_group_id(space, 0, 0);
    g._id = _config._keyspace_group_id ? _config._keyspace_group_id(local) : local;
    for (const auto& v : routes.front().voters()) {
        g._voters.push_back(node_id_traits<node_id_type>::to_text(v));
    }
    redis_catalog::batch b;
    b._expect = cat.version();
    b._ops.emplace_back(redis_catalog::put_op{sec, kd::space_entry(space), kp::encode_groups({g})});
    if (auto e = keyspace_write(b)) {
        // Another gateway founding it at once wins; this one uses it.
        const auto st = cat.read(std::chrono::milliseconds{0});
        if (!st || !st->get(sec, kd::space_entry(space))) {
            return s._writer.error("TRYAGAIN founding the database's key space: " + *e);
        }
    }
    database_sync(true);
    auto* d = space_data(space);
    if (d == nullptr) {
        return s._writer.error("TRYAGAIN the database's key space has no host here yet, retry");
    }
    // The group elected and gated at the cluster's level, as every group
    // a level-`level` cluster founds.
    const auto key = d->key_in(
        typename Host::descriptor_type{._group_id = g._id, ._range = shard_range<std::string>{}});
    const auto entry = encode_redis_kv_command(redis_kv_format_gate_command{key, level});
    const auto deadline = std::chrono::steady_clock::now() +
                          std::max(_config._command_timeout * 5, std::chrono::milliseconds{5000});
    while (std::chrono::steady_clock::now() < deadline) {
        try {
            auto f = d->propose(key, entry, _config._command_timeout);
            if (f.wait(_config._command_timeout)) {
                (void)std::move(f).get();
                return std::nullopt;
            }
        } catch (const std::exception&) {
        }
        if (const auto to = d->leader_of(key); to && *to != d->self()) {
            auto reply = call_peer(*to, {"KYTHIRA.INDB", std::to_string(space), "KYTHIRA.FORMAT",
                                         "GATE", std::to_string(level), key});
            if (reply && reply->rfind("+OK", 0) == 0) {
                return std::nullopt;
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{50});
    }
    return s._writer.error("TRYAGAIN the database's group has no leader yet, retry");
}

/// `MOVE` and `COPY … DB` inside `MULTI` (task 44): the source in the
/// view of the database the transaction is in, the destination in the
/// other's, both committed with the rest of the transaction.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::txn_view_copy_between(session& s,
                                                                   const std::string& src,
                                                                   const std::string& dst,
                                                                   std::uint32_t db, bool replace,
                                                                   bool move) -> std::string {
    const auto& scope = redis_gateway_detail::t_database;
    const auto here = scope._owner == static_cast<const void*>(this) ? scope._space : 0;
    const auto to_space = database_space(db);
    if (move && to_space == here) {
        return s._writer.error("ERR source and destination objects are the same");
    }
    {
        const redis_gateway_detail::database_scope node_wide(nullptr, nullptr, 0);
        if (auto e = select_database(s, db)) {
            return *e;
        }
    }
    auto* from = s._txn_view;
    auto* to = s._txn_space_view(to_space);
    const auto t = now_ms();
    const auto live = [t](const redis_txn_view::entry_handle& e) {
        return e && (e->_expire_at_ms == 0 || e->_expire_at_ms > t);
    };
    auto entry = from->find(src);
    if (!live(entry)) {
        return s._writer.integer(0);
    }
    if (!replace && live(to->find(dst))) {
        return s._writer.integer(0);
    }
    to->put_entry(dst, entry);
    if (move) {
        (void)from->erase(src);
    }
    return s._writer.integer(1);
}

/// `SWAPDB` (task 44): every key space either database names is founded
/// first, then one catalog batch, conditional on the version read, swaps
/// the two databases' entries. Each gateway serves the new mapping from
/// its next catalog refresh; this one's from the reply.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_swapdb(session& s, const resp_command& cmd)
    -> std::string {
    namespace kd = redis_databases;
    const auto served = databases_served();
    const auto first = kd::parse_index(cmd._argv[1], served);
    if (first._error) {
        return s._writer.error(first._error == kd::index_error::not_an_integer
                                   ? "ERR invalid first DB index"
                                   : "ERR DB index is out of range");
    }
    const auto second = kd::parse_index(cmd._argv[2], served);
    if (second._error) {
        return s._writer.error(second._error == kd::index_error::not_an_integer
                                   ? "ERR invalid second DB index"
                                   : "ERR DB index is out of range");
    }
    if (_serving.load(std::memory_order_acquire)->keyspace() == redis_keyspace::slot) {
        return s._writer.error("ERR SWAPDB is not allowed in cluster mode");
    }
    if (first._db == second._db) {
        return s._writer.simple_string("OK");
    }
    // The same checks as SELECT's, and each database's key space founded.
    for (const auto db : {first._db, second._db}) {
        if (auto e = select_database(s, db)) {
            return *e;
        }
    }
    constexpr auto sec = redis_catalog::section::keyspace;
    auto& cat = catalog();
    for (int attempt = 0; attempt < 5; ++attempt) {
        const auto st = cat.read(std::chrono::milliseconds{0});
        if (!st) {
            return s._writer.error("TRYAGAIN the catalog is not readable here yet, retry");
        }
        const auto layout =
            kd::read_layout([&st](const std::string& name) { return st->get(sec, name); });
        redis_catalog::batch b;
        b._expect = cat.version();
        b._ops.emplace_back(redis_catalog::put_op{sec, kd::db_entry(first._db),
                                                  std::to_string(layout._space.at(second._db))});
        b._ops.emplace_back(redis_catalog::put_op{sec, kd::db_entry(second._db),
                                                  std::to_string(layout._space.at(first._db))});
        const auto e = keyspace_write(b);
        if (!e) {
            database_sync(true);
            return s._writer.simple_string("OK");
        }
        if (attempt == 4) {
            return s._writer.error("TRYAGAIN swapping the databases: " + *e);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{10 * (attempt + 1)});
    }
    return s._writer.error("TRYAGAIN swapping the databases, retry");
}

/// `MOVE key db` and `COPY src dst DB db` (task 44): one transaction reads
/// the source in this database's key space and the destination in the
/// other's, and writes the destination (and for MOVE deletes the source)
/// there. The destination's value is the source's whole entry, its
/// deadline included, as Redis's.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::copy_between_databases(session& s,
                                                                    const std::string& src,
                                                                    const std::string& dst,
                                                                    std::uint32_t db, bool replace,
                                                                    bool move) -> std::string {
    if (move && database_space(db) == database_space(s._db)) {
        return s._writer.error("ERR source and destination objects are the same");
    }
    if constexpr (!k_transactional || k_string_only_store) {
        (void)src;
        (void)dst;
        (void)replace;
        return s._writer.error(
            "ERR moving keys between databases needs transactions "
            "(KYTHIRA_REDIS_TRANSACTIONS=on)");
    } else {
        if (!_config._transactions) {
            return s._writer.error(
                "ERR moving keys between databases needs transactions "
                "(KYTHIRA_REDIS_TRANSACTIONS=on)");
        }
        // The destination database's key space, founded and served here.
        {
            const redis_gateway_detail::database_scope node_wide(nullptr, nullptr, 0);
            if (auto e = select_database(s, db)) {
                return *e;
            }
        }
        const auto to_space = database_space(db);
        const auto to = redis_txn_keyspace::foreign(redis_space_keyspace(to_space), dst);
        try {
            txn_client client(*this);
            coordinator_type coordinator(client);
            coordinator.begin(make_options(s));
            auto value = coordinator.get(src);
            if (!value) {
                coordinator.rollback();
                return s._writer.integer(0);
            }
            if (!replace && coordinator.get(to)) {
                coordinator.rollback();
                return s._writer.integer(0);
            }
            auto entry = client.entry_of(src);
            if (!entry) {
                auto e = std::make_shared<redis_kv_value_entry>();
                e->_value = std::move(*value);
                entry = std::move(e);
            }
            if (redis_entry_type(*entry) != redis_value_type::string) {
                if (auto refused = format_refusal(s, src, k_redis_typed_values_level)) {
                    coordinator.rollback();
                    return *refused;
                }
            }
            const auto now = now_ms();
            coordinator.put(to, redis_txn_write_record(dst, entry, now));
            if (move) {
                coordinator.put(src, redis_txn_write_record(src, nullptr, now));
            }
            auto outcome = coordinator.commit();
            if (auto e = outcome_error(s, outcome); !e.empty()) {
                return e;
            }
            ++_stats._writes;
            if (move) {
                notify_publish({{redis_notify::generic, "move_from", src}});
            } else {
                notify_publish({{redis_notify::generic, "copy_to", dst}});
            }
            if (move) {
                // The destination's event in its own database.
                auto* d = to_space == 0 ? nullptr : space_data(to_space);
                const redis_gateway_detail::database_scope there(to_space == 0 ? nullptr : this, d,
                                                                 to_space);
                notify_publish({{redis_notify::generic, "move_to", dst}});
            }
            return s._writer.integer(1);
        } catch (const std::exception& e) {
            return s._writer.error(std::string("ERR transaction failed: ") + e.what() + ", retry");
        }
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::keyspace_write(const redis_catalog::batch& b)
    -> std::optional<std::string> {
    auto r = catalog().write(b);
    if (r.index() == 1) {
        return std::get<1>(r);
    }
    const auto& out = std::get<0>(r);
    keyspace_sync(true);
    if (out._result._status == redis_catalog::apply_status::conflict) {
        return std::string("the catalog moved on meanwhile; retry");
    }
    if (!out._unconfirmed.empty()) {
        std::string names;
        for (const auto& n : out._unconfirmed) {
            names += (names.empty() ? "" : ", ") + n;
        }
        return "these nodes did not confirm the change: " + names;
    }
    return std::nullopt;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_keyspace(session& s, const resp_command& cmd)
    -> std::string {
    namespace kp = redis_keyspace_plan;
    const auto& a = cmd._argv;
    const auto sub = a.size() > 1 ? resp_to_upper(a[1]) : std::string();
    // The gateways' own calls.
    if (sub == "COUNT" || sub == "GATE") {
        if (!s._internal) {
            audit(s, "KYTHIRA.KEYSPACE", "internal subcommand from a client");
            return s._writer.error("NOPERM KYTHIRA.KEYSPACE " + sub + " is internal");
        }
        const auto ks = a.size() > 2 ? parse_redis_keyspace(a[2]) : std::nullopt;
        auto* d = ks ? data_of(*ks) : nullptr;
        if (d == nullptr) {
            return s._writer.error("ERR no host here serves that keyspace");
        }
        if (sub == "COUNT" && a.size() == 4) {
            const auto group = redis_keyspace_plan::detail::parse_u64(a[3]);
            if (!group || d->local_replica(*group) == nullptr) {
                return s._writer.error("ERR no replica of that group here, retry");
            }
            const auto n = d->with_local_state_machine(*group, [](auto& sm, const auto&) {
                return redis_gateway_detail::kv_of(sm).approximate_key_count();
            });
            if (!n) {
                return s._writer.error("ERR no replica of that group here, retry");
            }
            return s._writer.integer(static_cast<std::int64_t>(*n));
        }
        if (sub == "GATE" && a.size() == 5) {
            const auto level = redis_keyspace_plan::detail::parse_u64(a[3]);
            if (!level || *level > k_node_format_level) {
                return s._writer.error("ERR bad level");
            }
            try {
                auto f = d->propose(a[4],
                                    encode_redis_kv_command(redis_kv_format_gate_command{
                                        a[4], static_cast<std::uint16_t>(*level)}),
                                    _config._command_timeout);
                if (f.wait(_config._command_timeout)) {
                    (void)std::move(f).get();
                    return s._writer.simple_string("OK");
                }
            } catch (const std::exception&) {
            }
            return s._writer.error("ERR not gated here, retry");
        }
        return s._writer.error("ERR wrong number of arguments for 'kythira.keyspace'");
    }
    if (auto e = authorize(s, "KYTHIRA.KEYSPACE", {})) {
        return *e;
    }
    auto& cat = catalog();
    const auto st = cat.read(std::chrono::milliseconds{0});
    const auto plan = st ? kp::read_plan(
                               [&st](const char* name) {
                                   return st->get(redis_catalog::section::keyspace, name);
                               },
                               _data.keyspace())
                         : kp::plan{._active = _data.keyspace()};
    if (sub == "STATUS" && a.size() == 2) {
        std::ostringstream out;
        out << "active:" << redis_keyspace_name(plan._active) << "\r\n"
            << "serving:" << redis_keyspace_name(data().keyspace()) << "\r\n"
            << "target:" << (plan._target ? redis_keyspace_name(*plan._target) : "-") << "\r\n"
            << "state:" << (plan._target ? kp::phase_name(plan._phase) : "idle") << "\r\n"
            << "generation:" << plan._generation << "\r\n"
            << "hosts:" << (_other_data ? 2 : 1) << "\r\n";
        if (const auto source = plan.source()) {
            const auto left = keyspace_keys(*source);
            out << "source_keys:" << (left ? std::to_string(*left) : std::string("unknown"))
                << "\r\n";
        }
        out << "moves:" << _stats._keyspace_moves.load() << "\r\n";
        return s._writer.bulk(out.str());
    }
    if (sub == "ABORT" && a.size() == 2) {
        if (!st || !plan._target) {
            return s._writer.error("ERR no keyspace migration is running");
        }
        redis_catalog::batch b;
        b._expect = st->_version;
        constexpr auto sec = redis_catalog::section::keyspace;
        if (plan._phase == kp::phase::founding) {
            // Nothing serves the target yet: forget it, and retire its
            // groups so every node destroys its replicas.
            auto retired = plan._retired;
            for (const auto& g : plan._groups) {
                retired.push_back(g._id);
            }
            b._ops.emplace_back(redis_catalog::put_op{sec, "retired", kp::encode_ids(retired)});
            b._ops.emplace_back(redis_catalog::delete_op{sec, "target"});
            b._ops.emplace_back(redis_catalog::delete_op{sec, "state"});
            b._ops.emplace_back(redis_catalog::delete_op{sec, "groups"});
        } else {
            b._ops.emplace_back(redis_catalog::put_op{
                sec, "state", std::string(kp::phase_name(kp::phase::paused))});
        }
        audit(s, "KYTHIRA.KEYSPACE", "ABORT");
        if (auto e = keyspace_write(b)) {
            return s._writer.error("TRYAGAIN " + *e);
        }
        return s._writer.simple_string("OK");
    }
    if (sub != "MIGRATE" || a.size() < 4 || resp_to_upper(a[2]) != "TO" ||
        (a.size() != 4 && a.size() != 6)) {
        return s._writer.error(
            "ERR unknown subcommand or wrong number of arguments for 'KYTHIRA.KEYSPACE'. Try "
            "MIGRATE TO <ordered|slot> [GROUPS n], STATUS or ABORT");
    }
    const auto target = parse_redis_keyspace(redis_acl_admin::lower(a[3]));
    if (!target) {
        return s._writer.error("ERR the keyspace is ordered or slot");
    }
    std::size_t groups = 0;
    if (a.size() == 6) {
        const auto n = redis_keyspace_plan::detail::parse_u64(a[5]);
        if (resp_to_upper(a[4]) != "GROUPS" || !n || *n == 0 || *n > redis_cluster::k_slots) {
            return s._writer.error("ERR GROUPS takes a count from 1 to 16384");
        }
        if (*target == redis_keyspace::ordered && *n != 1) {
            return s._writer.error(
                "ERR the ordered keyspace starts as one group (its cuts depend on the keys); "
                "it splits as it grows");
        }
        groups = static_cast<std::size_t>(*n);
    }
    // What a move needs: both hosts here, transactions, and the typed
    // records (MOVEOUT, KYTHIRA.INSTALL) every group applies.
    if (!_other_data) {
        return s._writer.error(
            "ERR this node runs one keyspace's host; a migration needs a build with both "
            "(CONFIG_REDIS_GATEWAY_CLUSTER=y, in-memory store, data role)");
    }
    // A front end without data holds none of the groups a migration
    // founds, gates and counts: the data nodes run it.
    if (_data.remote() != nullptr) {
        return s._writer.error("ERR run KYTHIRA.KEYSPACE MIGRATE on a data node");
    }
    if constexpr (!k_transactional) {
        return s._writer.error(
            "ERR a keyspace migration moves keys in transactions; this build "
            "has none");
    } else {
        if (!_config._transactions) {
            return s._writer.error(
                "ERR a keyspace migration moves keys in transactions; start the nodes with "
                "transactions on (KYTHIRA_REDIS_TRANSACTIONS=on)");
        }
        if (!st) {
            return s._writer.error("ERR this cluster has no catalog yet (KYTHIRA.FORMAT UPGRADE " +
                                   std::to_string(redis_catalog::k_redis_catalog_level) + ")");
        }
        const auto level_text = st->get(redis_catalog::section::setting,
                                        std::string(redis_catalog::k_catalog_format_level_setting));
        const auto level =
            level_text ? redis_keyspace_plan::detail::parse_u64(*level_text) : std::nullopt;
        if (!level || *level < k_redis_typed_values_level) {
            return s._writer.error("ERR a keyspace migration needs format level " +
                                   std::to_string(k_redis_typed_values_level) +
                                   " or above (KYTHIRA.FORMAT UPGRADE)");
        }
        if (plan._target && *plan._target != *target) {
            return s._writer.error(std::string("ERR a migration to the ") +
                                   std::string(redis_keyspace_name(*plan._target)) +
                                   " keyspace is running; ABORT it, or let it finish");
        }
        // The slot keyspace has database 0 only (Requirement 43.3).
        if (*target == redis_keyspace::slot) {
            for (std::uint32_t k = 1; k < redis_databases::k_max_databases; ++k) {
                if (st->get(redis_catalog::section::keyspace, redis_databases::space_entry(k))) {
                    return s._writer.error(
                        "ERR databases other than 0 hold keys of their own; the slot keyspace "
                        "has database 0 only");
                }
            }
        }
        if (!plan._target && plan._active == *target) {
            return s._writer.error(std::string("ERR the cluster already serves the ") +
                                   std::string(redis_keyspace_name(*target)) + " keyspace");
        }
        audit(s, "KYTHIRA.KEYSPACE", "MIGRATE TO " + std::string(redis_keyspace_name(*target)));
        constexpr auto sec = redis_catalog::section::keyspace;
        auto current = plan;
        auto version = st->_version;
        // 1. Found the target's groups (a fresh generation of ids).
        if (!current._target) {
            auto* src = data_of(current._active);
            const auto routes = src->all_routes();
            if (routes.empty()) {
                return s._writer.error("ERR the source keyspace has no groups here yet, retry");
            }
            std::vector<std::string> voters;
            for (const auto& v : routes.front().voters()) {
                voters.push_back(node_id_traits<node_id_type>::to_text(v));
            }
            if (groups == 0) {
                groups = *target == redis_keyspace::ordered ? 1 : routes.size();
            }
            const auto cuts = *target == redis_keyspace::slot ? kp::slot_cuts(groups)
                                                              : std::vector<std::string>{};
            const auto generation = current._generation + 1;
            std::vector<kp::group> founded;
            std::optional<std::string> start;
            for (std::size_t i = 0; i <= cuts.size(); ++i) {
                kp::group g;
                const auto local = kp::local_group_id(*target, generation, i);
                g._id = _config._keyspace_group_id ? _config._keyspace_group_id(local) : local;
                g._start = start;
                g._end = i < cuts.size() ? std::optional(cuts[i]) : std::nullopt;
                g._voters = voters;
                start = g._end;
                founded.push_back(std::move(g));
            }
            redis_catalog::batch b;
            b._expect = version;
            b._ops.emplace_back(
                redis_catalog::put_op{sec, "target", std::string(redis_keyspace_name(*target))});
            b._ops.emplace_back(redis_catalog::put_op{
                sec, "state", std::string(kp::phase_name(kp::phase::founding))});
            b._ops.emplace_back(redis_catalog::put_op{sec, "groups", kp::encode_groups(founded)});
            b._ops.emplace_back(
                redis_catalog::put_op{sec, "generation", std::to_string(generation)});
            if (auto e = keyspace_write(b)) {
                return s._writer.error("TRYAGAIN founding the target's groups: " + *e +
                                       "; MIGRATE again to go on");
            }
            current._target = target;
            current._phase = kp::phase::founding;
            current._groups = std::move(founded);
            current._generation = generation;
            version = cat.version();
        }
        // 2. Each target group elected and gated at the cluster's level.
        if (current._phase == kp::phase::founding) {
            auto* d = data_of(*target);
            const auto deadline =
                std::chrono::steady_clock::now() +
                std::max(_config._command_timeout * 5, std::chrono::milliseconds{5000});
            for (const auto& g : current._groups) {
                const auto key = d->key_in(typename Host::descriptor_type{
                    ._group_id = g._id,
                    ._range = shard_range<std::string>{._start = g._start, ._end = g._end}});
                const auto entry = encode_redis_kv_command(
                    redis_kv_format_gate_command{key, static_cast<std::uint16_t>(*level)});
                bool gated = false;
                while (!gated && std::chrono::steady_clock::now() < deadline) {
                    try {
                        auto f = d->propose(key, entry, _config._command_timeout);
                        if (f.wait(_config._command_timeout)) {
                            (void)std::move(f).get();
                            gated = true;
                            break;
                        }
                    } catch (const std::exception&) {
                    }
                    if (const auto to = d->leader_of(key); to && *to != d->self()) {
                        auto reply = call_peer(*to, {"KYTHIRA.KEYSPACE", "GATE",
                                                     std::string(redis_keyspace_name(*target)),
                                                     std::to_string(*level), key});
                        gated = reply && reply->rfind("+OK", 0) == 0;
                    }
                    if (!gated) {
                        std::this_thread::sleep_for(std::chrono::milliseconds{50});
                    }
                }
                if (!gated) {
                    return s._writer.error("TRYAGAIN target group " + std::to_string(g._id) +
                                           " has no leader yet; MIGRATE again to go on");
                }
            }
            redis_catalog::batch b;
            b._expect = version;
            b._ops.emplace_back(redis_catalog::put_op{
                sec, "state", std::string(kp::phase_name(kp::phase::switching))});
            if (auto e = keyspace_write(b)) {
                return s._writer.error("TRYAGAIN switching to the target: " + *e +
                                       "; MIGRATE again to go on");
            }
            current._phase = kp::phase::switching;
            version = cat.version();
        }
        // 3. Every node runs commands on the target (each confirmed the
        // switch), so nothing writes the source any more: copy.
        if (current._phase != kp::phase::copying) {
            redis_catalog::batch b;
            b._expect = version;
            b._ops.emplace_back(redis_catalog::put_op{
                sec, "state", std::string(kp::phase_name(kp::phase::copying))});
            if (auto e = keyspace_write(b)) {
                return s._writer.error("TRYAGAIN starting the copier: " + *e +
                                       "; MIGRATE again to go on");
            }
        }
        return s._writer.simple_string("OK");
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// maintenance: expiry sweep and eviction
// ─────────────────────────────────────────────────────────────────────────────

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::run_maintenance() -> std::size_t {
    acl_sync(false);
    acl_watch_file();
    keyspace_sync(false);
    database_sync(false);
    if (!data().running()) {
        return 0;
    }
    run_migration_jobs();
    // A migration node runs workers and nothing else (Requirement 8.2).
    if (redis_migration_node(_config._layer_roles)) {
        return 0;
    }
    std::size_t proposals = run_copier();
    const auto now = now_ms();
    // maxmemory (task 47): the node's budget is split among the groups it
    // leads in proportion to their size, so their total is needed first:
    // every key space's (task 44), as the budget is the node's.
    const auto maxmemory = _live._maxmemory.load();
    std::uint64_t led_bytes = 0;
    const auto spaces = local_spaces();
    if (maxmemory > 0) {
        for (const auto& [space, d] : spaces) {
            const redis_gateway_detail::database_scope in_space(this, d, space);
            for (const auto& group : data().local_groups()) {
                auto* node = data().local_replica(group);
                if (node != nullptr && node->is_leader()) {
                    led_bytes += node->with_state_machine([](auto& sm) -> std::uint64_t {
                        const auto& kv = redis_gateway_detail::kv_of(sm);
                        if constexpr (requires { kv.live_size_bytes(); }) {
                            return kv.live_size_bytes();
                        } else {
                            return kv.approximate_size_bytes();
                        }
                    });
                }
            }
        }
    }
    proposals += maintain_groups(now, led_bytes);
    // Each other database's key space (task 44): the same sweep, eviction
    // and budget, on its own host.
    for (const auto& [space, d] : spaces) {
        if (space == 0) {
            continue;
        }
        const redis_gateway_detail::database_scope in_space(this, d, space);
        proposals += maintain_groups(now, led_bytes);
    }
    send_advisories();
    return proposals;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::local_spaces()
    -> std::vector<std::pair<std::uint32_t, redis_data_access<Host>*>> {
    std::vector<std::pair<std::uint32_t, redis_data_access<Host>*>> out;
    out.emplace_back(0, _serving.load(std::memory_order_acquire));
    for (std::uint32_t k = 1; k < redis_databases::k_max_databases; ++k) {
        if (auto* d = _space_ptr.at(k).load(std::memory_order_acquire)) {
            out.emplace_back(k, d);
        }
    }
    return out;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::maintain_groups(std::uint64_t now,
                                                             std::uint64_t led_bytes)
    -> std::size_t {
    std::size_t proposals = 0;
    const auto maxmemory = _live._maxmemory.load();
    const auto policy = _live._maxmemory_policy.load();
    const bool policed = maxmemory > 0 && policy != redis_memory::policy::noeviction;
    const bool refusing = maxmemory > 0 && policy == redis_memory::policy::noeviction;
    for (const auto& group : data().local_groups()) {
        auto* node = data().local_replica(group);
        if (node == nullptr || !node->is_leader()) {
            // Followers keep no LRU: theirs would be stale on promotion anyway.
            std::lock_guard<std::mutex> lock(_lru_mutex);
            _lru.erase(group);
            continue;
        }
        auto desc = data().local_route(group);
        if (!desc) {
            continue;
        }

        // Expiry: a bounded batch per tick, never the whole backlog at once.
        // A replica leaves expired keys to its primary's DELs (task 5,
        // Requirement 5.4); reads hide them meanwhile.
        const bool replica = _read_only_replica.load(std::memory_order_relaxed);
        auto expired = node->with_state_machine([&](auto& sm) {
            using entries = decltype(redis_gateway_detail::kv_of(sm).collect_expired(now, 0));
            if (replica) {
                return entries{};
            }
            auto out = redis_gateway_detail::kv_of(sm).collect_expired(now, _config._sweep_batch);
            if constexpr (k_transactional) {
                // A key a transaction holds is the transaction's to finish;
                // a sweep naming it would be refused whole.
                std::erase_if(out,
                              [&sm](const auto& e) { return sm.intent_on(e._key).has_value(); });
            }
            return out;
        });
        if (!expired.empty()) {
            redis_kv_sweep_command sweep;
            sweep._entries = std::move(expired);
            auto count = sweep._entries.size();
            try {
                auto f = data().propose_to(group, desc->epoch(), encode_redis_kv_command(sweep),
                                           _config._command_timeout);
                if (f.wait(_config._command_timeout)) {
                    (void)std::move(f).get();
                    _stats._expirations += count;
                    emit("redis.expirations", "sweep", static_cast<std::int64_t>(count));
                    ++proposals;
                    for (const auto& e : sweep._entries) {
                        forget_lru(group, e._key);
                    }
                    if (_track_registrations.load(std::memory_order_relaxed) != 0) {
                        std::vector<std::string> keys;
                        for (const auto& e : sweep._entries) {
                            keys.push_back(e._key);
                        }
                        note_tracked(&keys, 0);
                    }
                    if (_notify_flags.load(std::memory_order_relaxed) != 0) {
                        std::vector<std::string> keys;
                        for (const auto& e : sweep._entries) {
                            keys.push_back(e._key);
                        }
                        notify_gone(group, keys, redis_notify::expired, "expired");
                    }
                }
            } catch (const std::exception& e) {
                _logger.log(log_level::debug, "redis gateway: sweep proposal failed",
                            {{"error", e.what()}});
            }
        }

        // Hash fields past their deadline (task 42): one exec record per
        // key, each field named with the deadline it was collected at, so
        // a field an HSET or a new deadline kept in the meantime stays.
        // Readers already see none of them; this frees their bytes.
        if (!replica) {
            proposals += sweep_expired_fields(group, *desc, now);
        }

        // Eviction: only when the shard is over its budget. Over-budget is a
        // metric and a log line; it is never a reason to refuse a write.
        // A replica leaves eviction to its primary, as it leaves expiry
        // (Redis's replica-ignore-maxmemory, on by default): a key it
        // dropped on its own would differ from the primary's until the
        // primary next wrote it.
        if (replica) {
            continue;
        }
        // The multi-version store counts live values only (its
        // `live_size_bytes`): versions waiting for garbage collection are
        // not what evicting a key frees.
        auto [bytes, key_count] = node->with_state_machine([](auto& sm) {
            const auto& kv = redis_gateway_detail::kv_of(sm);
            if constexpr (requires { kv.live_size_bytes(); }) {
                return std::pair{kv.live_size_bytes(), kv.approximate_key_count()};
            } else {
                return std::pair{kv.approximate_size_bytes(), kv.approximate_key_count()};
            }
        });
        // noeviction (task 47): the group's share goes into its state as a
        // budget its apply holds growing writes to, so every replica
        // refuses the same ones.
        proposals += propose_oom_budget(
            group, *desc, refusing ? redis_memory::group_budget(maxmemory, bytes, led_bytes) : 0,
            bytes, now);
        // The node disk budget (Requirement 6.1): bytes the fullest voter of
        // this shard holds over it, to be freed from this shard.
        const std::uint64_t excess =
            _cache_hooks._excess_bytes ? _cache_hooks._excess_bytes(group, desc->voters()) : 0;
        // With a policy, the group's share of maxmemory caps the budget too.
        const std::uint64_t budget =
            policed
                ? std::min<std::uint64_t>(_config._max_shard_bytes,
                                          redis_memory::group_budget(maxmemory, bytes, led_bytes))
                : _config._max_shard_bytes;
        if ((bytes <= budget && excess == 0) || key_count == 0) {
            continue;
        }
        ++_stats._over_budget_ticks;
        emit("redis.shard_over_budget", "evict");
        _logger.log(log_level::warning, "redis gateway: shard over budget, evicting",
                    {{"group", std::to_string(group)},
                     {"bytes", std::to_string(bytes)},
                     {"budget", std::to_string(budget)},
                     {"disk_excess", std::to_string(excess)}});

        std::vector<std::string> victims;
        {
            std::lock_guard<std::mutex> lock(_lru_mutex);
            auto& lru = _lru[group];
            if (!lru._seeded) {
                // Fresh leadership: seed from the shard itself so eviction can
                // proceed. Keys nobody read since go behind the ones read, in
                // arbitrary order, which is fine as an LRU: any order beats
                // refusing to evict.
                lru._seeded = true;
                node->with_state_machine([&](auto& sm) {
                    redis_gateway_detail::kv_of(sm).for_each_key(
                        [&](const std::string& key, const entry_type&) {
                            if (lru._index.contains(key)) {
                                return;
                            }
                            lru._order.push_back(key);
                            lru._index.emplace(key, std::prev(lru._order.end()));
                            lru.add_key(key);
                        });
                });
            }
            // A key's size, what evicting it frees on disk, and its
            // deadline (0: none); size 0 when the shard no longer holds it.
            struct facts {
                std::uint64_t _size = 0;
                std::uint64_t _reclaim = 0;
                std::uint64_t _expire_at = 0;
            };
            const auto facts_of = [&](const std::string& key) {
                return node->with_state_machine([&key](auto& sm) {
                    auto& kv = redis_gateway_detail::kv_of(sm);
                    auto entry = kv.lookup(key);
                    facts f;
                    if (!entry) {
                        return f;
                    }
                    f._size = key.size() + value_access::size(*entry);
                    f._expire_at = entry->_expire_at_ms;
                    if constexpr (requires { kv.reclaimable_bytes(key); }) {
                        f._reclaim = kv.reclaimable_bytes(key);
                    } else {
                        f._reclaim = f._size;
                    }
                    return f;
                });
            };
            // Walk from the least recently read end. Against the shard budget
            // every key counts its full size. Against the disk excess a key
            // counts only the bytes evicting it frees on disk: a key whose
            // chunks are still pending (a fresh write, inside the orphan
            // grace) or shared frees nothing, so it is passed over rather
            // than evicted for no gain. Without this a burst of writes over
            // the budget would empty the shard and free nothing. The walk is
            // capped so a shard of pinned keys costs a bounded scan per tick.
            std::size_t freed = 0;
            std::uint64_t disk_freed = 0;
            std::size_t scanned = 0;
            const std::size_t max_scan = _config._sweep_batch * evict_scan_factor;
            const bool volatile_only = policed && redis_memory::volatile_only(policy);
            const auto shard_over = [&] { return freed < bytes && bytes - freed > budget; };
            if (!policed || redis_memory::uses_lru(policy)) {
                auto it = lru._order.end();
                while (it != lru._order.begin() && victims.size() < _config._sweep_batch &&
                       scanned < max_scan) {
                    const bool over = shard_over();
                    if (!over && disk_freed >= excess) {
                        break;
                    }
                    --it;
                    ++scanned;
                    const std::string key = *it;
                    const auto f = facts_of(key);
                    if (f._size == 0) {
                        // Gone from the shard: evicting it frees nothing.
                        lru._index.erase(key);
                        lru._touched_ms.erase(key);
                        lru._lfu.erase(key);
                        lru.remove_key(key);
                        it = lru._order.erase(it);
                        continue;
                    }
                    if ((!over && f._reclaim == 0) || (volatile_only && f._expire_at == 0)) {
                        continue;
                    }
                    freed += f._size;
                    disk_freed += f._reclaim;
                    victims.push_back(key);
                    lru._index.erase(key);
                    lru._touched_ms.erase(key);
                    lru._lfu.erase(key);
                    lru.remove_key(key);
                    it = lru._order.erase(it);
                }
            } else {
                // LFU, random and TTL: each victim is the best of
                // maxmemory-samples keys drawn at random, as Redis's
                // eviction pool approximates.
                thread_local std::mt19937_64 rng{std::random_device{}()};
                const auto samples = static_cast<std::size_t>(
                    std::max<std::int64_t>(1, _live._maxmemory_samples.load()));
                const auto minute = redis_memory::minutes(static_cast<std::int64_t>(now));
                const auto decay = _live._lfu_decay_time.load();
                while (!lru._keys.empty() && victims.size() < _config._sweep_batch &&
                       scanned < max_scan) {
                    const bool over = shard_over();
                    if (!over && disk_freed >= excess) {
                        break;
                    }
                    std::optional<std::string> best;
                    facts best_facts;
                    std::uint64_t best_rank = 0;
                    // Keys a volatile policy cannot take do not count as
                    // samples, within a bound on the draws.
                    std::size_t found = 0;
                    for (std::size_t draws = 0;
                         found < samples && draws < samples * 8 && !lru._keys.empty(); ++draws) {
                        ++scanned;
                        const auto key = lru._keys[rng() % lru._keys.size()];
                        const auto f = facts_of(key);
                        if (f._size == 0) {
                            lru.forget(key);  // gone from the shard
                            continue;
                        }
                        if ((!over && f._reclaim == 0) || (volatile_only && f._expire_at == 0)) {
                            continue;
                        }
                        ++found;
                        // Lower ranks go first: the counter, the deadline,
                        // or the draw itself.
                        std::uint64_t rank = 0;
                        if (redis_memory::uses_lfu(policy)) {
                            const auto l = lru._lfu.find(key);
                            rank = l == lru._lfu.end()
                                       ? redis_memory::k_lfu_init
                                       : redis_memory::decayed(l->second, minute, decay);
                        } else if (policy == redis_memory::policy::volatile_ttl) {
                            rank = f._expire_at;
                        }
                        if (!best || rank < best_rank) {
                            best = key;
                            best_facts = f;
                            best_rank = rank;
                        }
                        if (policy == redis_memory::policy::allkeys_random ||
                            policy == redis_memory::policy::volatile_random) {
                            break;
                        }
                    }
                    if (!best) {
                        continue;
                    }
                    freed += best_facts._size;
                    disk_freed += best_facts._reclaim;
                    victims.push_back(*best);
                    lru.forget(*best);
                }
            }
        }
        if constexpr (k_transactional) {
            node->with_state_machine([&](auto& sm) {
                std::erase_if(victims, [&sm](const std::string& key) {
                    return sm.intent_on(key).has_value();
                });
            });
        }
        if (victims.empty()) {
            continue;
        }
        try {
            auto count = victims.size();
            const bool notify = _notify_flags.load(std::memory_order_relaxed) != 0;
            const bool tracked = _track_registrations.load(std::memory_order_relaxed) != 0;
            auto named = notify || tracked ? victims : std::vector<std::string>{};
            auto f = data().propose_to(
                group, desc->epoch(),
                encode_redis_kv_command(redis_kv_evict_command{std::move(victims)}),
                _config._command_timeout);
            if (f.wait(_config._command_timeout)) {
                (void)std::move(f).get();
                if (notify) {
                    notify_gone(group, named, redis_notify::evicted, "evicted");
                }
                if (tracked) {
                    note_tracked(&named, 0);
                }
                _stats._evictions += count;
                emit("redis.evictions", "evict", static_cast<std::int64_t>(count));
                ++proposals;
            }
        } catch (const std::exception& e) {
            _logger.log(log_level::debug, "redis gateway: evict proposal failed",
                        {{"error", e.what()}});
        }
    }
    return proposals;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::space_refusal(const std::string& key)
    -> std::optional<std::string> {
    if (!_cache_hooks._write_refusal) {
        return std::nullopt;
    }
    auto desc = data().route(key);
    if (!desc) {
        return std::nullopt;
    }
    return _cache_hooks._write_refusal(desc->group_id(), desc->voters());
}

// ── persistence commands (redis-general-data-types task 48, D21) ─────────

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::snapshot_local_groups() -> bool {
    if (!data().running()) {
        return true;  // nothing held here
    }
    bool ok = true;
    for (const auto& group : data().local_groups()) {
        auto* node = data().local_replica(group);
        if (node == nullptr) {
            continue;
        }
        try {
            node->create_snapshot();
        } catch (const std::exception& e) {
            ok = false;
            _logger.log(log_level::warning, "redis gateway: snapshot for SAVE failed",
                        {{"group", std::to_string(group)}, {"error", e.what()}});
        }
    }
    return ok;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::local_last_snapshot_ms()
    -> std::optional<std::int64_t> {
    if (!data().running()) {
        return std::nullopt;
    }
    std::optional<std::int64_t> oldest;
    for (const auto& group : data().local_groups()) {
        auto* node = data().local_replica(group);
        if (node == nullptr) {
            continue;
        }
        const auto t = node->last_snapshot_unix_ms();
        oldest = oldest ? std::min(*oldest, t) : t;
    }
    return oldest;
}

/// A snapshot of every group's replicas: this node's, then every peer's
/// (`KYTHIRA.CLIENTS SNAPSHOT`). A peer that does not answer fails the
/// save, as a replica left unsaved would.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::snapshot_everywhere() -> bool {
    bool ok = snapshot_local_groups();
    if (!can_call_peers()) {
        return ok;
    }
    for (const auto& peer : pubsub_peers()) {
        const auto r = exchange({"KYTHIRA.CLIENTS", "SNAPSHOT"}, peer, std::chrono::seconds{60});
        if (r._kind != exchange_result::kind::answered || r._reply.rfind("+OK", 0) != 0) {
            ok = false;
            _logger.log(log_level::warning, "redis gateway: a peer's snapshot for SAVE failed",
                        {{"peer", peer}});
        }
    }
    return ok;
}

/// `LASTSAVE`: the oldest of every replica's last snapshot, in seconds.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::last_save_everywhere() -> std::int64_t {
    auto oldest = local_last_snapshot_ms();
    if (can_call_peers()) {
        for (const auto& peer : pubsub_peers()) {
            const auto r =
                exchange({"KYTHIRA.CLIENTS", "LASTSAVE"}, peer, std::chrono::milliseconds{500});
            if (r._kind != exchange_result::kind::answered) {
                continue;
            }
            auto tree = parse_resp2_reply(r._reply);
            if (tree && tree->_kind == redis_reply_kind::integer && tree->_integer >= 0) {
                oldest = oldest ? std::min(*oldest, tree->_integer) : tree->_integer;
            }
        }
    }
    if (!oldest) {
        return std::chrono::duration_cast<std::chrono::seconds>(_started_at_wall.time_since_epoch())
            .count();
    }
    return *oldest / 1000;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_persistence(session& s, std::string_view upper,
                                                                const resp_command& cmd)
    -> std::string {
    if (upper == "LASTSAVE") {
        return s._writer.integer(last_save_everywhere());
    }
    std::unique_lock lock(_persist_mu);
    if (upper == "SAVE") {
        if (_persist_running != persist_job::none) {
            return s._writer.error("ERR Background save already in progress");
        }
        // Held through the save, so a BGSAVE meanwhile waits for it, as
        // Redis's main thread would not take one.
        _persist_running = persist_job::save;
        lock.unlock();
        const bool ok = snapshot_everywhere();
        lock.lock();
        _persist_running = persist_job::none;
        _rdb_last_ok = ok;
        if (ok) {
            ++_rdb_saves;
        }
        return ok ? s._writer.simple_string("OK") : s._writer.error("ERR");
    }
    if (upper == "BGSAVE") {
        const bool schedule = cmd._argv.size() == 2;
        if (schedule && resp_to_upper(cmd._argv[1]) != "SCHEDULE") {
            return s._writer.error("ERR syntax error");
        }
        if (_persist_running == persist_job::rdb || _persist_running == persist_job::save) {
            return s._writer.error("ERR Background save already in progress");
        }
        if (_persist_running == persist_job::aof) {
            if (!schedule) {
                return s._writer.error(
                    "ERR Another child process is active (AOF?): can't BGSAVE right now. Use "
                    "BGSAVE SCHEDULE in order to schedule a BGSAVE whenever possible.");
            }
            _rdb_scheduled = true;
            return s._writer.simple_string("Background saving scheduled");
        }
        start_persist_job(persist_job::rdb);
        return s._writer.simple_string("Background saving started");
    }
    // BGREWRITEAOF: compaction is what a snapshot does, so it is the same
    // job under the AOF fields.
    if (_persist_running == persist_job::aof) {
        return s._writer.error("ERR Background append only file rewriting already in progress");
    }
    if (_persist_running != persist_job::none) {
        _aof_scheduled = true;
        return s._writer.simple_string("Background append only file rewriting scheduled");
    }
    start_persist_job(persist_job::aof);
    return s._writer.simple_string("Background append only file rewriting started");
}

/// Runs `kind` on the persistence thread, then whatever was scheduled
/// meanwhile. `_persist_mu` is held.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::start_persist_job(persist_job kind) -> void {
    if (_persist_stopping) {
        return;
    }
    if (_persist_thread.joinable()) {
        _persist_thread.join();  // finished: nothing runs
    }
    _persist_running = kind;
    _persist_thread = std::thread([this] {
        std::unique_lock lock(_persist_mu);
        while (_persist_running != persist_job::none) {
            const auto kind = _persist_running;
            lock.unlock();
            const bool ok = snapshot_everywhere();
            lock.lock();
            if (kind == persist_job::rdb) {
                _rdb_last_ok = ok;
                _rdb_saves += ok ? 1 : 0;
            } else {
                _aof_last_ok = ok;
                _aof_rewrites += ok ? 1 : 0;
            }
            _persist_running = persist_job::none;
            if (_persist_stopping) {
                break;
            }
            if (_rdb_scheduled) {
                _rdb_scheduled = false;
                _persist_running = persist_job::rdb;
            } else if (_aof_scheduled) {
                _aof_scheduled = false;
                _persist_running = persist_job::aof;
            }
        }
    });
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::stop_persistence() -> void {
    std::thread t;
    {
        std::lock_guard lock(_persist_mu);
        _persist_stopping = true;
        t = std::move(_persist_thread);
    }
    if (t.joinable()) {
        t.join();
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::sends_advisories() const -> bool {
    // The cache hooks' reports, or the reads an eviction policy ranks by.
    return static_cast<bool>(_cache_hooks._advisory) ||
           (_live._maxmemory.load(std::memory_order_relaxed) != 0 &&
            _live._maxmemory_policy.load(std::memory_order_relaxed) !=
                redis_memory::policy::noeviction);
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::send_advisories() -> void {
    if (!sends_advisories() || !_running.load() || _config._internal_secret.empty() ||
        (!_config._forward_tls && !_config._allow_plaintext_forwarding)) {
        return;
    }
    // Every leader of a shard this node follows hears from it, with the
    // reads it served for that leader's shards.
    std::map<node_id_type, std::vector<std::pair<group_id_type, std::vector<std::string>>>> batches;
    std::map<group_id_type, std::set<std::string>> queued;
    {
        std::lock_guard<std::mutex> lock(_lru_mutex);
        queued.swap(_remote_touches);
    }
    for (const auto& group : data().local_groups()) {
        auto* node = data().local_replica(group);
        if (node == nullptr || node->is_leader()) {
            continue;
        }
        auto leader = node->known_leader();
        if (!leader || *leader == data().self()) {
            continue;
        }
        auto& batch = batches[*leader];
        auto it = queued.find(group);
        if (it != queued.end() && !it->second.empty()) {
            batch.emplace_back(group,
                               std::vector<std::string>(it->second.begin(), it->second.end()));
        }
    }
    if (batches.empty()) {
        return;
    }
    // Without cache hooks the payload is empty, and a receiver's hooks
    // ignore it.
    const auto payload = _cache_hooks._advisory ? _cache_hooks._advisory() : std::string{};
    const auto budget = _config._command_timeout.count() > 0
                            ? std::chrono::steady_clock::duration{_config._command_timeout}
                            : std::chrono::steady_clock::duration{std::chrono::seconds{5}};
    for (auto& [leader, groups] : batches) {
        auto endpoint = forward_endpoint(leader);
        if (!endpoint) {
            continue;
        }
        resp_writer w;
        std::vector<std::string> parts{w.bulk("KYTHIRA.ADVISE"), w.bulk(payload)};
        for (auto& [group, keys] : groups) {
            const auto blob = encode_redis_kv_command(redis_kv_touch_command{std::move(keys)});
            parts.push_back(w.bulk(std::to_string(group)));
            parts.push_back(
                w.bulk(std::string_view(reinterpret_cast<const char*>(blob.data()), blob.size())));
        }
        try {
            auto sock = forward_socket(*endpoint, std::chrono::steady_clock::now() + budget);
            auto wire = w.array(parts);
            sock->write(boost::asio::buffer(wire));
            std::string buf;
            std::array<char, 512> chunk{};
            std::size_t len = 0;
            while ((len = resp_reply_length(buf)) == 0) {
                if (buf.size() > 64u * 1024u) {
                    throw std::runtime_error("oversized advisory reply");
                }
                auto n = sock->read_some(boost::asio::buffer(chunk));
                buf.append(chunk.data(), n);
            }
            if (buf.rfind("+OK", 0) != 0) {
                throw std::runtime_error("advisory refused: " + buf.substr(0, len));
            }
            return_forward_socket(*endpoint, std::move(sock));
            ++_stats._advisories_sent;
        } catch (const std::exception& e) {
            ++_stats._advisory_failures;
            _logger.log(log_level::debug, "redis gateway: advisory failed",
                        {{"endpoint", *endpoint}, {"error", e.what()}});
        }
    }
}

/// `KYTHIRA.ADVISE <payload> [<group> <touch>]...` from a peer gateway: the
/// reads it served for shards this node leads, and its cache hooks'
/// payload. Internal connections only.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_advise(session& s, const resp_command& cmd)
    -> std::string {
    if (!s._internal) {
        ++_stats._authz_denials;
        return s._writer.error("NOPERM KYTHIRA.ADVISE is for peer gateways only");
    }
    if (cmd._argv.size() < 2 || cmd._argv.size() % 2 != 0) {
        return s._writer.error("ERR wrong number of arguments for 'kythira.advise' command");
    }
    ++_stats._advisories_received;
    for (std::size_t i = 2; i + 1 < cmd._argv.size(); i += 2) {
        group_id_type group{};
        try {
            std::size_t used = 0;
            group = static_cast<group_id_type>(std::stoull(cmd._argv[i], &used));
            if (used != cmd._argv[i].size()) {
                continue;
            }
        } catch (const std::exception&) {
            continue;
        }
        auto* node = data().local_replica(group);
        if (node == nullptr || !node->is_leader()) {
            continue;
        }
        const auto& blob = cmd._argv[i + 1];
        std::vector<std::string> keys;
        try {
            auto decoded = decode_redis_kv_command(std::as_bytes(std::span(blob)));
            if (auto* touch = std::get_if<redis_kv_touch_command>(&decoded)) {
                keys = std::move(touch->_keys);
            }
        } catch (const std::exception&) {
            continue;
        }
        for (const auto& key : keys) {
            // Only keys the shard still holds: a deleted key must not come
            // back into the LRU as a victim that frees nothing.
            auto entry = node->with_state_machine(
                [&key](auto& sm) { return redis_gateway_detail::kv_of(sm).lookup(key); });
            if (entry) {
                touch_lru(group, key);
            }
        }
    }
    if (_cache_hooks._on_advisory && !cmd._argv[1].empty()) {
        _cache_hooks._on_advisory(cmd._argv[1]);
    }
    return s._writer.simple_string("OK");
}

// ── format level and gate (redis-general-data-types task 2) ─────────────────

namespace redis_gateway_detail {
template<typename Id> auto describe_id(const Id& id) -> std::string {
    if constexpr (requires { std::to_string(id); }) {
        return std::to_string(id);
    } else if constexpr (requires(std::ostream& os) { os << id; }) {
        std::ostringstream out;
        out << id;
        return out.str();
    } else {
        return "?";
    }
}
}  // namespace redis_gateway_detail

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::call_peer(const node_id_type& node,
                                                       const std::vector<std::string>& argv)
    -> std::optional<std::string> {
    if (_config._internal_secret.empty() ||
        (!_config._forward_tls && !_config._allow_plaintext_forwarding)) {
        return std::nullopt;
    }
    auto endpoint = forward_endpoint(node);
    if (!endpoint) {
        return std::nullopt;
    }
    const auto budget = _config._command_timeout.count() > 0
                            ? std::chrono::steady_clock::duration{_config._command_timeout}
                            : std::chrono::steady_clock::duration{std::chrono::seconds{5}};
    try {
        auto sock = forward_socket(*endpoint, std::chrono::steady_clock::now() + budget);
        resp_writer w;
        std::vector<std::string> parts;
        parts.reserve(argv.size());
        for (const auto& a : argv) {
            parts.push_back(w.bulk(a));
        }
        auto wire = w.array(parts);
        sock->write(boost::asio::buffer(wire));
        std::string buf;
        std::array<char, 512> chunk{};
        std::size_t len = 0;
        while ((len = resp_reply_length(buf)) == 0) {
            if (buf.size() > 64U * 1024U) {
                throw std::runtime_error("oversized reply from peer gateway");
            }
            auto n = sock->read_some(boost::asio::buffer(chunk));
            buf.append(chunk.data(), n);
        }
        buf.resize(len);
        return_forward_socket(*endpoint, std::move(sock));
        return buf;
    } catch (const std::exception& e) {
        _logger.log(log_level::debug, "redis gateway: peer call failed",
                    {{"endpoint", *endpoint},
                     {"command", argv.empty() ? "" : argv[0]},
                     {"error", e.what()}});
        return std::nullopt;
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::peer_format_level(const node_id_type& node)
    -> std::optional<std::uint16_t> {
    auto reply = call_peer(node, {"KYTHIRA.FORMAT", "LEVEL"});
    if (!reply || reply->size() < 4 || (*reply)[0] != ':') {
        return std::nullopt;
    }
    try {
        std::size_t used = 0;
        const auto body = reply->substr(1, reply->size() - 3);
        const auto v = std::stoul(body, &used);
        if (used != body.size() || v > 0xFFFFU) {
            return std::nullopt;
        }
        return static_cast<std::uint16_t>(v);
    } catch (const std::exception&) {
        return std::nullopt;
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::group_format_level(const std::string& key)
    -> std::optional<std::uint16_t> {
    if constexpr (k_node_format_level < k_redis_typed_values_level) {
        (void)key;
        return k_redis_base_format_level;
    } else {
        redis_data_status status{};
        std::optional<node_id_type> leader;
        auto* node = data().replica_for(key, status, leader);
        if (node == nullptr) {
            return std::nullopt;
        }
        return node->with_state_machine(
            [](auto& sm) { return redis_gateway_detail::kv_of(sm).format_level(); });
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::format_refusal(session& s, const std::string& key,
                                                            std::uint16_t level)
    -> std::optional<std::string> {
    if constexpr (k_string_only_store) {
        (void)key;
        (void)level;
        return s._writer.error(std::string(k_redis_string_only_store_error));
    }
    auto have = group_format_level(key);
    if (have && *have < level) {
        return s._writer.error(std::string(k_redis_format_gate_error));
    }
    return std::nullopt;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::mutable_exec(const session& s, const std::string& key)
    -> bool {
    if (!_config._immutable_values || !s._identity ||
        !redis_acl::key_is_mutable(*s._identity, key)) {
        return false;
    }
    return typed_ready(key);
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::typed_ready(const std::string& key) -> bool {
    const auto have = group_format_level(key);
    return !have || *have >= k_redis_typed_values_level;
}

/// typed_ready() cannot see the gate of a group with no replica here (a
/// front end without data), so it guesses the gate is up and the command
/// takes its typed path. If the data node then refused the record before
/// its gate, nothing was applied, and the caller retries on the path a node
/// that could see the gate would have taken.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::refused_by_remote_gate(const std::string& key,
                                                                    std::string_view reply)
    -> bool {
    return !group_format_level(key) && reply.size() == k_redis_format_gate_error.size() + 3 &&
           reply.front() == '-' &&
           reply.substr(1, k_redis_format_gate_error.size()) == k_redis_format_gate_error;
}

/// The `KYTHIRA.FORMAT STATUS` reply, encoded as RESP2 bulk text: this
/// node's level, then each local replica's gate.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::format_status_text() -> std::string {
    std::ostringstream out;
    out << "node_level:" << reported_format_level() << "\r\n"
        << "binary_level:" << k_redis_format_level << "\r\n";
    for (const auto& g : data().local_groups()) {
        auto* node = data().local_replica(g);
        // Only key-range groups hold Redis data. The snapshot-isolation
        // build's timestamp oracle group owns no keys and never takes the
        // gate; listing it at level 2 made UPGRADE wait out its whole
        // budget for a group that will never change.
        if (node == nullptr || !data().holds_keys(g)) {
            continue;
        }
        std::uint16_t level = 0;
        if constexpr (k_node_format_level >= k_redis_typed_values_level) {
            level = node->with_state_machine(
                [](auto& sm) { return redis_gateway_detail::kv_of(sm).format_level(); });
        }
        out << "group:" << redis_gateway_detail::describe_id(g)
            << ":gate=" << (level == 0 ? k_redis_base_format_level : level) << "\r\n";
    }
    resp_writer w;
    return w.bulk(out.str());
}

// ---- the catalog group (redis-general-data-types task 23) ----------------

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::catalog_data_endpoints() -> std::vector<std::string> {
    std::vector<std::string> out;
    auto add = [&](std::string ep) {
        if (std::find(out.begin(), out.end(), ep) == out.end()) {
            out.push_back(std::move(ep));
        }
    };
    if (_config._layer_roles.has(layers::role::data)) {
        std::set<node_id_type> nodes;
        for (const auto& r : data().all_routes()) {
            nodes.insert(r.voters().begin(), r.voters().end());
            nodes.insert(r.learners().begin(), r.learners().end());
        }
        // A replica founded on a node outside every group's voters.
        if (_config._catalog) {
            for (const auto& v : _config._catalog->voters()) {
                if (auto id = node_id_traits<node_id_type>::from_text(v)) {
                    nodes.insert(*id);
                }
            }
        }
        for (const auto& n : nodes) {
            if (auto ep = forward_endpoint(n)) {
                add(std::move(*ep));
            }
        }
    }
    for (const auto& ep : _config._data_nodes) {
        add(ep);
    }
    return out;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::catalog() -> redis_catalog::access& {
    const std::scoped_lock lock(_catalog_mu);
    if (!_catalog_access) {
        redis_catalog::access::hooks h;
        h._local = _config._catalog;
        h._call = [this](const std::string& endpoint, const std::vector<std::string>& argv) {
            return data_call(endpoint, argv);
        };
        h._data_nodes = [this] { return catalog_data_endpoints(); };
        h._endpoint_of = [this](const std::string& text) -> std::optional<std::string> {
            auto id = node_id_traits<node_id_type>::from_text(text);
            return id ? forward_endpoint(*id) : std::nullopt;
        };
        h._peers = _config._catalog_peers ? _config._catalog_peers
                                          : std::function<std::vector<std::string>()>{};
        h._timeout = std::max(_config._command_timeout, std::chrono::milliseconds{500});
        _catalog_access = std::make_unique<redis_catalog::access>(std::move(h));
    }
    return *_catalog_access;
}

/// `KYTHIRA.DATA CATALOG ...`: a peer's catalog call (redis_catalog_access.hpp).
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_catalog_data(session& s,
                                                                 const resp_command& cmd)
    -> std::string {
    if (!s._internal) {
        audit(s, "KYTHIRA.DATA", "internal command from a client");
        return s._writer.error("NOPERM KYTHIRA.DATA is internal to the gateways");
    }
    const std::vector<std::string> args(cmd._argv.begin() + 2, cmd._argv.end());
    auto r = catalog().handle(args);
    // A writer waits for this answer, so what the new version changes is
    // in force before it replies: ACL SETUSER's users (Requirement 33.1)
    // and the notification flags.
    if (!args.empty() && resp_to_upper(args.front()) == "REFRESH") {
        // Never the import here: it writes, and the writer is waiting.
        acl_sync(false, false);
        refresh_notify_flags(false);
        refresh_client_pause(false);
        keyspace_sync(false);
        database_sync(false);
    }
    if (r.index() == 1) {
        return s._writer.error(std::get<1>(r));
    }
    return s._writer.bulk(std::get<0>(r));
}

/// `KYTHIRA.CATALOG`: the cluster settings in the catalog group (design
/// Component 15). Reads come from this node's replica or its cached copy;
/// a write replies once every gateway and front end the node knows has the
/// new version, and names any that did not confirm.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_catalog(session& s, const resp_command& cmd)
    -> std::string {
    if (auto e = authorize(s, "KYTHIRA.CATALOG", {})) {
        return *e;
    }
    if (cmd._argv.size() < 2) {
        return s._writer.error("ERR wrong number of arguments for 'kythira.catalog' command");
    }
    const auto sub = resp_to_upper(cmd._argv[1]);
    const auto no_catalog = [&] {
        return s._writer.error("ERR this cluster has no catalog yet (KYTHIRA.FORMAT UPGRADE " +
                               std::to_string(redis_catalog::k_redis_catalog_level) + ")");
    };
    auto& cat = catalog();
    if (sub == "STATUS" && cmd._argv.size() == 2) {
        std::ostringstream out;
        auto local = _config._catalog;
        const bool held = local && local->held();
        out << "replica:" << (held ? "yes" : "no") << "\r\n";
        if (held) {
            out << "group:" << local->group_id() << "\r\n"
                << "leading:" << (local->leading() ? "yes" : "no") << "\r\n"
                << "leader:" << local->leader().value_or("-") << "\r\n";
            std::string voters;
            for (const auto& v : local->voters()) {
                voters += (voters.empty() ? "" : ",") + v;
            }
            out << "voters:" << voters << "\r\n";
        }
        const auto st = cat.read(_config._catalog_max_age);
        out << "version:" << (st ? st->_version : 0) << "\r\n";
        out << "settings:" << (st ? st->list(redis_catalog::section::setting).size() : 0) << "\r\n";
        if (const auto age = cat.cache_age()) {
            out << "cache-age-ms:" << age->first.count() << "\r\n"
                << "cache-leader:" << (age->second.empty() ? "-" : age->second) << "\r\n";
        }
        return s._writer.bulk(out.str());
    }
    if (sub == "VERSION" && cmd._argv.size() == 2) {
        const auto st = cat.read(_config._catalog_max_age);
        if (!st) {
            return no_catalog();
        }
        return s._writer.integer(static_cast<std::int64_t>(st->_version));
    }
    if ((sub == "GET" && cmd._argv.size() == 3) || (sub == "LIST" && cmd._argv.size() == 2)) {
        const auto st = cat.read(_config._catalog_max_age);
        if (!st) {
            return no_catalog();
        }
        if (sub == "GET") {
            auto v = st->get(redis_catalog::section::setting, cmd._argv[2]);
            return v ? s._writer.bulk(*v) : s._writer.null();
        }
        std::vector<std::string> parts;
        for (const auto& [name, value] : st->list(redis_catalog::section::setting)) {
            parts.push_back(s._writer.bulk(name));
            parts.push_back(s._writer.bulk(value));
        }
        return s._writer.array(parts);
    }
    if ((sub == "SET" && cmd._argv.size() == 4) || (sub == "DEL" && cmd._argv.size() == 3)) {
        if (cmd._argv[2].empty()) {
            return s._writer.error("ERR a catalog setting needs a name");
        }
        redis_catalog::batch b;
        if (sub == "SET") {
            b._ops.emplace_back(
                redis_catalog::put_op{redis_catalog::section::setting, cmd._argv[2], cmd._argv[3]});
        } else {
            b._ops.emplace_back(
                redis_catalog::delete_op{redis_catalog::section::setting, cmd._argv[2]});
        }
        audit(s, "KYTHIRA.CATALOG", sub + " " + cmd._argv[2]);
        auto r = cat.write(b);
        if (r.index() == 1) {
            return s._writer.error(std::get<1>(r));
        }
        const auto& out = std::get<0>(r);
        if (!out._unconfirmed.empty()) {
            std::string names;
            for (const auto& n : out._unconfirmed) {
                names += (names.empty() ? "" : ", ") + n;
            }
            _logger.log(log_level::warning,
                        "redis catalog: a change applied but these nodes did not confirm it",
                        {{"nodes", names}, {"version", std::to_string(out._result._version)}});
            return s._writer.error("TRYAGAIN the change applied (catalog version " +
                                   std::to_string(out._result._version) +
                                   ") but these nodes did not confirm it: " + names);
        }
        if (sub == "SET") {
            return s._writer.simple_string("OK");
        }
        return s._writer.integer(out._result._status == redis_catalog::apply_status::changed ? 1
                                                                                             : 0);
    }
    return s._writer.error(
        "ERR unknown subcommand or wrong number of arguments for 'KYTHIRA.CATALOG'. Try STATUS, "
        "VERSION, GET <setting>, SET <setting> <value>, DEL <setting> or LIST");
}

/// `UPGRADE 4`'s founding step: the voters are up to five data nodes (an odd
/// number, so a majority is a clear one), chosen here once and sent to every
/// one of them, so every founding replica starts from one configuration.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::found_catalog(session& s)
    -> std::optional<std::string> {
    std::set<node_id_type> nodes;
    for (const auto& r : data().all_routes()) {
        nodes.insert(r.voters().begin(), r.voters().end());
    }
    if (nodes.empty()) {
        return s._writer.error("ERR KYTHIRA.FORMAT routing is still loading, retry");
    }
    auto& cat = catalog();
    // An existing catalog (a repeated UPGRADE): nothing to found.
    if (_config._catalog && _config._catalog->held()) {
        return std::nullopt;
    }
    if (cat.read(std::chrono::milliseconds{0})) {
        return std::nullopt;
    }
    std::vector<std::string> voters;
    for (const auto& n : nodes) {
        if (voters.size() == 5) {
            break;
        }
        voters.push_back(node_id_traits<node_id_type>::to_text(n));
    }
    if (voters.size() % 2 == 0) {
        voters.pop_back();
    }
    const auto self = node_id_traits<node_id_type>::to_text(data().self());
    const auto missed = cat.found(voters, self);
    if (missed.size() * 2 >= voters.size()) {
        std::string names;
        for (const auto& m : missed) {
            names += (names.empty() ? "" : ", ") + m;
        }
        return s._writer.error("ERR KYTHIRA.FORMAT could not found the catalog group: " + names +
                               " did not take a replica (each needs the data layer and a build "
                               "at level " +
                               std::to_string(redis_catalog::k_redis_catalog_level) +
                               "); the upgrade is idempotent, retry");
    }
    if (!missed.empty()) {
        std::string names;
        for (const auto& m : missed) {
            names += (names.empty() ? "" : ", ") + m;
        }
        _logger.log(log_level::warning,
                    "redis catalog: founded without some voters; they join when the leader "
                    "reaches them",
                    {{"missed", names}});
    }
    return std::nullopt;
}

/// `KYTHIRA.FORMAT STATUS`: this node's level and each local group's gate.
/// `KYTHIRA.FORMAT LEVEL`: this node's level, as an integer (what peers ask).
/// `KYTHIRA.FORMAT UPGRADE <level>`: see `format_upgrade`.
/// `KYTHIRA.FORMAT GATE <level> <key>`: internal only; propose the gate to
/// `key`'s group from here, its leader.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_format(session& s, const resp_command& cmd)
    -> std::string {
    if (cmd._argv.size() < 2) {
        return s._writer.error("ERR wrong number of arguments for 'kythira.format' command");
    }
    const auto sub = resp_to_upper(cmd._argv[1]);
    const bool internal_hop = s._internal && (sub == "LEVEL" || sub == "GATE" || sub == "STATUS");
    if (!internal_hop) {
        if (auto e = authorize(s, "KYTHIRA.FORMAT", {})) {
            return *e;
        }
    }
    auto parse_level = [](const std::string& text) -> std::optional<std::uint16_t> {
        if (text.empty() || text.size() > 5 ||
            !std::ranges::all_of(text, [](char c) { return c >= '0' && c <= '9'; })) {
            return std::nullopt;
        }
        const auto v = std::stoul(text);
        return v <= 0xFFFFU ? std::optional<std::uint16_t>(static_cast<std::uint16_t>(v))
                            : std::nullopt;
    };
    if (sub == "LEVEL" && cmd._argv.size() == 2) {
        return s._writer.integer(reported_format_level());
    }
    if (sub == "STATUS" && cmd._argv.size() == 2) {
        return format_status_text();
    }
    if (sub == "UPGRADE" && cmd._argv.size() == 3) {
        auto level = parse_level(cmd._argv[2]);
        if (!level) {
            return s._writer.error("ERR KYTHIRA.FORMAT UPGRADE needs a format level");
        }
        return format_upgrade(s, *level);
    }
    if (sub == "GATE" && cmd._argv.size() == 4) {
        if (!s._internal) {
            ++_stats._authz_denials;
            return s._writer.error("NOPERM KYTHIRA.FORMAT GATE is for peer gateways only");
        }
        auto level = parse_level(cmd._argv[2]);
        if (!level || *level > reported_format_level()) {
            return s._writer.error("ERR KYTHIRA.FORMAT GATE above this node's format level");
        }
        const auto entry =
            encode_redis_kv_command(redis_kv_format_gate_command{cmd._argv[3], *level});
        try {
            auto future = data().propose(cmd._argv[3], entry, _config._command_timeout);
            if (!future.wait(_config._command_timeout)) {
                return s._writer.error("ERR timeout proposing the format gate");
            }
            (void)std::move(future).get();
            return s._writer.simple_string("OK");
        } catch (const std::exception& e) {
            return s._writer.error(std::string("ERR format gate not applied: ") + e.what());
        }
    }
    return s._writer.error(
        "ERR unknown subcommand or wrong number of arguments for "
        "'KYTHIRA.FORMAT'. Try STATUS, LEVEL or UPGRADE <level>");
}

/// Design Component 8: refuse unless every node holding a replica of any
/// group reports at least `level`, naming the ones that do not; then propose
/// `format_gate{level}` to every group, from here when this node leads it
/// and through its leader otherwise, until each applies. Groups a split made
/// meanwhile inherit the gate through `split_state`; the walk is repeated
/// until it finds no group it has not gated. Safe to repeat: a gate at or
/// below a group's level changes nothing.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::format_upgrade(session& s, std::uint16_t level)
    -> std::string {
    if (level < k_redis_typed_values_level || level > k_redis_format_level) {
        return s._writer.error("ERR KYTHIRA.FORMAT UPGRADE level must be between " +
                               std::to_string(k_redis_typed_values_level) + " and " +
                               std::to_string(k_redis_format_level));
    }
    auto routes = data().all_routes();
    if (routes.empty()) {
        return s._writer.error("ERR KYTHIRA.FORMAT routing is still loading, retry");
    }
    // 1. Every node with a replica of any group, and this one.
    std::set<node_id_type> nodes{data().self()};
    for (const auto& r : routes) {
        nodes.insert(r.voters().begin(), r.voters().end());
        nodes.insert(r.learners().begin(), r.learners().end());
    }
    std::vector<std::string> behind;
    for (const auto& n : nodes) {
        const auto have =
            n == data().self() ? std::optional(reported_format_level()) : peer_format_level(n);
        if (!have) {
            behind.push_back(redis_gateway_detail::describe_id(n) + " (no answer)");
        } else if (*have < level) {
            behind.push_back(redis_gateway_detail::describe_id(n) + " (level " +
                             std::to_string(*have) + ")");
        }
    }
    if (!behind.empty()) {
        std::string names;
        for (const auto& b : behind) {
            names += (names.empty() ? "" : ", ") + b;
        }
        return s._writer.error("ERR KYTHIRA.FORMAT cannot reach level " + std::to_string(level) +
                               ": nodes below it: " + names);
    }
    // 1b. Level 4 founds the catalog group (task 23) before any group is
    // gated, so a refusal here leaves the cluster at its old level.
    if (level >= redis_catalog::k_redis_catalog_level) {
        if (auto refused = found_catalog(s)) {
            return *refused;
        }
    }
    // 2. Gate every group.
    std::set<group_id_type> gated;
    const auto deadline = std::chrono::steady_clock::now() +
                          std::max(_config._command_timeout * 4, std::chrono::milliseconds{1000});
    for (int pass = 0; pass < 8; ++pass) {
        if (pass > 0) {
            routes = data().all_routes();
        }
        bool any_new = false;
        for (const auto& r : routes) {
            if (gated.contains(r.group_id())) {
                continue;
            }
            any_new = true;
            const std::string key = data().key_in(r);
            const auto entry = encode_redis_kv_command(redis_kv_format_gate_command{key, level});
            std::optional<node_id_type> to;
            while (std::chrono::steady_clock::now() < deadline) {
                try {
                    auto future = data().propose(key, entry, _config._command_timeout);
                    if (future.wait(_config._command_timeout)) {
                        (void)std::move(future).get();
                        gated.insert(r.group_id());
                        break;
                    }
                } catch (const shard_not_leader_exception<group_id_type, node_id_type>& e) {
                    to = e.leader_hint();
                } catch (const std::exception&) {
                    to.reset();
                }
                if (!to) {
                    to = data().leader_of(key);
                }
                if (to && *to != data().self()) {
                    auto reply =
                        call_peer(*to, {"KYTHIRA.FORMAT", "GATE", std::to_string(level), key});
                    if (reply && reply->rfind("+OK", 0) == 0) {
                        gated.insert(r.group_id());
                        break;
                    }
                }
                std::this_thread::sleep_for(std::chrono::milliseconds{50});
                to.reset();
            }
            if (!gated.contains(r.group_id())) {
                return s._writer.error("ERR KYTHIRA.FORMAT could not gate group " +
                                       redis_gateway_detail::describe_id(r.group_id()) +
                                       "; the gate is idempotent, retry");
            }
        }
        if (!any_new) {
            break;
        }
    }
    // 3. Until every replica has applied it, a node whose replica of a
    // group lags would still refuse typed commands for that group; wait
    // (within the same budget) until every node reports every group it
    // holds at the level, so OK means typed values work everywhere.
    const auto all_at_level = [level](std::string_view status) {
        std::size_t pos = 0;
        while ((pos = status.find("gate=", pos)) != std::string_view::npos) {
            pos += 5;
            std::uint16_t have = 0;
            const auto end = status.find_first_not_of("0123456789", pos);
            const auto digits = status.substr(pos, end - pos);
            if (std::from_chars(digits.data(), digits.data() + digits.size(), have).ec !=
                    std::errc{} ||
                have < level) {
                return false;
            }
        }
        return true;
    };
    std::set<node_id_type> waiting = nodes;
    while (!waiting.empty() && std::chrono::steady_clock::now() < deadline) {
        for (auto it = waiting.begin(); it != waiting.end();) {
            std::optional<std::string> status;
            if (*it == data().self()) {
                status = format_status_text();
            } else {
                status = call_peer(*it, {"KYTHIRA.FORMAT", "STATUS"});
            }
            if (status && status->starts_with('$') && all_at_level(*status)) {
                it = waiting.erase(it);
            } else {
                ++it;
            }
        }
        if (!waiting.empty()) {
            std::this_thread::sleep_for(std::chrono::milliseconds{20});
        }
    }
    if (!waiting.empty()) {
        // The gate is committed in every group; the laggards apply it as
        // they catch up.
        _logger.log(log_level::warning, "redis gateway: format gate not yet applied everywhere",
                    {{"level", std::to_string(level)}, {"nodes", std::to_string(waiting.size())}});
    }
    // 4. The cluster's level, as a catalog setting front ends can read
    // (design Component 8 step 3), once the catalog exists.
    if (level >= redis_catalog::k_redis_catalog_level) {
        redis_catalog::batch b;
        b._ops.emplace_back(redis_catalog::put_op{
            redis_catalog::section::setting,
            std::string(redis_catalog::k_catalog_format_level_setting), std::to_string(level)});
        auto r = catalog().write(b);
        if (r.index() == 1) {
            return s._writer.error(std::get<1>(r) + " (every group is gated at level " +
                                   std::to_string(level) + "; the upgrade is idempotent, retry)");
        }
    }
    _logger.log(log_level::info, "redis gateway: format gate applied",
                {{"level", std::to_string(level)}, {"groups", std::to_string(gated.size())}});
    return s._writer.simple_string("OK");
}

// ── tier 1 strings (redis-general-data-types task 3) ────────────────────────

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::propose_exec(
    session& s, const resp_command& cmd, const std::string& key, redis_command_id id,
    std::vector<std::string> args, bool may_grow, std::optional<std::string> mutable_bits,
    int replans) -> std::string {
    const auto name = resp_to_upper(cmd._argv[0]);
    const auto keys = redis_exec_keys(id, args);
    // Requirement 5: whether each key is in one of the user's mutable
    // prefixes. apply() decides against the stored value.
    std::string bits;
    if (mutable_bits) {
        bits = *mutable_bits;
    } else {
        for (const auto& k : keys) {
            bits += s._identity && redis_acl::key_is_mutable(*s._identity, k) ? '1' : '0';
        }
    }
    if (s._txn_view != nullptr) {
        return txn_view_exec(s, name, key, id, args, bits);
    }
    // The hop to a leader elsewhere carries the record, not the command.
    resp_command hop;
    hop._argv = {"KYTHIRA.EXEC", std::to_string(static_cast<unsigned>(id)), bits,
                 may_grow ? "1" : "0"};
    hop._argv.insert(hop._argv.end(), args.begin(), args.end());
    // A leader that does not know KYTHIRA.EXEC runs a build from before
    // format levels (a rolling upgrade's old node). The group cannot have
    // passed the gate, which every replica must answer, so the reply is
    // the one a replica here below the gate gives.
    // XREADGROUP's hop comes back in RESP2 as it is (below), since its
    // RESP3 form is a map the generic null rewrite cannot restore.
    const bool xreadgroup = id == redis_command_id::xreadgroup;
    const auto forwarded = [&](std::string reply) -> std::string {
        if (reply.starts_with("-ERR unknown command 'KYTHIRA.EXEC'")) {
            return s._writer.error(std::string(k_redis_format_gate_error));
        }
        if (xreadgroup && s._writer.version() >= 3 && !reply.starts_with('-')) {
            if (auto tree = parse_resp2_reply(reply)) {
                redis_stream_detail::resp3_of_resp2(*tree, id, {});
                return render_redis_reply(*tree, s._writer.version());
            }
        }
        return reply;
    };
    // Plan (Component 5): every key in one group, or a cross-group write.
    if (keys.size() > 1) {
        std::optional<group_id_type> group;
        bool split = false;
        for (const auto& k : keys) {
            auto desc = data().route(k);
            if (!desc) {
                return s._writer.error("ERR no shard owns this key");
            }
            if (group && *group != desc->group_id()) {
                split = true;
            }
            group = desc->group_id();
        }
        if (split) {
            return cross_group_exec(s, id, args, bits);
        }
    }
    std::string error;
    std::optional<node_id_type> forward_to;
    // No replica here (a front end without data, task 16): the record goes
    // to the data node over KYTHIRA.DATA PROPOSE, where apply() refuses it
    // before the gate as it would locally.
    const bool remote = data().remote_for(key);
    if (!remote) {
        auto* node = locate(key, error, forward_to);
        if (node != nullptr && !node->is_leader()) {
            forward_to = node->known_leader();
            error = s._writer.error("ERR shard has no reachable leader, retry");
            node = nullptr;
        }
        if (node == nullptr) {
            if (forward_to) {
                if (auto reply = forward(s, hop, *forward_to, xreadgroup)) {
                    return forwarded(std::move(*reply));
                }
            }
            return error;
        }
    }
    if (auto refused = format_refusal(s, key, k_redis_typed_values_level)) {
        return *refused;
    }
    // The space hooks belong to the disk-backed store, which a front end
    // without data cannot run.
    if (may_grow && !remote) {
        if (auto refused = space_refusal(key)) {
            ++_stats._space_refusals;
            emit("redis.space_refusals", name);
            return s._writer.error("ERR " + *refused + ", retry later");
        }
    }
    const auto exec = make_redis_exec_record(key, static_cast<std::uint16_t>(id), args, now_ms(),
                                             _config._immutable_values, bits);
    const auto encoded = encode_redis_kv_command(exec);
    std::vector<std::byte> result;
    bool moved = false;
    if (!submit(s, key, encoded, error, forward_to, &result, keys.size() > 1 ? &keys : nullptr,
                &moved)) {
        if (moved && replans < 3) {
            // A split moved a key between routing and submission
            // (Requirement 6.5): the routes are learnt, so plan again.
            return propose_exec(s, cmd, key, id, std::move(args), may_grow, bits, replans + 1);
        }
        if (forward_to) {
            if (auto reply = forward(s, hop, *forward_to, xreadgroup)) {
                return forwarded(std::move(*reply));
            }
        }
        return error;
    }
    if (result.size() == 1 &&
        result[0] == static_cast<std::byte>(redis_v3_apply_status::refused_before_gate)) {
        return s._writer.error(std::string(k_redis_format_gate_error));
    }
    redis_reply reply;
    try {
        reply = decode_redis_reply(result);
    } catch (const redis_reply_error& e) {
        _logger.log(log_level::error, "redis gateway: undecodable exec reply",
                    {{"command", name}, {"error", e.what()}});
        return s._writer.error("ERR internal error decoding the reply");
    }
    if (reply.is_error()) {
        if (reply._text.rfind("ERR value conflict", 0) == 0) {
            ++_stats._value_conflicts;
            emit("redis.value_conflicts", name);
        }
    } else {
        ++_stats._writes;
        emit("redis.writes", name);
        if (auto desc = data().route(key)) {
            if (id == redis_command_id::getdel) {
                forget_lru(desc->group_id(), key);
            } else {
                touch_lru(desc->group_id(), key);
            }
        }
    }
    // Sorted-set pops answer member, score pairs: flat in RESP2.
    if (s._writer.version() < 3 && redis_zset_detail::is_zset_write(id)) {
        reply = redis_flatten_pairs(std::move(reply));
    }
    // XREADGROUP answers a map of keys in RESP3.
    if (s._writer.version() >= 3 && id == redis_command_id::xreadgroup) {
        redis_stream_detail::resp3_of_resp2(reply, id, {});
    }
    return render_redis_reply(reply, s._writer.version());
}

namespace redis_gateway_detail {
/// A positive expiry in `unit_ms` units from `text`, as an absolute ms
/// deadline from `now`; `nullopt` when not a positive integer or when it
/// overflows (Redis: "invalid expire time").
inline auto absolute_deadline(std::string_view text, std::uint64_t unit_ms, bool absolute,
                              std::uint64_t now) -> std::optional<std::uint64_t> {
    const auto v = redis_string_detail::parse_int64(text);
    if (!v || *v <= 0) {
        return std::nullopt;
    }
    const auto u = static_cast<std::uint64_t>(*v);
    if (u > std::numeric_limits<std::uint64_t>::max() / unit_ms / 2) {
        return std::nullopt;
    }
    const auto ms = u * unit_ms;
    if (absolute) {
        return ms;
    }
    if (ms > std::numeric_limits<std::uint64_t>::max() / 2 - now) {
        return std::nullopt;
    }
    return now + ms;
}
}  // namespace redis_gateway_detail

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_internal_exec(session& s,
                                                                  const resp_command& cmd)
    -> std::string {
    if (!s._internal) {
        audit(s, "KYTHIRA.EXEC", "internal command from a client");
        return s._writer.error("NOPERM KYTHIRA.EXEC is internal to the gateways");
    }
    const auto& a = cmd._argv;
    if (a.size() < 5 || a[2].empty() || a[2].find_first_not_of("01") != std::string::npos ||
        (a[3] != "0" && a[3] != "1")) {
        return s._writer.error("ERR syntax error");
    }
    const auto id = redis_string_detail::parse_u64(a[1]);
    if (!id || *id > 0xFFFFU) {
        return s._writer.error("ERR syntax error");
    }
    const auto command = static_cast<redis_command_id>(*id);
    const auto* info = find_redis_command(command);
    if (info == nullptr || info->status != redis_command_status::shipped) {
        return s._writer.error("ERR unknown command id " + a[1]);
    }
    std::vector<std::string> args(a.begin() + 4, a.end());
    if (command == redis_command_id::eval) {
        // A script's hop to its group's leader (task 26): the body as the
        // client sent it, then numkeys, keys and arguments; the sender's
        // mutable bits stand for the client's identity.
        if (args.size() < 2) {
            return s._writer.error("ERR syntax error");
        }
        const auto n = redis_string_detail::parse_u64(args[1]);
        if (!n || *n == 0 || *n > args.size() - 2 || *n != a[2].size()) {
            return s._writer.error("ERR syntax error");
        }
        auto parsed = parse_redis_script_shebang(args[0]);
        if (const auto* e = std::get_if<std::string>(&parsed)) {
            return s._writer.error(*e);
        }
        const auto split = args.begin() + 2 + static_cast<std::ptrdiff_t>(*n);
        const std::vector<std::string> keys(args.begin() + 2, split);
        const std::vector<std::string> script_args(split, args.end());
        return run_script(s, args[0], std::get<redis_script_shebang>(parsed), keys, script_args,
                          false, a[2]);
    }
    if (command == redis_command_id::fcall) {
        // A function's hop (task 28): its name, numkeys, keys, arguments.
        if (args.size() < 2) {
            return s._writer.error("ERR syntax error");
        }
        const auto n = redis_string_detail::parse_u64(args[1]);
        if (!n || *n == 0 || *n > args.size() - 2 || *n != a[2].size()) {
            return s._writer.error("ERR syntax error");
        }
        const auto split = args.begin() + 2 + static_cast<std::ptrdiff_t>(*n);
        const std::vector<std::string> keys(args.begin() + 2, split);
        const std::vector<std::string> fn_args(split, args.end());
        return run_function(s, args[0], keys, fn_args, false, a[2]);
    }
    const auto keys = redis_exec_keys(command, args);
    if (keys.empty()) {
        return s._writer.error("ERR syntax error");
    }
    const auto& key = keys.front();
    return propose_exec(s, cmd, key, command, std::move(args), a[3] == "1", a[2]);
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_string_write(session& s, std::string_view upper,
                                                                 const resp_command& cmd)
    -> std::string {
    const auto& a = cmd._argv;
    const auto& key = a[1];
    if (auto e = authorize(s, upper, {key})) {
        return *e;
    }
    std::string lower(upper);
    for (auto& c : lower) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    const auto syntax = [&] { return s._writer.error("ERR syntax error"); };
    const auto bad_expire = [&] {
        return s._writer.error("ERR invalid expire time in '" + lower + "' command");
    };
    const auto oversize = [&](std::size_t n) -> std::optional<std::string> {
        if (n > _config._max_value_bytes) {
            ++_stats._oversize_rejections;
            emit("redis.oversize_rejections", upper);
            return s._writer.error("ERR value exceeds the configured maximum of " +
                                   std::to_string(_config._max_value_bytes) + " bytes");
        }
        return std::nullopt;
    };
    const auto max_bytes = std::to_string(_config._max_value_bytes);
    using redis_gateway_detail::absolute_deadline;

    if (upper == "SET") {
        bool nx = false;
        bool xx = false;
        bool get = false;
        bool keepttl = false;
        std::optional<std::uint64_t> pxat;
        bool expiry_given = false;
        for (std::size_t i = 3; i < a.size(); ++i) {
            const auto opt = resp_to_upper(a[i]);
            if (opt == "NX" && !xx) {
                nx = true;
            } else if (opt == "XX" && !nx) {
                xx = true;
            } else if (opt == "GET") {
                get = true;
            } else if (opt == "KEEPTTL" && !expiry_given) {
                keepttl = true;
            } else if ((opt == "EX" || opt == "PX" || opt == "EXAT" || opt == "PXAT") && !keepttl &&
                       !expiry_given && i + 1 < a.size()) {
                expiry_given = true;
                const bool seconds = opt == "EX" || opt == "EXAT";
                const bool absolute = opt == "EXAT" || opt == "PXAT";
                pxat = absolute_deadline(a[++i], seconds ? 1000 : 1, absolute, now_ms());
                if (!pxat) {
                    return bad_expire();
                }
            } else {
                return syntax();
            }
        }
        if (get) {
            if (auto e =
                    authorize(s, upper, {key}, redis_key_access::read | redis_key_access::write)) {
                return *e;
            }
        }
        if (auto e = oversize(a[2].size())) {
            return *e;
        }
        std::vector<std::string> args{key, a[2]};
        if (nx) {
            args.emplace_back("NX");
        }
        if (xx) {
            args.emplace_back("XX");
        }
        if (get) {
            args.emplace_back("GET");
        }
        if (pxat) {
            args.emplace_back("PXAT");
            args.push_back(std::to_string(*pxat));
        } else if (keepttl) {
            args.emplace_back("KEEPTTL");
        }
        return propose_exec(s, cmd, key, redis_command_id::set, std::move(args), true);
    }
    if (upper == "SETNX") {
        if (auto e = oversize(a[2].size())) {
            return *e;
        }
        return propose_exec(s, cmd, key, redis_command_id::setnx, {key, a[2]}, true);
    }
    if (upper == "GETSET") {
        if (auto e = oversize(a[2].size())) {
            return *e;
        }
        return propose_exec(s, cmd, key, redis_command_id::set, {key, a[2], "GET"}, true);
    }
    if (upper == "SETEX") {
        const auto pxat = absolute_deadline(a[2], 1000, false, now_ms());
        if (!pxat) {
            return bad_expire();
        }
        if (auto e = oversize(a[3].size())) {
            return *e;
        }
        return propose_exec(s, cmd, key, redis_command_id::set,
                            {key, a[3], "PXAT", std::to_string(*pxat)}, true);
    }
    if (upper == "PSETEX") {
        const auto pxat = absolute_deadline(a[2], 1, false, now_ms());
        if (!pxat) {
            return bad_expire();
        }
        if (auto e = oversize(a[3].size())) {
            return *e;
        }
        return propose_exec(s, cmd, key, redis_command_id::set,
                            {key, a[3], "PXAT", std::to_string(*pxat)}, true);
    }
    if (upper == "INCR" || upper == "DECR" || upper == "INCRBY" || upper == "DECRBY") {
        std::int64_t delta = upper == "DECR" ? -1 : 1;
        if (upper == "INCRBY" || upper == "DECRBY") {
            const auto v = redis_string_detail::parse_int64(a[2]);
            if (!v) {
                return s._writer.error("ERR value is not an integer or out of range");
            }
            if (upper == "DECRBY") {
                if (*v == std::numeric_limits<std::int64_t>::min()) {
                    return s._writer.error("ERR decrement would overflow");
                }
                delta = -*v;
            } else {
                delta = *v;
            }
        }
        return propose_exec(s, cmd, key, redis_command_id::incrby, {key, std::to_string(delta)},
                            true);
    }
    if (upper == "INCRBYFLOAT") {
        // An infinite increment goes to apply(): Redis checks the stored
        // value first, so a non-numeric value answers "not a valid float"
        // and a numeric one "would produce NaN or Infinity".
        if (!parse_redis_float128(a[2])) {
            return s._writer.error("ERR value is not a valid float");
        }
        return propose_exec(s, cmd, key, redis_command_id::incrbyfloat, {key, a[2]}, true);
    }
    if (upper == "GETDEL") {
        return propose_exec(s, cmd, key, redis_command_id::getdel, {key}, false);
    }
    if (upper == "GETEX") {
        std::vector<std::string> args{key};
        if (a.size() >= 3) {
            const auto opt = resp_to_upper(a[2]);
            if (opt == "PERSIST" && a.size() == 3) {
                args.emplace_back("PERSIST");
            } else if ((opt == "EX" || opt == "PX" || opt == "EXAT" || opt == "PXAT") &&
                       a.size() == 4) {
                const bool seconds = opt == "EX" || opt == "EXAT";
                const bool absolute = opt == "EXAT" || opt == "PXAT";
                const auto pxat = absolute_deadline(a[3], seconds ? 1000 : 1, absolute, now_ms());
                if (!pxat) {
                    return bad_expire();
                }
                args.emplace_back("PXAT");
                args.push_back(std::to_string(*pxat));
            } else {
                return syntax();
            }
        }
        return propose_exec(s, cmd, key, redis_command_id::getex, std::move(args), false);
    }
    if (upper == "APPEND") {
        if (auto e = oversize(a[2].size())) {
            return *e;
        }
        return propose_exec(s, cmd, key, redis_command_id::append, {key, a[2], max_bytes}, true);
    }
    if (upper == "EXPIRE" || upper == "PEXPIRE" || upper == "EXPIREAT" || upper == "PEXPIREAT") {
        // Redis order: options, then the integer, then overflow.
        unsigned flags = 0;
        std::vector<std::string> names;
        for (std::size_t i = 3; i < a.size(); ++i) {
            const auto f = redis_expiry_detail::parse_expire_flag(a[i]);
            if (!f) {
                return s._writer.error("ERR Unsupported option " + a[i]);
            }
            flags |= *f;
            names.push_back(resp_to_upper(a[i]));
        }
        if (const auto conflict = redis_expiry_detail::expire_flags_conflict(flags);
            !conflict.empty()) {
            return s._writer.error(std::string(conflict));
        }
        const auto v = redis_string_detail::parse_int64(a[2]);
        if (!v) {
            return s._writer.error("ERR value is not an integer or out of range");
        }
        constexpr auto k_max = std::numeric_limits<std::int64_t>::max();
        constexpr auto k_min = std::numeric_limits<std::int64_t>::min();
        auto when = *v;
        if (upper == "EXPIRE" || upper == "EXPIREAT") {
            if (when > k_max / 1000 || when < k_min / 1000) {
                return bad_expire();
            }
            when *= 1000;
        }
        if (upper == "EXPIRE" || upper == "PEXPIRE") {
            const auto now = static_cast<std::int64_t>(now_ms());
            if (when > k_max - now) {
                return bad_expire();
            }
            when += now;
        }
        std::vector<std::string> args{key, std::to_string(when)};
        args.insert(args.end(), names.begin(), names.end());
        return propose_exec(s, cmd, key, redis_command_id::pexpireat, std::move(args), false);
    }
    if (upper == "PERSIST") {
        return propose_exec(s, cmd, key, redis_command_id::persist, {key}, false);
    }
    if (upper == "SETRANGE") {
        const auto offset = redis_string_detail::parse_int64(a[2]);
        if (!offset) {
            return s._writer.error("ERR value is not an integer or out of range");
        }
        if (*offset < 0) {
            return s._writer.error("ERR offset is out of range");
        }
        if (static_cast<std::uint64_t>(*offset) + a[3].size() >
            std::min<std::uint64_t>(_config._max_value_bytes, k_redis_max_string_bytes)) {
            return s._writer.error(std::string(redis_string_detail::k_too_big));
        }
        return propose_exec(s, cmd, key, redis_command_id::setrange,
                            {key, std::to_string(*offset), a[3], max_bytes}, true);
    }
    return syntax();
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_multi_key_write(session& s,
                                                                    std::string_view upper,
                                                                    const resp_command& cmd)
    -> std::string {
    const auto& a = cmd._argv;
    std::vector<std::string> args;
    redis_command_id id{};
    bool may_grow = false;
    if (upper == "DEL" || upper == "UNLINK") {
        id = upper == "DEL" ? redis_command_id::del : redis_command_id::unlink;
        args.assign(a.begin() + 1, a.end());
    } else if (upper == "RENAME" || upper == "RENAMENX") {
        id = upper == "RENAME" ? redis_command_id::rename : redis_command_id::renamenx;
        args = {a[1], a[2]};
    } else if (upper == "COPY") {
        id = redis_command_id::copy;
        args = {a[1], a[2]};
        may_grow = true;
        bool replace = false;
        std::optional<std::uint32_t> to_db;
        for (std::size_t i = 3; i < a.size(); ++i) {
            const auto opt = resp_to_upper(a[i]);
            if (opt == "REPLACE") {
                replace = true;
            } else if (opt == "DB" && i + 1 < a.size()) {
                const auto parsed = redis_databases::parse_index(a[++i], databases_served());
                if (parsed._error == redis_databases::index_error::not_an_integer) {
                    return s._writer.error("ERR value is not an integer or out of range");
                }
                if (parsed._error) {
                    return s._writer.error("ERR DB index is out of range");
                }
                to_db = parsed._db;
            } else {
                return s._writer.error("ERR syntax error");
            }
        }
        // Into another database (task 44): one transaction across the two
        // key spaces.
        // The database the command runs in: inside EXEC, a queued SELECT's.
        const auto& scope = redis_gateway_detail::t_database;
        const auto here = scope._owner == static_cast<const void*>(this) ? scope._space : 0;
        if (to_db && database_space(*to_db) != here) {
            if (auto e = authorize(s, upper, {std::string_view(a[1]), std::string_view(a[2])})) {
                return *e;
            }
            if (s._txn_space_view) {
                return txn_view_copy_between(s, a[1], a[2], *to_db, replace, false);
            }
            return copy_between_databases(s, a[1], a[2], *to_db, replace, false);
        }
        if (replace) {
            args.emplace_back("REPLACE");
        }
    } else if (upper == "MSETNX") {
        id = redis_command_id::msetnx;
        args.assign(a.begin() + 1, a.end());
        may_grow = true;
        for (std::size_t i = 1; i < args.size(); i += 2) {
            if (args[i].size() > _config._max_value_bytes) {
                ++_stats._oversize_rejections;
                emit("redis.oversize_rejections", upper);
                return s._writer.error("ERR value exceeds the configured maximum of " +
                                       std::to_string(_config._max_value_bytes) + " bytes");
            }
        }
    } else {
        return s._writer.error("ERR syntax error");
    }
    // Views into the command's own arguments, which outlive the call.
    std::vector<std::string_view> key_views;
    for (const auto pos : redis_exec_key_positions(id, args)) {
        key_views.emplace_back(a[pos + 1]);
    }
    // Per position for COPY and RENAME (redis_command_key_access_at): the
    // destination is only written.
    if (auto e = authorize(s, upper, key_views)) {
        return *e;
    }
    const auto first = args[0];
    return propose_exec(s, cmd, first, id, std::move(args), may_grow);
}

/// A multi-key write across groups (Requirement 6.2): one transaction at
/// the connection's isolation. The record is evaluated against the
/// transaction's view by the appliers `apply()` runs, so every command,
/// a collection's included, crosses groups the same way (task 11); the
/// commit installs each changed key's resulting value.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::cross_group_exec(session& s, redis_command_id id,
                                                              const std::vector<std::string>& args,
                                                              const std::string& mutable_bits)
    -> std::string {
    if constexpr (!k_transactional || k_string_only_store) {
        return s._writer.error("CROSSSLOT Keys in request don't hash to the same slot");
    } else {
        if (!_config._transactions) {
            return s._writer.error("CROSSSLOT Keys in request don't hash to the same slot");
        }
        const auto keys = redis_exec_keys(id, args);
        if (keys.empty()) {
            return s._writer.error("ERR syntax error");
        }
        try {
            txn_client client(*this);
            coordinator_type coordinator(client);
            coordinator.begin(make_options(s));
            auto view = make_txn_view(coordinator, client);
            const auto t = now_ms();
            const auto record =
                make_redis_exec_record(keys.front(), static_cast<std::uint16_t>(id), args, t,
                                       _config._immutable_values, mutable_bits);
            std::optional<redis_reply> reply;
            try {
                reply = apply_redis_exec(view, record, t);
            } catch (...) {
                if (auto failed = view.failure()) {
                    std::rethrow_exception(failed);
                }
                throw;
            }
            if (!reply) {
                coordinator.rollback();
                return s._writer.error("ERR syntax error");
            }
            // XREADGROUP answers a map of keys in RESP3.
            if (s._writer.version() >= 3 && id == redis_command_id::xreadgroup) {
                redis_stream_detail::resp3_of_resp2(*reply, id, {});
            }
            if (reply->is_error() || view.writes().empty()) {
                coordinator.rollback();
                if (reply->is_error() && reply->_text.rfind("ERR value conflict", 0) == 0) {
                    ++_stats._value_conflicts;
                    emit("redis.value_conflicts", "exec");
                }
                return render_redis_reply(*reply, s._writer.version());
            }
            if (auto refused = stage_txn_writes(s, coordinator, view)) {
                coordinator.rollback();
                return *refused;
            }
            auto outcome = coordinator.commit();
            if (auto e = outcome_error(s, outcome); !e.empty()) {
                return e;
            }
            ++_stats._writes;
            for (const auto& [key, entry] : view.writes()) {
                if (auto desc = data().route(key)) {
                    if (entry) {
                        touch_lru(desc->group_id(), key);
                    } else {
                        forget_lru(desc->group_id(), key);
                    }
                }
            }
            return render_redis_reply(*reply, s._writer.version());
        } catch (const std::exception& e) {
            return s._writer.error(std::string("ERR transaction failed: ") + e.what() + ", retry");
        }
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_key_read(session& s, std::string_view upper,
                                                             const resp_command& cmd)
    -> std::string {
    std::vector<std::string_view> keys;
    std::size_t first = 1;
    if (upper == "OBJECT") {
        const auto sub = resp_to_upper(cmd._argv[1]);
        if (sub != "ENCODING" || cmd._argv.size() != 3) {
            return s._writer.error("ERR unknown subcommand or wrong number of arguments for '" +
                                   cmd._argv[1] + "'. Try OBJECT HELP.");
        }
        first = 2;
    }
    for (std::size_t i = first; i < cmd._argv.size(); ++i) {
        keys.emplace_back(cmd._argv[i]);
    }
    if (auto e = authorize(s, upper == "OBJECT" ? "OBJECT|ENCODING" : upper, keys)) {
        return *e;
    }
    std::int64_t touched = 0;
    for (std::size_t i = first; i < cmd._argv.size(); ++i) {
        const auto& key = cmd._argv[i];
        auto r = read_local(s, key);
        if (!r._error.empty()) {
            if (r._forward_to && cmd._argv.size() == first + 1) {
                if (auto reply = forward(s, cmd, *r._forward_to)) {
                    return *reply;
                }
            } else if (r._forward_to && (upper == "TOUCH" || upper == "EXISTS")) {
                // One key of several: ask its node about that key alone.
                resp_command one{{std::string(upper), key}};
                const auto reply = forward(s, one, *r._forward_to);
                if (reply && *reply == ":1\r\n") {
                    ++touched;
                    continue;
                }
                if (reply && *reply == ":0\r\n") {
                    continue;
                }
            }
            return r._error;
        }
        const bool present = r._entry && !is_expired(*r._entry);
        if (upper == "PTTL" || upper == "EXPIRETIME" || upper == "PEXPIRETIME") {
            const auto id = upper == "PTTL"         ? redis_command_id::pttl
                            : upper == "EXPIRETIME" ? redis_command_id::expiretime
                                                    : redis_command_id::pexpiretime;
            const auto reply = redis_expiry_read_reply(
                id, present, present ? r._entry->_expire_at_ms : 0, now_ms());
            return render_redis_reply(*reply, s._writer.version());
        }
        if (upper == "TYPE" || upper == "OBJECT") {
            const std::vector<std::string> encoding{"ENCODING"};
            if (auto typed = redis_collection_read(
                    r._entry.get(),
                    upper == "TYPE" ? redis_command_id::type : redis_command_id::object, encoding,
                    now_ms())) {
                return render_redis_reply(*typed, s._writer.version());
            }
        }
        if (upper == "TYPE") {
            return s._writer.simple_string(present ? "string" : "none");
        }
        if (upper == "OBJECT") {
            if (!present) {
                return s._writer.null();
            }
            // D16: the encoding Redis would choose for these bytes.
            const auto size = value_access::size(*r._entry);
            if (size <= 20) {
                auto bytes = value_access::read(r._context, *r._entry);
                if (bytes) {
                    const auto view = bytes->view();
                    const std::string_view text(reinterpret_cast<const char*>(view.data()),
                                                view.size());
                    if (redis_string_detail::parse_int64(text)) {
                        return s._writer.bulk("int");
                    }
                }
            }
            return s._writer.bulk(size <= 44 ? "embstr" : "raw");
        }
        touched += present ? 1 : 0;
        if (present && upper == "TOUCH") {
            if (auto desc = data().route(key)) {
                touch_lru(desc->group_id(), key);
            }
        }
    }
    return s._writer.integer(touched);
}

// ─────────────────────────────────────────────────────────────────────────────
// DUMP, RESTORE, MIGRATE, OBJECT (task 43, redis_dump_restore.hpp)
// ─────────────────────────────────────────────────────────────────────────────

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::dump_of(session& s, const std::string& key,
                                                     std::string& error,
                                                     std::optional<node_id_type>& forward_to)
    -> std::optional<std::pair<std::string, std::uint64_t>> {
    auto r = read_local(s, key);
    if (!r._error.empty()) {
        // The key's leader is elsewhere: ask it for the payload and the
        // deadline (two reads, as Redis's own MIGRATE reads TTL and DUMP
        // apart). Commands like MIGRATE are not forwarded whole: the hop
        // runs as the internal user, which may not run @dangerous ones.
        if (r._forward_to && !s._internal && _config._forwarding && _data.remote() == nullptr) {
            const auto dump = forward_argv({"DUMP", key}, *r._forward_to, "DUMP");
            const auto deadline =
                dump ? forward_argv({"PEXPIRETIME", key}, *r._forward_to, "PEXPIRETIME")
                     : std::nullopt;
            const auto body = dump ? parse_resp2_reply(*dump) : std::nullopt;
            const auto when = deadline ? parse_resp2_reply(*deadline) : std::nullopt;
            if (body && when) {
                if (body->_kind == redis_reply_kind::null) {
                    return std::nullopt;
                }
                if (body->_kind == redis_reply_kind::bulk &&
                    when->_kind == redis_reply_kind::integer) {
                    return std::pair{body->_text, static_cast<std::uint64_t>(
                                                      std::max<std::int64_t>(when->_integer, 0))};
                }
                if (body->_kind == redis_reply_kind::error) {
                    error = s._writer.error(body->_text);
                    return std::nullopt;
                }
            }
        }
        error = std::move(r._error);
        forward_to = r._forward_to;
        return std::nullopt;
    }
    if (!r._entry || is_expired(*r._entry)) {
        return std::nullopt;
    }
    std::string bytes;
    if (redis_entry_type(*r._entry) == redis_value_type::string) {
        auto value = value_access::read(r._context, *r._entry);
        if (!value) {
            // A chunk vanished or failed its hash after the lookup.
            return std::nullopt;
        }
        const auto view = value->view();
        bytes.assign(reinterpret_cast<const char*>(view.data()), view.size());
    }
    try {
        const auto value = redis_rdb_value_of(*r._entry, bytes);
        return std::pair{rdb_dump_value(value, rdb_dump_format_for(value)),
                         static_cast<std::uint64_t>(r._entry->_expire_at_ms)};
    } catch (const rdb_error& e) {
        error = s._writer.error(std::string("ERR cannot serialize the value: ") + e.what());
        return std::nullopt;
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_dump(session& s, const resp_command& cmd)
    -> std::string {
    const auto& key = cmd._argv[1];
    if (auto e = authorize(s, "DUMP", {key})) {
        return *e;
    }
    std::string error;
    std::optional<node_id_type> forward_to;
    auto dump = dump_of(s, key, error, forward_to);
    if (!error.empty()) {
        if (forward_to) {
            if (auto reply = forward(s, cmd, *forward_to)) {
                return *reply;
            }
        }
        return error;
    }
    if (!dump) {
        return s._writer.null();
    }
    return s._writer.bulk(dump->first);
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_restore(session& s, const resp_command& cmd)
    -> std::string {
    const auto& a = cmd._argv;
    const auto& key = a[1];
    if (auto e = authorize(s, "RESTORE", {key})) {
        return *e;
    }
    auto parsed = parse_redis_restore(a);
    if (const auto* err = std::get_if<std::string>(&parsed)) {
        return s._writer.error(*err);
    }
    const auto& opt = std::get<redis_restore_options>(parsed);
    rdb_value_limits limits;
    limits._max_string_bytes =
        std::max<std::uint64_t>(_config._max_value_bytes, _config._max_collection_bytes);
    auto decoded = redis_restore_payload(a[3], limits);
    if (const auto* err = std::get_if<std::string>(&decoded)) {
        return s._writer.error(*err);
    }
    auto& value = std::get<redis_restore_value>(decoded);
    // A sorted set is a level-8 value: below it, an older replica could
    // not read the snapshot that holds it.
    if (value._type == "zset") {
        if (auto refused = format_refusal(s, key, k_redis_zset_level)) {
            return *refused;
        }
    }
    // Likewise a stream at level 9.
    if (value._type == "stream") {
        if (auto refused = format_refusal(s, key, k_redis_stream_level)) {
            return *refused;
        }
        // And one with consumer groups at level 10: its sixth element is
        // the group count.
        if (value._elements.size() > 5 && value._elements[5] != "0") {
            if (auto refused = format_refusal(s, key, k_redis_stream_group_level)) {
                return *refused;
            }
        }
    }
    // A JSON document at level 16, and only in a build that serves JSON:
    // without the module Redis cannot read the value either.
    if (value._type == "json") {
        if (!_config._json) {
            return s._writer.error("ERR Bad data format");
        }
        if (auto refused = format_refusal(s, key, k_redis_json_level)) {
            return *refused;
        }
    }
    if (value._type == "string") {
        if (value._bytes > _config._max_value_bytes) {
            ++_stats._oversize_rejections;
            emit("redis.oversize_rejections", "RESTORE");
            return s._writer.error("ERR value exceeds the configured maximum of " +
                                   std::to_string(_config._max_value_bytes) + " bytes");
        }
    } else if (value._count > _config._max_collection_elements) {
        return s._writer.error("ERR collection exceeds the configured maximum of " +
                               std::to_string(_config._max_collection_elements) + " elements");
    } else if (value._bytes > _config._max_collection_bytes) {
        return s._writer.error("ERR collection exceeds the configured maximum of " +
                               std::to_string(_config._max_collection_bytes) + " bytes");
    }
    auto args = make_redis_restore_args(key, opt._replace, opt._absttl, opt._ttl_ms,
                                        std::move(value._type), std::move(value._elements));
    return propose_exec(s, cmd, key, redis_command_id::restore, std::move(args), true);
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_object(session& s, const resp_command& cmd)
    -> std::string {
    const auto& a = cmd._argv;
    const auto sub = resp_to_upper(a[1]);
    if (sub == "HELP" && a.size() == 2) {
        std::vector<std::string> lines;
        for (const auto& line : redis_object_help()) {
            lines.push_back(s._writer.simple_string(line));
        }
        return s._writer.array(lines);
    }
    if (a.size() != 3 || (sub != "IDLETIME" && sub != "FREQ" && sub != "REFCOUNT")) {
        return s._writer.error("ERR unknown subcommand or wrong number of arguments for '" + a[1] +
                               "'. Try OBJECT HELP.");
    }
    const auto& key = a[2];
    if (auto e = authorize(s, "OBJECT", {key})) {
        return *e;
    }
    auto r = read_local(s, key);
    if (!r._error.empty()) {
        if (r._forward_to) {
            if (auto reply = forward(s, cmd, *r._forward_to)) {
                return *reply;
            }
        }
        return r._error;
    }
    if (!r._entry || is_expired(*r._entry)) {
        return s._writer.null();
    }
    const auto policy = _live._maxmemory_policy.load();
    if (sub == "FREQ" || sub == "IDLETIME") {
        // The statistics are the leader's, fed by the followers' reads
        // (Requirement 46.4): a follower asks it.
        if (auto desc = data().route(key)) {
            auto* node = data().local_replica(desc->group_id());
            if (node != nullptr && !node->is_leader()) {
                if (const auto leader = node->known_leader(); leader && *leader != data().self()) {
                    if (auto reply = forward(s, cmd, *leader)) {
                        return *reply;
                    }
                }
            }
        }
    }
    if (sub == "FREQ") {
        if (!redis_memory::uses_lfu(policy)) {
            return s._writer.error(std::string(k_redis_object_freq_error));
        }
        return s._writer.integer(access_frequency(key));
    }
    if (sub == "IDLETIME" && redis_memory::uses_lfu(policy)) {
        return s._writer.error(std::string(redis_memory::k_idletime_error));
    }
    if (sub == "IDLETIME") {
        // Leader-local access statistics (Requirement 44.3): reads go to
        // the leader unless the connection reads from any replica.
        return s._writer.integer(idle_seconds(key));
    }
    const auto type = redis_entry_type(*r._entry);
    std::string bytes;
    if (type == redis_value_type::string && value_access::size(*r._entry) <= 4) {
        if (auto value = value_access::read(r._context, *r._entry)) {
            const auto view = value->view();
            bytes.assign(reinterpret_cast<const char*>(view.data()), view.size());
        }
    }
    return s._writer.integer(redis_object_refcount(type, bytes));
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::is_own_endpoint(const std::string& host,
                                                             std::uint16_t port) -> bool {
    // Every address `host:port` resolves to, as (family, address, port).
    using address = std::tuple<int, std::string, std::uint16_t>;
    const auto resolve = [](const std::string& h, std::uint16_t p) {
        std::vector<address> out;
        addrinfo hints{};
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        addrinfo* res = nullptr;
        const auto service = std::to_string(p);
        if (getaddrinfo(h.empty() ? nullptr : h.c_str(), service.c_str(), &hints, &res) != 0) {
            return out;
        }
        for (auto* ai = res; ai != nullptr; ai = ai->ai_next) {
            std::array<char, INET6_ADDRSTRLEN> text{};
            const void* raw = nullptr;
            if (ai->ai_family == AF_INET) {
                raw = &reinterpret_cast<const sockaddr_in*>(ai->ai_addr)->sin_addr;
            } else if (ai->ai_family == AF_INET6) {
                raw = &reinterpret_cast<const sockaddr_in6*>(ai->ai_addr)->sin6_addr;
            } else {
                continue;
            }
            if (inet_ntop(ai->ai_family, raw, text.data(), text.size()) != nullptr) {
                out.emplace_back(ai->ai_family, text.data(), p);
            }
        }
        freeaddrinfo(res);
        return out;
    };
    const auto target = resolve(host, port);
    if (target.empty()) {
        return false;
    }
    // This host's own addresses, for listeners bound to every interface.
    std::set<std::string> local{"127.0.0.1", "::1"};
    ifaddrs* ifs = nullptr;
    if (getifaddrs(&ifs) == 0) {
        for (auto* i = ifs; i != nullptr; i = i->ifa_next) {
            if (i->ifa_addr == nullptr) {
                continue;
            }
            std::array<char, INET6_ADDRSTRLEN> text{};
            const void* raw = nullptr;
            if (i->ifa_addr->sa_family == AF_INET) {
                raw = &reinterpret_cast<const sockaddr_in*>(i->ifa_addr)->sin_addr;
            } else if (i->ifa_addr->sa_family == AF_INET6) {
                raw = &reinterpret_cast<const sockaddr_in6*>(i->ifa_addr)->sin6_addr;
            } else {
                continue;
            }
            if (inet_ntop(i->ifa_addr->sa_family, raw, text.data(), text.size()) != nullptr) {
                local.insert(text.data());
            }
        }
        freeifaddrs(ifs);
    }
    const auto matches = [&](const std::string& endpoint) {
        if (endpoint.empty()) {
            return false;
        }
        std::pair<std::string, std::uint16_t> hp;
        try {
            hp = redis_gateway_detail::parse_listen(endpoint);
        } catch (const std::exception&) {
            return false;
        }
        if (hp.second != port) {
            return false;
        }
        if (hp.first.empty() || hp.first == "0.0.0.0" || hp.first == "::") {
            return std::ranges::any_of(
                target, [&](const address& t) { return local.contains(std::get<1>(t)); });
        }
        for (const auto& mine : resolve(hp.first, hp.second)) {
            if (std::ranges::find(target, mine) != target.end()) {
                return true;
            }
        }
        return false;
    };
    if (matches(_config._listen) || matches(_config._tls_listen) ||
        matches(_config._advertise_address)) {
        return true;
    }
    // Every other gateway this one forwards to.
    std::set<node_id_type> nodes;
    for (const auto& route : _data.all_routes()) {
        nodes.insert(route.voters().begin(), route.voters().end());
        nodes.insert(route.learners().begin(), route.learners().end());
    }
    for (const auto& node : nodes) {
        if (auto endpoint = forward_endpoint(node); endpoint && matches(*endpoint)) {
            return true;
        }
    }
    return false;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_migrate(session& s, const resp_command& cmd)
    -> std::string {
    auto parsed = parse_redis_migrate(cmd._argv);
    if (const auto* err = std::get_if<std::string>(&parsed)) {
        return s._writer.error(*err);
    }
    const auto& o = std::get<redis_migrate_options>(parsed);
    std::vector<std::string_view> key_views(o._keys.begin(), o._keys.end());
    if (auto e = authorize(s, "MIGRATE", key_views)) {
        return *e;
    }
    // Requirement 44.2: another gateway of this cluster holds the same keys.
    if (is_own_endpoint(o._host, o._port)) {
        return s._writer.error(
            "ERR MIGRATE to a gateway of this Kythira cluster is pointless: the keyspace is "
            "shared");
    }
    // Serialize every key that exists, with the time it has left.
    struct item {
        std::string _key;
        std::string _dump;
        std::uint64_t _ttl_ms = 0;
    };
    std::vector<item> items;
    const auto now = now_ms();
    for (const auto& key : o._keys) {
        std::string error;
        std::optional<node_id_type> forward_to;
        auto dump = dump_of(s, key, error, forward_to);
        if (!error.empty()) {
            return error;
        }
        if (!dump) {
            continue;
        }
        const auto deadline = dump->second;
        const std::uint64_t ttl = deadline == 0 ? 0 : (deadline > now ? deadline - now : 1);
        items.push_back({key, std::move(dump->first), ttl});
    }
    if (items.empty()) {
        return s._writer.simple_string("NOKEY");
    }

    // One connection, the whole exchange inside the timeout.
    resp_writer w;
    std::string wire;
    std::size_t preamble = 0;
    const auto command = [&](const std::vector<std::string>& argv) {
        std::vector<std::string> parts;
        parts.reserve(argv.size());
        for (const auto& x : argv) {
            parts.push_back(w.bulk(x));
        }
        wire += w.array(parts);
    };
    if (o._password) {
        command(o._user ? std::vector<std::string>{"AUTH", *o._user, *o._password}
                        : std::vector<std::string>{"AUTH", *o._password});
        ++preamble;
    }
    if (o._db != 0) {
        command({"SELECT", std::to_string(o._db)});
        ++preamble;
    }
    for (const auto& it : items) {
        std::vector<std::string> argv{"RESTORE", it._key, std::to_string(it._ttl_ms), it._dump};
        if (o._replace) {
            argv.emplace_back("REPLACE");
        }
        command(argv);
    }
    redis_forward_link link(nullptr);
    link.set_deadline(std::chrono::steady_clock::now() + std::chrono::milliseconds{o._timeout_ms});
    try {
        link.connect(o._host, o._port);
    } catch (const std::exception&) {
        return s._writer.error("IOERR error or timeout connecting to the client");
    }
    std::vector<std::string> replies;
    try {
        link.write(boost::asio::buffer(wire));
        std::string buf;
        std::array<char, 16 * 1024> chunk{};
        while (replies.size() < preamble + items.size()) {
            std::size_t len = 0;
            while ((len = resp_reply_length(buf)) == 0) {
                if (buf.size() > 1024U * 1024U) {
                    throw std::runtime_error("oversized reply");
                }
                const auto n = link.read_some(boost::asio::buffer(chunk));
                buf.append(chunk.data(), n);
            }
            replies.push_back(buf.substr(0, len));
            buf.erase(0, len);
        }
    } catch (const std::exception&) {
        return s._writer.error("IOERR error or timeout reading to target instance");
    }
    const auto target_error = [&](const std::string& reply) {
        // "-<message>\r\n" -> "ERR Target instance replied with error: <message>"
        return s._writer.error("ERR Target instance replied with error: " +
                               reply.substr(1, reply.size() - 3));
    };
    for (std::size_t i = 0; i < preamble; ++i) {
        if (replies[i].starts_with('-')) {
            return target_error(replies[i]);
        }
    }
    std::vector<std::string> moved;
    std::optional<std::string> failure;
    for (std::size_t i = 0; i < items.size(); ++i) {
        const auto& reply = replies[preamble + i];
        if (reply.starts_with('-')) {
            if (!failure) {
                failure = reply;
            }
        } else {
            moved.push_back(items[i]._key);
        }
    }
    // Keys the target took leave here unless COPY, as Redis's MIGRATE does
    // even when a later key failed.
    if (!o._copy && !moved.empty()) {
        const auto first = moved.front();
        auto deleted = propose_exec(s, cmd, first, redis_command_id::del, std::move(moved), false);
        if (deleted.starts_with('-')) {
            return deleted;
        }
    }
    if (failure) {
        return target_error(*failure);
    }
    return s._writer.simple_string("OK");
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_collection(session& s,
                                                               const redis_command_info& info,
                                                               const resp_command& cmd)
    -> std::string {
    const auto id = static_cast<redis_command_id>(info.id);
    const auto& a = cmd._argv;
    const auto& key = a[1];
    const std::string upper(info.name);
    const auto max_bytes = std::to_string(_config._max_collection_bytes);
    const auto max_count = std::to_string(_config._max_collection_elements);

    if (auto reply = handle_list_command(s, info, cmd)) {
        return *reply;
    }
    // Commands naming several keys.
    switch (id) {
        case redis_command_id::sinter:
        case redis_command_id::sunion:
        case redis_command_id::sdiff:
        case redis_command_id::sintercard:
            return handle_set_algebra(s, id, cmd);
        case redis_command_id::smove: {
            if (auto e = authorize(s, upper, {a[1], a[2]})) {
                return *e;
            }
            return propose_exec(s, cmd, a[1], id, {a[1], a[2], max_bytes, max_count, a[3]}, true);
        }
        case redis_command_id::sinterstore:
        case redis_command_id::sunionstore:
        case redis_command_id::sdiffstore: {
            std::vector<std::string_view> sources(a.begin() + 2, a.end());
            if (auto e = authorize(s, upper, {a[1]}, redis_key_access::write)) {
                return *e;
            }
            if (auto e = authorize(s, upper, sources, redis_key_access::read)) {
                return *e;
            }
            std::vector<std::string> args{a[1], max_bytes, max_count};
            args.insert(args.end(), a.begin() + 2, a.end());
            return propose_exec(s, cmd, a[1], id, std::move(args), true);
        }
        default:
            break;
    }
    if (auto e = authorize(s, upper, {key})) {
        return *e;
    }
    if (id == redis_command_id::spop) {
        return handle_spop(s, cmd);
    }
    if (id == redis_command_id::sadd) {
        std::vector<std::string> args{key, max_bytes, max_count};
        args.insert(args.end(), a.begin() + 2, a.end());
        return propose_exec(s, cmd, key, id, std::move(args), true);
    }
    if (id == redis_command_id::srem) {
        std::vector<std::string> args(a.begin() + 1, a.end());
        return propose_exec(s, cmd, key, id, std::move(args), false);
    }
    if (redis_hash_detail::is_hash_field_expiry_write(id)) {
        // The arguments as the client sent them: apply() reads them as
        // Redis does, with the record's command time as the base of a
        // relative deadline, so every replica reaches the same one.
        if (auto refused = format_refusal(s, key, k_redis_hash_ttl_level)) {
            return *refused;
        }
        std::vector<std::string> args(a.begin() + 1, a.end());
        return propose_exec(s, cmd, key, id, std::move(args), false);
    }
    if (redis_hash_detail::is_hash_setex(id)) {
        // HSETEX: the limits after the key, as HSET has them, then the
        // client's arguments.
        if (auto refused = format_refusal(s, key, k_redis_hash_ttl_level)) {
            return *refused;
        }
        std::vector<std::string> args{key, std::to_string(_config._max_collection_bytes),
                                      std::to_string(_config._max_collection_elements)};
        args.insert(args.end(), a.begin() + 2, a.end());
        return propose_exec(s, cmd, key, id, std::move(args), true);
    }
    if (redis_hash_detail::is_hash_write(id)) {
        std::vector<std::string> args{key};
        if (id != redis_command_id::hdel) {
            args.push_back(std::to_string(_config._max_collection_bytes));
            args.push_back(std::to_string(_config._max_collection_elements));
        }
        if (id == redis_command_id::hincrby && !redis_string_detail::parse_int64(a[3])) {
            return s._writer.error("ERR value is not an integer or out of range");
        }
        if (id == redis_command_id::hincrbyfloat) {
            const auto incr = parse_redis_float128(a[3]);
            if (!incr) {
                return s._writer.error("ERR value is not a valid float");
            }
            if (!is_finite_redis_float128(*incr)) {
                return s._writer.error("ERR value is NaN or Infinity");
            }
        }
        args.insert(args.end(), a.begin() + 2, a.end());
        return propose_exec(s, cmd, key, id, std::move(args), id != redis_command_id::hdel);
    }

    // A read: arguments the data side expects already valid.
    std::vector<std::string> args(a.begin() + 2, a.end());
    // LINDEX checks the key's type before its index (lindexCommand), so its
    // index is parsed on the data side; LRANGE parses first, as Redis does.
    if (id == redis_command_id::lrange) {
        for (const auto& v : args) {
            if (!redis_string_detail::parse_int64(v)) {
                return s._writer.error("ERR value is not an integer or out of range");
            }
        }
    }
    if (id == redis_command_id::lpos) {
        // LPOS key element [RANK r] [COUNT n] [MAXLEN m], in normal form
        // `element rank count maxlen with-count`.
        std::string rank = "1";
        std::string count = "0";
        std::string maxlen = "0";
        bool with_count = false;
        for (std::size_t i = 1; i < args.size(); i += 2) {
            const auto opt = resp_to_upper(args[i]);
            if (i + 1 >= args.size() || (opt != "RANK" && opt != "COUNT" && opt != "MAXLEN")) {
                return s._writer.error("ERR syntax error");
            }
            const auto v = redis_string_detail::parse_int64(args[i + 1]);
            if (!v) {
                return s._writer.error("ERR value is not an integer or out of range");
            }
            if (opt == "RANK") {
                if (*v == 0) {
                    return s._writer.error(
                        "ERR RANK can't be zero: use 1 to start from the first match, 2 from the "
                        "second ... or use negative to start from the end of the list");
                }
                if (*v == std::numeric_limits<std::int64_t>::min()) {
                    return s._writer.error("ERR value is out of range");
                }
                rank = args[i + 1];
            } else if (opt == "COUNT") {
                if (*v < 0) {
                    return s._writer.error("ERR COUNT can't be negative");
                }
                count = args[i + 1];
                with_count = true;
            } else {
                if (*v < 0) {
                    return s._writer.error("ERR MAXLEN can't be negative");
                }
                maxlen = args[i + 1];
            }
        }
        args = {args[0], rank, count, maxlen, with_count ? "1" : "0"};
    }
    if (id == redis_command_id::srandmember && !args.empty() &&
        !redis_string_detail::parse_int64(args[0])) {
        return s._writer.error("ERR value is not an integer or out of range");
    }
    if (id == redis_command_id::hrandfield && !args.empty()) {
        if (!redis_string_detail::parse_int64(args[0])) {
            return s._writer.error("ERR value is not an integer or out of range");
        }
        if (args.size() == 2) {
            if (resp_to_upper(args[1]) != "WITHVALUES") {
                return s._writer.error("ERR syntax error");
            }
            args[1] = "WITHVALUES";
        }
    }
    if (auto refused = format_refusal(s, key, k_redis_typed_values_level)) {
        return *refused;
    }
    auto r = read_local(s, key);
    if (!r._error.empty()) {
        if (r._forward_to) {
            if (auto reply = forward(s, cmd, *r._forward_to)) {
                if (s._writer.version() < 3) {
                    return *reply;
                }
                // The internal hop answers in RESP2; give a RESP3 client the
                // shapes it expects (Redis's own RESP2 downgrade, undone).
                auto tree = parse_resp2_reply(*reply);
                if (!tree) {
                    return *reply;
                }
                if (id == redis_command_id::hgetall && tree->_kind == redis_reply_kind::array) {
                    tree = redis_reply::map(std::move(tree->_elements));
                } else if (id == redis_command_id::smembers &&
                           tree->_kind == redis_reply_kind::array) {
                    tree = redis_reply::set(std::move(tree->_elements));
                } else if (id == redis_command_id::hrandfield && args.size() == 2 &&
                           tree->_kind == redis_reply_kind::array) {
                    std::vector<redis_reply> pairs;
                    for (std::size_t i = 0; i + 1 < tree->_elements.size(); i += 2) {
                        pairs.push_back(redis_reply::array(
                            {std::move(tree->_elements[i]), std::move(tree->_elements[i + 1])}));
                    }
                    tree = redis_reply::array(std::move(pairs));
                }
                return render_redis_reply(*tree, s._writer.version());
            }
        }
        return r._error;
    }
    if constexpr (requires(const entry_type& e) {
                      e._value;
                      e._expire_at_ms;
                  }) {
        // The handle keeps the entry, and its immutable hash, alive: the
        // reply is built here, after the lock (Requirement 10.2).
        auto reply = evaluate_redis_read(r._entry.get(), id, args, now_ms());
        if (!reply) {
            return s._writer.error("ERR unknown command id " + std::to_string(info.id));
        }
        if (id == redis_command_id::hrandfield && args.size() == 2 && s._writer.version() < 3) {
            *reply = redis_flatten_pairs(std::move(*reply));
        }
        return render_redis_reply(*reply, s._writer.version());
    } else {
        return s._writer.error(std::string(k_redis_string_only_store_error));
    }
}

namespace redis_gateway_detail {

/// A sorted-set reply that crossed a hop (answered in RESP2) in the shape a
/// RESP3 client gets: scores as doubles and pairs nested, as the local
/// path builds it. `pairs`: the reply is a flat run of member, score pairs.
inline auto zset_resp3_of_resp2(redis_reply tree, bool pairs, redis_command_id id) -> redis_reply {
    const auto as_double = [](redis_reply& r) {
        if (r._kind == redis_reply_kind::bulk) {
            r = redis_reply::double_value(std::move(r._text));
        }
    };
    using c = redis_command_id;
    if (tree._kind == redis_reply_kind::bulk &&
        (id == c::zscore || id == c::zincrby || id == c::zadd)) {
        as_double(tree);
        return tree;
    }
    if (tree._kind != redis_reply_kind::array) {
        return tree;
    }
    auto& el = tree._elements;
    if (id == c::zmscore) {
        for (auto& e : el) {
            as_double(e);
        }
        return tree;
    }
    if ((id == c::zrank || id == c::zrevrank) && el.size() == 2) {
        as_double(el[1]);
        return tree;
    }
    if (pairs) {
        std::vector<redis_reply> nested;
        nested.reserve(el.size() / 2);
        for (std::size_t i = 0; i + 1 < el.size(); i += 2) {
            as_double(el[i + 1]);
            nested.push_back(redis_reply::array({std::move(el[i]), std::move(el[i + 1])}));
        }
        return redis_reply::array(std::move(nested));
    }
    if ((id == c::zpopmin || id == c::zpopmax) && el.size() == 2) {
        as_double(el[1]);
    }
    // ZMPOP: the key, then its pairs, nested in both protocols.
    if (id == c::zmpop && el.size() == 2 && el[1]._kind == redis_reply_kind::array) {
        for (auto& p : el[1]._elements) {
            if (p._kind == redis_reply_kind::array && p._elements.size() == 2) {
                as_double(p._elements[1]);
            }
        }
    }
    return tree;
}

}  // namespace redis_gateway_detail

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_zset(session& s, const redis_command_info& info,
                                                         const resp_command& cmd) -> std::string {
    using namespace redis_zset_detail;
    const auto id = static_cast<redis_command_id>(info.id);
    const auto& a = cmd._argv;
    const auto& key = a[1];
    const std::string upper(info.name);
    const auto version = s._writer.version();
    const auto error = [&](std::string_view text) { return s._writer.error(std::string(text)); };
    switch (id) {
        case redis_command_id::zrangestore:
        case redis_command_id::zmpop:
        case redis_command_id::zinter:
        case redis_command_id::zunion:
        case redis_command_id::zdiff:
        case redis_command_id::zinterstore:
        case redis_command_id::zunionstore:
        case redis_command_id::zdiffstore:
        case redis_command_id::zintercard:
            return handle_zset_multi_key(s, info, cmd);
        case redis_command_id::zscan:
            return handle_member_scan(s, upper, cmd);
        default:
            break;
    }
    // Whether the reply is member, score pairs (nested in RESP3, flat in
    // RESP2).
    bool pairs = false;

    // A reply rendered here (`local`) or relayed from another node in RESP2,
    // in the client's protocol.
    const auto shaped = [&](std::string reply) -> std::string {
        if (version < 3 || reply.starts_with('-')) {
            return reply;
        }
        if (auto tree = parse_resp2_reply(reply)) {
            return render_redis_reply(
                redis_gateway_detail::zset_resp3_of_resp2(std::move(*tree), pairs, id), version);
        }
        return reply;
    };

    if (is_zset_write(id)) {
        if (auto e = authorize(s, upper, {key})) {
            return *e;
        }
        auto built =
            write_args(id, a, _config._max_collection_bytes, _config._max_collection_elements);
        if (auto* refusal = std::get_if<redis_reply>(&built)) {
            return render_redis_reply(*refusal, version);
        }
        pairs =
            (id == redis_command_id::zpopmin || id == redis_command_id::zpopmax) && a.size() == 3;
        if (auto refused = format_refusal(s, key, k_redis_zset_level)) {
            return *refused;
        }
        const bool grows = id == redis_command_id::zadd || id == redis_command_id::zincrby;
        return shaped(propose_exec(s, cmd, key, id,
                                   std::get<std::vector<std::string>>(std::move(built)), grows));
    }

    // A read: its arguments checked before the key is looked up.
    if (auto e = authorize(s, upper, {key})) {
        return *e;
    }
    std::vector<std::string> args(a.begin() + 2, a.end());
    auto parsed = parse_zset_read(id, args);
    if (auto* refusal = std::get_if<redis_reply>(&parsed)) {
        return render_redis_reply(*refusal, version);
    }
    const auto& q = std::get<read_query>(parsed);
    pairs = q._with_scores && id != redis_command_id::zrank && id != redis_command_id::zrevrank;
    if (auto refused = format_refusal(s, key, k_redis_zset_level)) {
        return *refused;
    }
    auto r = read_local(s, key);
    if (!r._error.empty()) {
        if (r._forward_to) {
            if (auto reply = forward(s, cmd, *r._forward_to, true)) {
                return shaped(std::move(*reply));
            }
        }
        return r._error;
    }
    if constexpr (requires(const entry_type& e) {
                      e._value;
                      e._expire_at_ms;
                  }) {
        // The handle keeps the entry and its immutable set alive: the reply
        // is built after the lock (Requirement 10.2).
        auto reply = evaluate_redis_read(r._entry.get(), id, args, now_ms());
        if (!reply) {
            return error("ERR unknown command id " + std::to_string(info.id));
        }
        if (version < 3) {
            *reply = redis_flatten_pairs(std::move(*reply));
        }
        return render_redis_reply(*reply, version);
    } else {
        return error(k_redis_string_only_store_error);
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_stream(session& s,
                                                           const redis_command_info& info,
                                                           const resp_command& cmd) -> std::string {
    using namespace redis_stream_detail;
    const auto id = static_cast<redis_command_id>(info.id);
    const auto& a = cmd._argv;
    const auto version = s._writer.version();
    std::string upper(info.name);
    if (id == redis_command_id::xinfo) {
        // HELP, an unknown subcommand and a wrong arity answer before the
        // key is read; the key is the third word.
        if (auto answered = xinfo_precheck(a)) {
            return render_redis_reply(*answered, version);
        }
        upper += "|" + resp_to_upper(a[1]);
    }
    const auto& key = id == redis_command_id::xinfo ? a[2] : a[1];
    const auto error = [&](std::string_view text) { return s._writer.error(std::string(text)); };
    // A reply relayed from another node in RESP2, in the client's protocol
    // (stream replies have one shape in both but for a null array and
    // `XINFO`'s maps).
    const auto sub = id == redis_command_id::xinfo ? resp_to_upper(a[1]) : std::string{};
    const auto shaped = [&](std::string reply) -> std::string {
        if (version < 3 || reply.starts_with('-')) {
            return reply;
        }
        if (auto tree = parse_resp2_reply(reply)) {
            redis_stream_detail::resp3_of_resp2(*tree, id, sub);
            return render_redis_reply(*tree, version);
        }
        return reply;
    };

    if (is_stream_write(id)) {
        if (auto e = authorize(s, upper, {key})) {
            return *e;
        }
        auto built =
            write_args(id, a, _config._max_collection_bytes, _config._max_collection_elements);
        if (auto* refusal = std::get_if<redis_reply>(&built)) {
            return render_redis_reply(*refusal, version);
        }
        if (auto refused = format_refusal(s, key, k_redis_stream_level)) {
            return *refused;
        }
        return shaped(propose_exec(s, cmd, key, id,
                                   std::get<std::vector<std::string>>(std::move(built)),
                                   id == redis_command_id::xadd));
    }

    // A read: its arguments checked before the key is looked up.
    if (auto e = authorize(s, upper, {key})) {
        return *e;
    }
    // XINFO's: the subcommand, the key and the rest; XPENDING's: the key,
    // the group and the rest.
    std::vector<std::string> args(
        a.begin() + (id == redis_command_id::xinfo || id == redis_command_id::xpending ? 1 : 2),
        a.end());
    if (id == redis_command_id::xpending) {
        auto parsed = parse_xpending(std::span(args).subspan(1));
        if (auto* refusal = std::get_if<redis_reply>(&parsed)) {
            return render_redis_reply(*refusal, version);
        }
        if (auto refused = format_refusal(s, key, k_redis_stream_group_level)) {
            return *refused;
        }
    }
    if (id == redis_command_id::xrange || id == redis_command_id::xrevrange) {
        auto parsed = parse_range(id == redis_command_id::xrevrange, args);
        if (auto* refusal = std::get_if<redis_reply>(&parsed)) {
            return render_redis_reply(*refusal, version);
        }
    }
    if (auto refused = format_refusal(s, key, k_redis_stream_level)) {
        return *refused;
    }
    auto r = read_local(s, key);
    if (!r._error.empty()) {
        if (r._forward_to) {
            if (auto reply = forward(s, cmd, *r._forward_to, true)) {
                return shaped(std::move(*reply));
            }
        }
        return r._error;
    }
    if constexpr (requires(const entry_type& e) {
                      e._value;
                      e._expire_at_ms;
                  }) {
        // The handle keeps the entry and its immutable stream alive: the
        // reply is built after the lock (Requirement 10.2).
        auto reply = evaluate_redis_read(r._entry.get(), id, args, now_ms());
        if (!reply) {
            return error("ERR unknown command id " + std::to_string(info.id));
        }
        return render_redis_reply(*reply, version);
    } else {
        return error(k_redis_string_only_store_error);
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_json(session& s, const redis_command_info& info,
                                                         const resp_command& cmd) -> std::string {
    using namespace redis_json_detail;
    const auto id = static_cast<redis_command_id>(info.id);
    const auto& a = cmd._argv;
    const auto version = s._writer.version();
    const std::string upper(info.name);
    // A reply from another node (RESP2) in the client's protocol.
    const auto relayed = [&](std::string reply) -> std::string {
        if (version < 3 && id != redis_command_id::json_type) {
            return reply;
        }
        if (auto tree = parse_resp2_reply(reply)) {
            return render_redis_reply(shaped(id, std::move(*tree), version), version);
        }
        return reply;
    };

    if (is_json_write(id)) {
        auto built = write_args(id, a, _config._max_collection_bytes);
        if (auto* refusal = std::get_if<redis_reply>(&built)) {
            return render_redis_reply(*refusal, version);
        }
        auto args = std::get<std::vector<std::string>>(std::move(built));
        number_path_for(id, args, version);
        std::vector<std::string_view> keys;
        for (const auto pos : redis_exec_key_positions(id, args)) {
            keys.emplace_back(args[pos]);
        }
        if (auto e = authorize(s, upper, keys)) {
            return *e;
        }
        for (const auto key : keys) {
            if (auto refused = format_refusal(s, std::string(key), k_redis_json_level)) {
                return *refused;
            }
        }
        const std::string first(keys.front());
        return relayed(propose_exec(s, cmd, first, id, std::move(args), json_may_grow(id)));
    }

    if (auto refusal = read_precheck(id, a, version)) {
        return render_redis_reply(*refusal, version);
    }
    const auto keys = read_keys(id, a);
    if (auto e = authorize(s, upper, keys)) {
        return *e;
    }
    if (id == redis_command_id::json_debug && keys.empty()) {
        // HELP.
        return render_redis_reply(
            redis_reply::array({redis_reply::bulk(std::string(redis_json_cmd::k_debug_help_memory)),
                                redis_reply::bulk(std::string(redis_json_cmd::k_debug_help_help))}),
            version);
    }
    if constexpr (requires(const entry_type& e) {
                      e._value;
                      e._expire_at_ms;
                  }) {
        // One key's answer, here or where it lives, as RESP2's tree. With
        // `whole`, the node where the key lives sends the whole document
        // (`JSON.GET key .`) and the answer is worked out here: RESP2 has
        // no room for the RESP3 types `JSON.RESP` and `FORMAT EXPAND` give.
        const auto one = [&](const std::string& key, const std::vector<std::string>& hop_argv,
                             std::span<const std::string> local_args,
                             bool whole = false) -> std::variant<redis_reply, std::string> {
            if (auto refused = format_refusal(s, key, k_redis_json_level)) {
                return *refused;
            }
            auto r = read_local(s, key);
            if (!r._error.empty()) {
                if (r._forward_to) {
                    const std::vector<std::string> whole_argv{"JSON.GET", key, "."};
                    if (auto reply =
                            forward_argv(whole ? whole_argv : hop_argv, *r._forward_to,
                                         whole ? std::string_view("JSON.GET") : info.name)) {
                        auto tree = parse_resp2_reply(*reply);
                        if (!tree) {
                            return *reply;
                        }
                        if (whole && !tree->is_error()) {
                            if (tree->_kind != redis_reply_kind::bulk) {
                                return evaluate_redis_json_read(nullptr, false, id, local_args);
                            }
                            auto parsed = redis_json::parse(tree->_text);
                            if (parsed._error) {
                                return redis_reply::error("ERR internal error");
                            }
                            return evaluate_redis_json_read(&parsed._value, false, id, local_args);
                        }
                        // A hop's JSON.MGET answers an array of one.
                        if (id == redis_command_id::json_mget &&
                            tree->_kind == redis_reply_kind::array && tree->_elements.size() == 1) {
                            auto only = std::move(tree->_elements.front());
                            return only;
                        }
                        return std::move(*tree);
                    }
                }
                return r._error;
            }
            // The handle keeps the entry and its immutable document alive:
            // the reply is built after the lock (Requirement 10.2).
            if (auto reply = evaluate_redis_read(r._entry.get(), id, local_args, now_ms())) {
                return std::move(*reply);
            }
            return s._writer.error("ERR unknown command id " + std::to_string(info.id));
        };
        if (id == redis_command_id::json_mget) {
            // Each key where it lives (not one snapshot of them all); one
            // path for all of them.
            const std::vector<std::string> path{a.back()};
            std::vector<redis_reply> out;
            for (const auto key : keys) {
                const std::string k(key);
                auto got = one(k, {"JSON.MGET", k, a.back()}, path);
                if (auto* text = std::get_if<std::string>(&got)) {
                    return *text;
                }
                auto& tree = std::get<redis_reply>(got);
                if (tree.is_error()) {
                    return render_redis_reply(tree, version);
                }
                out.push_back(std::move(tree));
            }
            return render_redis_reply(redis_reply::array(std::move(out)), version);
        }
        const bool debug = id == redis_command_id::json_debug;
        const std::vector<std::string> args(a.begin() + (debug ? 3 : 2), a.end());
        const auto hop = id == redis_command_id::json_get ? get_without_format(a) : a;
        bool whole = id == redis_command_id::json_resp;
        if (id == redis_command_id::json_get) {
            const auto request = redis_json_cmd::parse_get(args, version);
            const auto* r = std::get_if<redis_json_cmd::get_request>(&request);
            whole = r != nullptr && r->_expand != redis_json_cmd::expand::none;
        }
        auto got = one(debug ? a[2] : a[1], hop, args, whole);
        if (auto* text = std::get_if<std::string>(&got)) {
            return *text;
        }
        return render_redis_reply(shaped(id, std::get<redis_reply>(std::move(got)), version),
                                  version);
    } else {
        return s._writer.error(std::string(k_redis_string_only_store_error));
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_probabilistic(session& s,
                                                                  const redis_command_info& info,
                                                                  const resp_command& cmd)
    -> std::string {
    const auto id = static_cast<redis_command_id>(info.id);
    const auto& a = cmd._argv;
    const auto version = s._writer.version();
    const std::string upper(info.name);
    // A reply from another node (RESP2) in the client's protocol.
    const auto relayed = [&](std::string reply) -> std::string {
        if (version < 3 || reply.starts_with('-')) {
            return reply;
        }
        if (auto tree = parse_resp2_reply(reply)) {
            return render_redis_reply(redis_probabilistic::from_resp2(id, a, std::move(*tree)),
                                      version);
        }
        return reply;
    };
    // The module checks its words before the key is looked at.
    if (auto refusal = redis_probabilistic::precheck(id, a)) {
        return render_redis_reply(*refusal, version);
    }
    const auto& key = a[1];
    if (auto e = authorize(s, upper, {key})) {
        return *e;
    }
    if (auto refused = format_refusal(s, key, k_redis_probabilistic_level)) {
        return *refused;
    }
    if (redis_probabilistic::is_write(id)) {
        auto built = redis_probabilistic::write_args(id, a, _config._max_collection_bytes);
        if (auto* refusal = std::get_if<redis_reply>(&built)) {
            return render_redis_reply(*refusal, version);
        }
        return relayed(propose_exec(
            s, cmd, key, id, std::get<std::vector<std::string>>(std::move(built)),
            id != redis_command_id::bf_loadchunk && id != redis_command_id::cf_loadchunk &&
                id != redis_command_id::cf_del && id != redis_command_id::cf_compact));
    }
    auto r = read_local(s, key);
    if (!r._error.empty()) {
        if (r._forward_to) {
            if (auto reply = forward(s, cmd, *r._forward_to, true)) {
                return relayed(std::move(*reply));
            }
        }
        return r._error;
    }
    if constexpr (requires(const entry_type& e) {
                      e._value;
                      e._expire_at_ms;
                  }) {
        // The handle keeps the entry and its immutable filter alive: the
        // reply is built after the lock (Requirement 10.2).
        const std::vector<std::string> args(a.begin() + 2, a.end());
        auto reply = evaluate_redis_read(r._entry.get(), id, args, now_ms());
        if (!reply) {
            return s._writer.error("ERR unknown command id " + std::to_string(info.id));
        }
        return render_redis_reply(redis_probabilistic::shaped(id, a, std::move(*reply), version),
                                  version);
    } else {
        return s._writer.error(std::string(k_redis_string_only_store_error));
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::stream_read(session& s,
                                                         const std::vector<std::string>& argv)
    -> std::variant<redis_reply, std::string> {
    const auto* info = find_redis_command(resp_to_upper(argv[0]));
    if (info == nullptr) {
        return s._writer.error("ERR internal error");
    }
    const auto id = static_cast<redis_command_id>(info->id);
    // XINFO's key is its third word, and its arguments start at the
    // subcommand; XPENDING's start at its key.
    const bool xinfo = id == redis_command_id::xinfo;
    const auto& key = argv[xinfo ? 2 : 1];
    auto r = read_local(s, key);
    if (r._error.empty()) {
        if constexpr (requires(const entry_type& e) {
                          e._value;
                          e._expire_at_ms;
                      }) {
            const std::vector<std::string> args(
                argv.begin() + (xinfo || id == redis_command_id::xpending ? 1 : 2), argv.end());
            if (auto reply = evaluate_redis_read(r._entry.get(), id, args, now_ms())) {
                return std::move(*reply);
            }
            return s._writer.error("ERR unknown command id " + std::to_string(info->id));
        } else {
            return s._writer.error(std::string(k_redis_string_only_store_error));
        }
    }
    if (r._forward_to) {
        if (auto reply = forward_argv(argv, *r._forward_to, info->name)) {
            if (auto tree = parse_resp2_reply(*reply)) {
                return std::move(*tree);
            }
            return *reply;
        }
    }
    return r._error;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_stream_group(session& s,
                                                                 const redis_command_info& info,
                                                                 const resp_command& cmd)
    -> std::string {
    using namespace redis_stream_group_detail;
    using c = redis_command_id;
    const auto id = static_cast<redis_command_id>(info.id);
    const auto& a = cmd._argv;
    const auto version = s._writer.version();
    const auto max_bytes = _config._max_collection_bytes;
    const auto max_count = _config._max_collection_elements;
    const auto render = [&](const redis_reply& r) { return render_redis_reply(r, version); };
    // Proposes `args` for the key at `key`, once the key's group is at the
    // consumer-group level.
    const auto propose = [&](const std::string& key, std::vector<std::string> args,
                             bool may_grow) -> std::string {
        if (auto refused = format_refusal(s, key, k_redis_stream_group_level)) {
            return *refused;
        }
        return propose_exec(s, cmd, key, id, std::move(args), may_grow);
    };
    switch (id) {
        case c::xgroup: {
            if (auto answered = xgroup_precheck(a)) {
                return render(*answered);
            }
            if (auto e = authorize(s, "XGROUP|" + resp_to_upper(a[1]), {a[2]})) {
                return *e;
            }
            auto built = xgroup_args(a, max_bytes, max_count);
            if (auto* refusal = std::get_if<redis_reply>(&built)) {
                return render(*refusal);
            }
            return propose(a[2], std::get<std::vector<std::string>>(std::move(built)), true);
        }
        case c::xack:
            if (auto e = authorize(s, "XACK", {a[1]})) {
                return *e;
            }
            return propose(a[1], xack_args(a), false);
        case c::xclaim:
            if (auto e = authorize(s, "XCLAIM", {a[1]})) {
                return *e;
            }
            return propose(a[1], xclaim_args(a, max_bytes, max_count), true);
        case c::xautoclaim: {
            if (auto e = authorize(s, "XAUTOCLAIM", {a[1]})) {
                return *e;
            }
            auto built = xautoclaim_args(a, max_bytes, max_count);
            if (auto* refusal = std::get_if<redis_reply>(&built)) {
                return render(*refusal);
            }
            return propose(a[1], std::get<std::vector<std::string>>(std::move(built)), true);
        }
        case c::xreadgroup: {
            auto parsed = parse_xreadgroup(a);
            if (auto* refusal = std::get_if<redis_reply>(&parsed)) {
                return render(*refusal);
            }
            const auto& q = std::get<xreadgroup_query>(parsed);
            {
                // Redis 7.4's key spec for XREADGROUP's keys asks only read
                // access.
                std::vector<std::string_view> keys(q._keys.begin(), q._keys.end());
                if (auto e = authorize(s, "XREADGROUP", keys, redis_key_access::read)) {
                    return *e;
                }
            }
            // propose_exec answers RESP3's map of keys, relayed or not.
            auto reply = propose(q._keys.front(), xreadgroup_args(q, max_bytes, max_count), true);
            // Nothing new for the group (a history ID always answers its
            // key, so every ID was `>`): with BLOCK the client waits for
            // an entry, as Redis 7.4's XREADGROUP does (task 40b). Inside
            // MULTI and scripts BLOCK never waits.
            const bool nothing = reply == "*-1\r\n" || (version >= 3 && reply == "_\r\n");
            if (!nothing || !q._block || s._txn_view != nullptr || s._internal) {
                return reply;
            }
            if (!_config._blocking) {
                return s._writer.error("ERR blocking reads are not built in");
            }
            if (!s._can_block) {
                return s._writer.error(
                    "ERR blocking commands are parked at the client's gateway, which "
                    "must be upgraded to send them");
            }
            redis_blocking::request r;
            r._id = redis_command_id::xreadgroup;
            std::vector<std::string> attempt{"XREADGROUP", "GROUP", q._group, q._consumer};
            if (q._count > 0) {
                attempt.emplace_back("COUNT");
                attempt.push_back(std::to_string(q._count));
            }
            if (q._noack) {
                attempt.emplace_back("NOACK");
            }
            attempt.emplace_back("STREAMS");
            attempt.insert(attempt.end(), q._keys.begin(), q._keys.end());
            attempt.insert(attempt.end(), q._keys.size(), ">");
            r._attempts.push_back(std::move(attempt));
            r._keys = q._keys;
            r._timeout = std::chrono::milliseconds{*q._block};
            r._null_array = true;
            auto client = std::make_shared<blocked_client>();
            client->_session = &s;
            client->_request = std::move(r);
            s._block = std::move(client);
            return {};
        }
        default:
            return s._writer.error("ERR unknown command id " + std::to_string(info.id));
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_xread(session& s, const resp_command& cmd)
    -> std::string {
    using namespace redis_stream_detail;
    const auto version = s._writer.version();
    auto parsed = parse_xread(cmd._argv);
    if (auto* refusal = std::get_if<redis_reply>(&parsed)) {
        return render_redis_reply(*refusal, version);
    }
    auto& q = std::get<xread_query>(parsed);
    {
        std::vector<std::string_view> keys(q._keys.begin(), q._keys.end());
        if (auto e = authorize(s, "XREAD", keys, redis_key_access::read)) {
            return *e;
        }
    }
    if (auto refused = format_refusal(s, q._keys.front(), k_redis_stream_level)) {
        return *refused;
    }
    // Each ID, key by key in order as Redis checks them: the key's type
    // first, then the ID. `$` is the stream's last ID now; `+` reads the
    // last entry, if there is one (Redis 7.4.12).
    std::vector<redis_stream_id> after;
    after.reserve(q._keys.size());
    for (std::size_t i = 0; i < q._keys.size(); ++i) {
        const auto& key = q._keys[i];
        const auto& given = q._ids[i];
        if (given == "$" || given == "+") {
            auto read = given == "$" ? stream_read(s, {"XINFO", "STREAM", key})
                                     : stream_read(s, {"XREVRANGE", key, "+", "-", "COUNT", "1"});
            if (auto* e = std::get_if<std::string>(&read)) {
                return *e;
            }
            auto& tree = std::get<redis_reply>(read);
            redis_stream_id at{};
            if (tree.is_error()) {
                if (given == "+" || tree._text != "ERR no such key") {
                    return render_redis_reply(tree, version);
                }
            } else if (given == "$") {
                for (std::size_t k = 0; k + 1 < tree._elements.size(); k += 2) {
                    if (tree._elements[k]._text == "last-generated-id") {
                        at = parse_id(tree._elements[k + 1]._text, 0, true).value_or(at);
                    }
                }
            } else if (tree._elements.empty() || tree._elements[0]._elements.empty()) {
                at = redis_stream_id::max();  // nothing to read
            } else {
                at = parse_id(tree._elements[0]._elements[0]._text, 0, true).value_or(at);
                at.decrement();
            }
            after.push_back(at);
            continue;
        }
        auto id = parse_xread_id(given);
        if (auto* refusal = std::get_if<redis_reply>(&id)) {
            // The key's type is reported before its ID.
            auto probe = stream_read(s, {"XLEN", key});
            if (auto* e = std::get_if<std::string>(&probe)) {
                return *e;
            }
            if (std::get<redis_reply>(probe).is_error()) {
                return render_redis_reply(std::get<redis_reply>(probe), version);
            }
            return render_redis_reply(*refusal, version);
        }
        after.push_back(std::get<redis_stream_id>(id));
    }
    // What each stream holds past its ID.
    std::vector<redis_reply> out;
    for (std::size_t i = 0; i < q._keys.size(); ++i) {
        if (after[i] == redis_stream_id::max()) {
            continue;
        }
        std::vector<std::string> argv{"XRANGE", q._keys[i], "(" + after[i].text(), "+"};
        if (q._count > 0) {
            argv.emplace_back("COUNT");
            argv.push_back(std::to_string(q._count));
        }
        auto read = stream_read(s, argv);
        if (auto* e = std::get_if<std::string>(&read)) {
            return *e;
        }
        auto& tree = std::get<redis_reply>(read);
        if (tree.is_error()) {
            return render_redis_reply(tree, version);
        }
        if (tree._elements.empty()) {
            continue;
        }
        if (version >= 3) {
            out.push_back(redis_reply::bulk(q._keys[i]));
            out.push_back(std::move(tree));
        } else {
            out.push_back(redis_reply::array({redis_reply::bulk(q._keys[i]), std::move(tree)}));
        }
    }
    if (!out.empty()) {
        return render_redis_reply(
            version >= 3 ? redis_reply::map(std::move(out)) : redis_reply::array(std::move(out)),
            version);
    }
    if (!q._block || s._txn_view != nullptr) {
        // Inside MULTI, as in Redis, BLOCK never blocks.
        return s._writer.null_array();
    }
    if (!_config._blocking) {
        return s._writer.error("ERR blocking reads are not built in");
    }
    if (!s._can_block) {
        return s._writer.error(
            "ERR blocking commands are parked at the client's gateway, which "
            "must be upgraded to send them");
    }
    // Parked: each attempt reads past the IDs resolved now, so `$` keeps
    // meaning "after what the stream held when XREAD arrived".
    redis_blocking::request r;
    r._id = redis_command_id::xread;
    std::vector<std::string> attempt{"XREAD"};
    if (q._count > 0) {
        attempt.emplace_back("COUNT");
        attempt.push_back(std::to_string(q._count));
    }
    attempt.emplace_back("STREAMS");
    attempt.insert(attempt.end(), q._keys.begin(), q._keys.end());
    for (const auto& id : after) {
        attempt.push_back(id.text());
    }
    r._attempts.push_back(std::move(attempt));
    r._keys = q._keys;
    r._timeout = std::chrono::milliseconds{*q._block};
    r._null_array = true;
    auto client = std::make_shared<blocked_client>();
    client->_session = &s;
    client->_request = std::move(r);
    s._block = std::move(client);
    return {};
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_bitmap(session& s,
                                                           const redis_command_info& info,
                                                           const resp_command& cmd) -> std::string {
    using namespace redis_bitmap_detail;
    const auto id = static_cast<redis_command_id>(info.id);
    const auto& a = cmd._argv;
    const auto version = s._writer.version();
    const std::string upper(info.name);
    if (is_bit_write(id)) {
        // The keys as Redis's key specs name them: SETBIT's one, BITOP's
        // destination then its sources. ACL first, then the arguments.
        std::vector<std::string_view> keys;
        for (std::size_t i = id == redis_command_id::bitop ? 2 : 1;
             i < a.size() && (id == redis_command_id::bitop || keys.empty()); ++i) {
            keys.emplace_back(a[i]);
        }
        // BITFIELD's key flags vary (Redis's bitfieldGetKeys): a call of
        // only GET and OVERFLOW operations reads, so a read scope is enough.
        std::optional<unsigned> access;
        if (id == redis_command_id::bitfield) {
            bool read_only = true;
            for (std::size_t i = 2; i < a.size() && read_only; ++i) {
                const auto op = resp_to_upper(a[i]);
                const auto left = a.size() - i - 1;
                if (op == "GET" && left >= 2) {
                    i += 2;
                } else if (op == "OVERFLOW" && left >= 1) {
                    i += 1;
                } else {
                    read_only = false;  // SET, INCRBY or a syntax error
                }
            }
            if (read_only) {
                access = redis_key_access::read;
            }
        }
        if (auto e = authorize(s, upper, keys, access)) {
            return *e;
        }
        auto built = write_args(id, a, _config._max_value_bytes);
        if (auto* refusal = std::get_if<redis_reply>(&built)) {
            return render_redis_reply(*refusal, version);
        }
        auto args = std::get<std::vector<std::string>>(std::move(built));
        const std::string key(keys.front());
        if (auto refused = format_refusal(s, key, k_redis_bits_level)) {
            return *refused;
        }
        auto reply = propose_exec(s, cmd, key, id, std::move(args), true);
        // A BITFIELD FAIL overflow's nil, relayed from another node in
        // RESP2, in the client's protocol.
        if (id == redis_command_id::bitfield && version >= 3 && reply.starts_with('*')) {
            if (auto tree = parse_resp2_reply(reply)) {
                return render_redis_reply(*tree, version);
            }
        }
        return reply;
    }

    // A read: its arguments checked before the key is looked up.
    const auto& key = a[1];
    if (auto e = authorize(s, upper, {key})) {
        return *e;
    }
    std::vector<std::string> args(a.begin() + 2, a.end());
    if (auto checked = evaluate_redis_bit_read(std::nullopt, id, args);
        checked && checked->is_error()) {
        return render_redis_reply(*checked, version);
    }
    if (auto refused = format_refusal(s, key, k_redis_bits_level)) {
        return *refused;
    }
    auto r = read_local(s, key);
    if (!r._error.empty()) {
        if (r._forward_to) {
            if (auto reply = forward(s, cmd, *r._forward_to)) {
                return *reply;
            }
        }
        return r._error;
    }
    if (auto typed = redis_collection_read(r._entry.get(), id, args, now_ms())) {
        return render_redis_reply(*typed, version);
    }
    std::optional<redis_gateway_value_bytes> bytes;
    if (r._entry && !is_expired(*r._entry)) {
        bytes = value_access::read(r._context, *r._entry);
    }
    std::optional<std::string_view> view;
    if (bytes) {
        const auto v = bytes->view();
        view = std::string_view(reinterpret_cast<const char*>(v.data()), v.size());
    }
    auto reply = evaluate_redis_bit_read(view, id, args);
    if (!reply) {
        return s._writer.error("ERR unknown command id " + std::to_string(info.id));
    }
    return render_redis_reply(*reply, version);
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_lcs(session& s, const resp_command& cmd)
    -> std::string {
    const auto& a = cmd._argv;
    if (auto e = authorize(s, "LCS", {a[1], a[2]})) {
        return *e;
    }
    // Each key's bytes, read here or from its node. The reads stay alive
    // until the answer is made: a value's bytes can be a view into its
    // entry, which only the read's handle keeps.
    std::vector<read_result> reads;
    std::vector<std::optional<redis_gateway_value_bytes>> held;
    std::vector<std::string> fetched;
    std::vector<std::optional<redis_lcs_operand>> operands;
    reads.reserve(2);
    held.reserve(2);
    fetched.reserve(2);
    for (std::size_t i = 1; i <= 2; ++i) {
        const auto& key = a[i];
        auto& r = reads.emplace_back(read_local(s, key));
        if (r._error.empty()) {
            if (!r._entry || is_expired(*r._entry)) {
                operands.emplace_back();
            } else if (redis_entry_type(*r._entry) != redis_value_type::string) {
                operands.emplace_back(redis_lcs_operand{false, {}});
            } else {
                held.push_back(value_access::read(r._context, *r._entry));
                std::string_view bytes;
                if (held.back()) {
                    const auto v = held.back()->view();
                    bytes = std::string_view(reinterpret_cast<const char*>(v.data()), v.size());
                }
                operands.emplace_back(redis_lcs_operand{true, bytes});
            }
            continue;
        }
        if (!r._forward_to) {
            return r._error;
        }
        auto reply = forward_argv({"GET", key}, *r._forward_to, "GET");
        auto tree = reply ? parse_resp2_reply(*reply) : std::nullopt;
        if (!tree) {
            return r._error;
        }
        if (tree->_kind == redis_reply_kind::null) {
            operands.emplace_back();
        } else if (tree->_kind == redis_reply_kind::bulk) {
            fetched.push_back(std::move(tree->_text));
            operands.emplace_back(redis_lcs_operand{true, fetched.back()});
        } else if (tree->is_error() && tree->_text.starts_with("WRONGTYPE")) {
            operands.emplace_back(redis_lcs_operand{false, {}});
        } else {
            return *reply;
        }
    }
    return render_redis_reply(
        evaluate_redis_lcs(operands[0], operands[1], std::span<const std::string>(a).subspan(3)),
        s._writer.version());
}

/// `SORT` and `SORT_RO` (task 42). The sort runs here on the key's
/// elements as this front end reads them; a `STORE` writes the sorted
/// list through an `exec` record that carries it, so the destination may
/// be in any group (as `GEOSEARCHSTORE`'s, deviation D12). `BY` and `GET`
/// patterns name keys the command does not declare: each is read where it
/// lives, allowed in another group than the sorted key's only with
/// transactions on, else `-CROSSSLOT` (deviation D15).
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_sort(session& s, const redis_command_info& info,
                                                         const resp_command& cmd) -> std::string {
    const auto id = static_cast<redis_command_id>(info.id);
    const auto& a = cmd._argv;
    const std::string upper(info.name);
    const bool readonly = id == redis_command_id::sort_ro;
    // The keys Redis's ACL finds before the command runs (sortGetKeys):
    // the key to sort, then the last STORE key.
    std::vector<std::string_view> acl_keys{a[1]};
    if (!readonly) {
        if (const auto at = redis_sort_store_key(a)) {
            acl_keys.emplace_back(a[*at]);
        }
    }
    if (auto e = authorize(s, upper, acl_keys)) {
        return *e;
    }
    // Patterns read any key, so Redis allows them only to a user who may
    // read every key.
    const bool full_key_access =
        !s._identity || redis_acl::key_permits(*s._identity, "", redis_key_access::read);
    auto parsed = parse_redis_sort(a, readonly, full_key_access);
    if (auto* refusal = std::get_if<redis_reply>(&parsed)) {
        return render_redis_reply(*refusal, s._writer.version());
    }
    const auto& q = std::get<redis_sort_query>(parsed);
    if (q._store) {
        if (auto refused = format_refusal(s, *q._store, k_redis_sort_level)) {
            return *refused;
        }
    }

    // The key's elements, read here or from its node: the sort runs here
    // either way, so the command never travels under another user.
    redis_sort_source source;
    auto source_read = read_local(s, a[1]);
    if (source_read._error.empty()) {
        if (source_read._entry && !is_expired(*source_read._entry)) {
            auto found = redis_sort_source_of(*source_read._entry);
            if (!found) {
                return s._writer.error(std::string(k_redis_wrongtype));
            }
            source = std::move(*found);
        }
    } else if (!source_read._forward_to) {
        return source_read._error;
    } else {
        // Another node's key: as a list, else as a sorted set or a set.
        auto reply = forward_argv({"LRANGE", a[1], "0", "-1"}, *source_read._forward_to, "LRANGE");
        auto tree = reply ? parse_resp2_reply(*reply) : std::nullopt;
        if (!tree) {
            return source_read._error;
        }
        if (tree->_kind == redis_reply_kind::array) {
            source._kind = tree->_elements.empty() ? redis_sort_source_kind::none
                                                   : redis_sort_source_kind::list;
            for (auto& e : tree->_elements) {
                source._elements.push_back(std::move(e._text));
            }
        } else if (!tree->is_error() || !tree->_text.starts_with("WRONGTYPE")) {
            return *reply;
        } else {
            auto in = zset_input_of(s, a[1]);
            if (auto* e = std::get_if<std::string>(&in)) {
                return *e;
            }
            const auto& input = std::get<zset_input>(in);
            if (input._zset) {
                source._kind = redis_sort_source_kind::zset;
                input._zset->visit(0, input._zset->size(),
                                   [&](std::size_t, const redis_zset_entry& z) {
                                       source._elements.push_back(z._member);
                                       return true;
                                   });
            } else if (input._set) {
                source._kind = redis_sort_source_kind::set;
                input._set->for_each([&](const std::string& m) { source._elements.push_back(m); });
            }
        }
    }

    // A pattern's key: a string's bytes, or a hash's field; anything else
    // (or no key) reads as missing, as Redis's lookupKeyByPattern does.
    const auto sorted_group = data().group_of(a[1]);
    bool crossed = false;
    std::optional<std::string> failed;
    const auto lookup = [&](const std::string& key,
                            const std::string* field) -> std::optional<std::string> {
        if (crossed || failed) {
            return std::nullopt;
        }
        if (data().group_of(key) != sorted_group && !_config._transactions) {
            crossed = true;
            return std::nullopt;
        }
        auto r = read_local(s, key);
        if (r._error.empty()) {
            if (!r._entry || is_expired(*r._entry)) {
                return std::nullopt;
            }
            if (field != nullptr) {
                if constexpr (requires { r._entry->_hash; }) {
                    if (redis_entry_type(*r._entry) == redis_value_type::hash) {
                        const auto& h = *r._entry->_hash;
                        const auto* v = h.find(*field);
                        // A field past its deadline is gone (task 42).
                        if (v != nullptr &&
                            (h.deadline(*field) == 0 || h.deadline(*field) > now_ms())) {
                            return *v;
                        }
                    }
                }
                return std::nullopt;
            }
            if (redis_entry_type(*r._entry) != redis_value_type::string) {
                return std::nullopt;
            }
            auto bytes = value_access::read(r._context, *r._entry);
            if (!bytes) {
                return std::string{};
            }
            const auto v = bytes->view();
            return std::string(reinterpret_cast<const char*>(v.data()), v.size());
        }
        if (!r._forward_to) {
            failed = r._error;
            return std::nullopt;
        }
        auto reply = field != nullptr ? forward_argv({"HGET", key, *field}, *r._forward_to, "HGET")
                                      : forward_argv({"GET", key}, *r._forward_to, "GET");
        auto tree = reply ? parse_resp2_reply(*reply) : std::nullopt;
        if (!tree) {
            failed = r._error;
            return std::nullopt;
        }
        if (tree->_kind == redis_reply_kind::bulk) {
            return std::move(tree->_text);
        }
        if (tree->_kind != redis_reply_kind::null &&
            !(tree->is_error() && tree->_text.starts_with("WRONGTYPE"))) {
            failed = *reply;
        }
        return std::nullopt;
    };
    auto result = evaluate_redis_sort(q, source, false, lookup);
    if (failed) {
        return *failed;
    }
    if (crossed) {
        return s._writer.error("CROSSSLOT Keys in request don't hash to the same slot");
    }
    if (result._error || !q._store) {
        return render_redis_reply(redis_sort_reply(result), s._writer.version());
    }
    auto args = redis_sort_store_args(*q._store, result, _config._max_collection_bytes,
                                      _config._max_collection_elements);
    return propose_exec(s, cmd, *q._store, id, std::move(args), true);
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_hll(session& s, const redis_command_info& info,
                                                        const resp_command& cmd) -> std::string {
    const auto id = static_cast<redis_command_id>(info.id);
    const auto& a = cmd._argv;
    const auto version = s._writer.version();
    const std::string upper(info.name);
    // PFADD names one key, PFMERGE and PFCOUNT every argument.
    std::vector<std::string_view> keys;
    for (std::size_t i = 1; i < a.size() && (id != redis_command_id::pfadd || keys.empty()); ++i) {
        keys.emplace_back(a[i]);
    }
    if (auto e = authorize(s, upper, keys)) {
        return *e;
    }
    for (const auto& k : keys) {
        if (auto refused = format_refusal(s, std::string(k), k_redis_bits_level)) {
            return *refused;
        }
    }
    if (redis_hll_detail::is_hll_write(id)) {
        std::vector<std::string> args(a.begin() + 1, a.end());
        return propose_exec(s, cmd, a[1], id, std::move(args), true);
    }

    // PFCOUNT: each key's bytes, read here or from the key's node.
    if (a.size() == 2) {
        auto r = read_local(s, a[1]);
        if (!r._error.empty() && r._forward_to) {
            if (auto reply = forward(s, cmd, *r._forward_to)) {
                return *reply;
            }
        }
    }
    // The operands borrow: a value's bytes can be a view into its entry,
    // which only the read's handle keeps alive (a remote read's entry has
    // no other owner), so every read is kept until the count is made.
    std::vector<read_result> reads;
    std::vector<std::optional<redis_gateway_value_bytes>> held;
    std::vector<std::string> fetched;
    std::vector<std::optional<redis_pfcount_operand>> operands;
    reads.reserve(keys.size());
    held.reserve(keys.size());
    fetched.reserve(keys.size());
    operands.reserve(keys.size());
    for (std::size_t i = 1; i < a.size(); ++i) {
        const auto& key = a[i];
        auto& r = reads.emplace_back(read_local(s, key));
        if (r._error.empty()) {
            if (!r._entry || is_expired(*r._entry)) {
                operands.emplace_back();
                continue;
            }
            if (redis_entry_type(*r._entry) != redis_value_type::string) {
                operands.emplace_back(redis_pfcount_operand{false, {}});
                continue;
            }
            held.push_back(value_access::read(r._context, *r._entry));
            const auto v = held.back()->view();
            operands.emplace_back(redis_pfcount_operand{
                true, std::string_view(reinterpret_cast<const char*>(v.data()), v.size())});
            continue;
        }
        if (!r._forward_to) {
            return r._error;
        }
        auto reply = forward_argv({"GET", key}, *r._forward_to, "GET");
        auto tree = reply ? parse_resp2_reply(*reply) : std::nullopt;
        if (!tree) {
            return r._error;
        }
        if (tree->_kind == redis_reply_kind::null) {
            operands.emplace_back();
        } else if (tree->_kind == redis_reply_kind::bulk) {
            fetched.push_back(std::move(tree->_text));
            operands.emplace_back(redis_pfcount_operand{true, fetched.back()});
        } else if (tree->is_error() && tree->_text.starts_with("WRONGTYPE")) {
            operands.emplace_back(redis_pfcount_operand{false, {}});
        } else {
            return *reply;
        }
    }
    return render_redis_reply(evaluate_redis_pfcount(operands), version);
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_geo(session& s, const redis_command_info& info,
                                                        const resp_command& cmd) -> std::string {
    namespace geo = redis_geo;
    using c = redis_command_id;
    const auto id = static_cast<redis_command_id>(info.id);
    const auto& a = cmd._argv;
    const std::string upper(info.name);
    const auto version = s._writer.version();
    const auto render = [&](const redis_reply& r) { return render_redis_reply(r, version); };

    if (id == c::geoadd) {
        const auto& key = a[1];
        if (auto e = authorize(s, upper, {key})) {
            return *e;
        }
        auto zadd = geo::zadd_argv_of_geoadd(a);
        if (auto* refusal = std::get_if<redis_reply>(&zadd)) {
            return render(*refusal);
        }
        auto built = redis_zset_detail::write_args(
            c::zadd, std::get<std::vector<std::string>>(zadd), _config._max_collection_bytes,
            _config._max_collection_elements);
        if (auto* refusal = std::get_if<redis_reply>(&built)) {
            return render(*refusal);
        }
        if (auto refused = format_refusal(s, key, k_redis_zset_level)) {
            return *refused;
        }
        // A geo set is a sorted set: the record is the ZADD Redis itself
        // runs, so replicas apply no geometry and notifications say `zadd`.
        return propose_exec(s, cmd, key, c::zadd,
                            std::get<std::vector<std::string>>(std::move(built)), true);
    }

    std::optional<geo::search_form> form;
    switch (id) {
        case c::georadius:
            form = geo::search_form::radius;
            break;
        case c::georadius_ro:
            form = geo::search_form::radius_ro;
            break;
        case c::georadiusbymember:
            form = geo::search_form::by_member;
            break;
        case c::georadiusbymember_ro:
            form = geo::search_form::by_member_ro;
            break;
        case c::geosearch:
            form = geo::search_form::search;
            break;
        case c::geosearchstore:
            form = geo::search_form::search_store;
            break;
        default:
            break;
    }
    const auto& src = form == geo::search_form::search_store ? a[2] : a[1];
    // Every key the call names, as Redis's ACL finds them before the
    // command runs: GEOSEARCHSTORE's destination then its source, and
    // GEORADIUS*'s source then the last STORE or STOREDIST key from the
    // fifth argument on (Redis's georadiusGetKeys). A destination the user
    // may not write is refused even when the search itself would fail.
    std::vector<std::string_view> acl_keys;
    if (form == geo::search_form::search_store) {
        acl_keys = {a[1], a[2]};
    } else {
        acl_keys = {src};
        if (id == c::georadius || id == c::georadiusbymember) {
            std::optional<std::string_view> stored;
            for (std::size_t i = 5; i + 1 < a.size(); ++i) {
                const auto word = resp_to_upper(a[i]);
                if (word == "STORE" || word == "STOREDIST") {
                    stored = a[++i];
                }
            }
            if (stored) {
                acl_keys.push_back(*stored);
            }
        }
    }
    if (auto e = acl_keys.size() == 1 ? authorize(s, upper, acl_keys, redis_key_access::read)
                                      : authorize(s, upper, acl_keys)) {
        return *e;
    }
    // GEODIST checks its unit before the key's type, as Redis does.
    double to_meter = 1;
    if (id == c::geodist) {
        auto unit = geo::parse_geodist_unit(a);
        if (auto* refusal = std::get_if<redis_reply>(&unit)) {
            return render(*refusal);
        }
        to_meter = std::get<double>(unit);
    }
    if (auto refused = format_refusal(s, src, k_redis_zset_level)) {
        return *refused;
    }
    // The source as this front end reads it, here or from its node: the
    // geometry runs here, never in apply() (deviation D12).
    auto in = zset_input_of(s, src);
    if (auto* e = std::get_if<std::string>(&in)) {
        return *e;
    }
    const auto& input = std::get<zset_input>(in);
    if (input._set) {
        return s._writer.error(std::string(k_redis_wrongtype));
    }
    const redis_zset* z = input._zset.get();
    switch (id) {
        case c::geodist:
            return render(geo::geodist_reply(z, a, to_meter));
        case c::geopos:
            return render(geo::geopos_reply(z, std::span(a).subspan(2)));
        case c::geohash:
            return render(geo::geohash_reply(z, std::span(a).subspan(2)));
        default:
            break;
    }
    if (!form) {
        return s._writer.error("ERR unknown command id " + std::to_string(info.id));
    }
    auto parsed = geo::parse_query(*form, a, z);
    if (auto* refusal = std::get_if<redis_reply>(&parsed)) {
        return render(*refusal);
    }
    const auto& q = std::get<geo::query>(parsed);
    if (!q._store) {
        if (z == nullptr) {
            return render(redis_reply::array({}));
        }
        return render(geo::search_reply(q, geo::run_query(*z, q)));
    }
    // A store: the destination written with what the search found here.
    const auto& dst = *q._store;
    if (auto e = authorize(s, upper, {dst}, redis_key_access::write)) {
        return *e;
    }
    std::vector<std::string> args{dst, std::to_string(_config._max_collection_bytes),
                                  std::to_string(_config._max_collection_elements)};
    if (z != nullptr) {
        for (const auto& e : geo::store_entries(q, geo::run_query(*z, q))) {
            args.push_back(redis_zset_detail::score_arg(e._score));
            args.push_back(e._member);
        }
    }
    return propose_exec(s, cmd, dst, id, std::move(args), true);
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::zset_input_of(session& s, const std::string& key)
    -> std::variant<zset_input, std::string> {
    using namespace redis_zset_detail;
    const auto wrongtype = [&] { return s._writer.error(std::string(k_redis_wrongtype)); };
    auto r = read_local(s, key);
    if (r._error.empty()) {
        zset_input in;
        if (!r._entry || is_expired(*r._entry)) {
            return in;
        }
        if constexpr (requires(const entry_type& e) {
                          e._zset;
                          e._set;
                      }) {
            const auto type = redis_entry_type(*r._entry);
            if (type == redis_value_type::zset) {
                in._zset = r._entry->_zset;
                return in;
            }
            if (type == redis_value_type::set) {
                in._set = r._entry->_set;
                return in;
            }
        }
        return wrongtype();
    }
    if (!r._forward_to) {
        return r._error;
    }
    // Another node's key: as a sorted set, else as a set.
    auto reply = forward_argv({"ZRANGE", key, "0", "-1", "WITHSCORES"}, *r._forward_to, "ZRANGE");
    if (!reply) {
        return r._error;
    }
    auto tree = parse_resp2_reply(*reply);
    if (tree && tree->_kind == redis_reply_kind::array) {
        std::vector<redis_zset_entry> entries;
        entries.reserve(tree->_elements.size() / 2);
        for (std::size_t i = 0; i + 1 < tree->_elements.size(); i += 2) {
            // Redis's score text reads back to the same double.
            const auto score = parse_score(tree->_elements[i + 1]._text);
            if (!score) {
                return s._writer.error("ERR unreadable score from the key's node");
            }
            entries.push_back({*score, std::move(tree->_elements[i]._text)});
        }
        zset_input in;
        if (!entries.empty()) {
            in._zset =
                std::make_shared<const redis_zset>(redis_zset::from_sorted(std::move(entries)));
        }
        return in;
    }
    if (!tree || !tree->is_error() || !tree->_text.starts_with("WRONGTYPE")) {
        return tree && tree->is_error() ? *reply : r._error;
    }
    auto members = set_members_of(s, key);
    if (auto* error = std::get_if<std::string>(&members)) {
        return *error;
    }
    zset_input in;
    in._set = std::make_shared<const redis_set>(
        redis_set::from_sorted(std::get<std::vector<std::string>>(std::move(members))));
    return in;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_zset_multi_key(session& s,
                                                                   const redis_command_info& info,
                                                                   const resp_command& cmd)
    -> std::string {
    using namespace redis_zset_detail;
    using c = redis_command_id;
    const auto id = static_cast<redis_command_id>(info.id);
    const auto& a = cmd._argv;
    const std::string upper(info.name);
    std::string lower(info.name);
    std::ranges::transform(lower, lower.begin(),
                           [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
    const auto version = s._writer.version();
    const auto error = [&](std::string_view text) { return s._writer.error(std::string(text)); };
    const auto max_bytes = _config._max_collection_bytes;
    const auto max_count = _config._max_collection_elements;

    switch (id) {
        case c::zunion:
        case c::zinter:
        case c::zdiff:
        case c::zintercard: {
            auto parsed = parse_combine(id, std::span(a).subspan(1), lower);
            if (auto* refusal = std::get_if<redis_reply>(&parsed)) {
                return render_redis_reply(*refusal, version);
            }
            const auto& q = std::get<combine_query>(parsed);
            std::vector<std::string_view> keys(q._keys.begin(), q._keys.end());
            if (auto e = authorize(s, upper, keys, redis_key_access::read)) {
                return *e;
            }
            if (auto refused = format_refusal(s, q._keys.front(), k_redis_zset_level)) {
                return *refused;
            }
            // Each key read where it lives, at the connection's
            // consistency, as the set algebra does.
            std::vector<zset_input> inputs;
            std::vector<zset_operand> src;
            inputs.reserve(q._keys.size());
            for (std::size_t k = 0; k < q._keys.size(); ++k) {
                auto in = zset_input_of(s, q._keys[k]);
                if (auto* e = std::get_if<std::string>(&in)) {
                    return *e;
                }
                inputs.push_back(std::get<zset_input>(std::move(in)));
                src.push_back({inputs.back()._zset.get(), inputs.back()._set.get(), q._weights[k]});
            }
            auto reply =
                combine_reply(q, id, zset_combine(q._op, std::move(src), q._how, q._limit));
            if (version < 3) {
                reply = redis_flatten_pairs(std::move(reply));
            }
            return render_redis_reply(reply, version);
        }
        case c::zunionstore:
        case c::zinterstore:
        case c::zdiffstore:
        case c::zrangestore:
        case c::zmpop: {
            auto built = multi_key_write_args(id, a, lower, max_bytes, max_count);
            if (auto* refusal = std::get_if<redis_reply>(&built)) {
                return render_redis_reply(*refusal, version);
            }
            auto args = std::get<std::vector<std::string>>(std::move(built));
            // The record's keys: a destination written, sources read;
            // ZMPOP reads and writes each.
            const auto keys = redis_exec_keys(id, args);
            std::vector<std::string_view> reads(keys.begin(), keys.end());
            if (id == c::zmpop) {
                if (auto e = authorize(s, upper, reads,
                                       redis_key_access::read | redis_key_access::write)) {
                    return *e;
                }
            } else {
                if (auto e = authorize(s, upper, {keys.front()}, redis_key_access::write)) {
                    return *e;
                }
                reads.erase(reads.begin());
                if (auto e = authorize(s, upper, reads, redis_key_access::read)) {
                    return *e;
                }
            }
            if (auto refused = format_refusal(s, keys.front(), k_redis_zset_level)) {
                return *refused;
            }
            auto reply = propose_exec(s, cmd, keys.front(), id, std::move(args), id != c::zmpop);
            if (id != c::zmpop || version < 3 || reply.starts_with('-')) {
                return reply;
            }
            // A reply relayed from the leader comes in RESP2.
            if (auto tree = parse_resp2_reply(reply)) {
                return render_redis_reply(
                    redis_gateway_detail::zset_resp3_of_resp2(std::move(*tree), false, id),
                    version);
            }
            return reply;
        }
        default:
            return error("ERR unknown command id " + std::to_string(info.id));
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_spop(session& s, const resp_command& cmd)
    -> std::string {
    const auto& key = cmd._argv[1];
    std::optional<std::int64_t> count;
    if (cmd._argv.size() == 3) {
        count = redis_string_detail::parse_int64(cmd._argv[2]);
        if (!count || *count < 0) {
            return s._writer.error("ERR value is out of range, must be positive");
        }
    }
    if (auto refused = format_refusal(s, key, k_redis_typed_values_level)) {
        return *refused;
    }
    const auto empty_reply = [&] {
        // With a count, an empty set (RESP3 `~0`), as Redis replies.
        return count ? render_redis_reply(redis_reply::set({}), s._writer.version())
                     : s._writer.null();
    };
    if (count && *count == 0) {
        return empty_reply();
    }
    // Pick distinct members from the set as this node, or the leader, sees
    // it; apply() removes only those still there, so a stale pick costs a
    // smaller pop, never a wrong one.
    const std::vector<std::string> pick_args{std::to_string(count.value_or(1))};
    std::optional<redis_reply> picked;
    auto r = read_local(s, key);
    if (r._error.empty()) {
        if constexpr (requires(const entry_type& e) {
                          e._value;
                          e._expire_at_ms;
                      }) {
            picked = evaluate_redis_read(r._entry.get(), redis_command_id::srandmember, pick_args,
                                         now_ms());
        } else {
            return s._writer.error(std::string(k_redis_string_only_store_error));
        }
    } else if (r._forward_to) {
        if (auto reply =
                forward_argv({"SRANDMEMBER", key, pick_args[0]}, *r._forward_to, "SRANDMEMBER")) {
            picked = parse_resp2_reply(*reply);
        }
    }
    if (!picked) {
        return r._error.empty() ? s._writer.error("ERR shard has no reachable leader, retry")
                                : r._error;
    }
    if (picked->is_error()) {
        return render_redis_reply(*picked, s._writer.version());
    }
    std::vector<std::string> args{key, count ? "1" : "0"};
    for (auto& m : picked->_elements) {
        args.push_back(std::move(m._text));
    }
    if (args.size() == 2) {
        return empty_reply();
    }
    auto reply = propose_exec(s, cmd, key, redis_command_id::spop, std::move(args), false);
    // A reply forwarded from the leader comes back as a RESP2 array; a RESP3
    // client gets the set Redis sends for SPOP with a count.
    if (count && s._writer.version() >= 3 && reply.starts_with('*')) {
        reply.front() = '~';
    }
    return reply;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::set_members_of(session& s, const std::string& key)
    -> std::variant<std::vector<std::string>, std::string> {
    auto r = read_local(s, key);
    if (r._error.empty()) {
        if (!r._entry || is_expired(*r._entry)) {
            return std::vector<std::string>{};
        }
        if constexpr (requires(const entry_type& e) { e._set; }) {
            if (r._entry->_type == redis_value_type::set) {
                std::vector<std::string> out;
                out.reserve(r._entry->_set->size());
                r._entry->_set->for_each([&](const std::string& m) { out.push_back(m); });
                return out;
            }
        }
        return s._writer.error(std::string(k_redis_wrongtype));
    }
    if (!r._forward_to) {
        return r._error;
    }
    auto reply = forward_argv({"SMEMBERS", key}, *r._forward_to, "SMEMBERS");
    if (!reply) {
        return r._error;
    }
    auto tree = parse_resp2_reply(*reply);
    if (!tree || tree->_kind != redis_reply_kind::array) {
        return tree && tree->is_error() ? *reply : r._error;
    }
    std::vector<std::string> out;
    out.reserve(tree->_elements.size());
    for (auto& m : tree->_elements) {
        out.push_back(std::move(m._text));
    }
    return out;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_set_algebra(session& s, redis_command_id id,
                                                                const resp_command& cmd)
    -> std::string {
    const auto& a = cmd._argv;
    std::size_t first = 1;
    std::size_t last = a.size();
    std::size_t limit = 0;
    if (id == redis_command_id::sintercard) {
        const auto n = redis_string_detail::parse_int64(a[1]);
        if (!n || *n <= 0) {
            return s._writer.error("ERR numkeys should be greater than 0");
        }
        if (static_cast<std::uint64_t>(*n) > a.size() - 2) {
            return s._writer.error("ERR Number of keys can't be greater than number of args");
        }
        first = 2;
        last = 2 + static_cast<std::size_t>(*n);
        for (std::size_t i = last; i < a.size(); i += 2) {
            if (resp_to_upper(a[i]) != "LIMIT" || i + 1 >= a.size()) {
                return s._writer.error("ERR syntax error");
            }
            const auto v = redis_string_detail::parse_int64(a[i + 1]);
            if (!v) {
                return s._writer.error("ERR value is not an integer or out of range");
            }
            if (*v < 0) {
                return s._writer.error("ERR LIMIT can't be negative");
            }
            limit = static_cast<std::size_t>(*v);
        }
    }
    std::vector<std::string_view> keys(a.begin() + static_cast<std::ptrdiff_t>(first),
                                       a.begin() + static_cast<std::ptrdiff_t>(last));
    if (auto e = authorize(s, resp_to_upper(a[0]), keys, redis_key_access::read)) {
        return *e;
    }
    if (auto refused = format_refusal(s, a[first], k_redis_typed_values_level)) {
        return *refused;
    }
    // Each key read where it lives, at the connection's consistency, as a
    // multi-key EXISTS (Requirement 6.4).
    std::vector<redis_set> sets;
    sets.reserve(keys.size());
    for (const auto key : keys) {
        auto members = set_members_of(s, std::string(key));
        if (auto* error = std::get_if<std::string>(&members)) {
            return *error;
        }
        sets.push_back(
            redis_set::from_sorted(std::get<std::vector<std::string>>(std::move(members))));
    }
    std::vector<const redis_set*> views;
    for (const auto& set : sets) {
        views.push_back(&set);
    }
    auto result = redis_set_detail::combine(id, views, limit);
    if (id == redis_command_id::sintercard) {
        return s._writer.integer(static_cast<std::int64_t>(result.size()));
    }
    std::vector<redis_reply> out;
    out.reserve(result.size());
    for (auto& m : result) {
        out.push_back(redis_reply::bulk(std::move(m)));
    }
    return render_redis_reply(redis_reply::set(std::move(out)), s._writer.version());
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_list_command(session& s,
                                                                 const redis_command_info& info,
                                                                 const resp_command& cmd)
    -> std::optional<std::string> {
    const auto id = static_cast<redis_command_id>(info.id);
    if (!redis_list_detail::is_list_write(id) && id != redis_command_id::rpoplpush) {
        return std::nullopt;
    }
    const auto& a = cmd._argv;
    const std::string upper(info.name);
    const auto max_bytes = std::to_string(_config._max_collection_bytes);
    const auto max_count = std::to_string(_config._max_collection_elements);
    const auto not_integer = [&] {
        return s._writer.error("ERR value is not an integer or out of range");
    };
    const auto side = [](const std::string& v) -> std::optional<std::string> {
        auto u = resp_to_upper(v);
        return u == "LEFT" || u == "RIGHT" ? std::optional(u) : std::nullopt;
    };
    using redis_string_detail::parse_int64;

    if (id == redis_command_id::lmove || id == redis_command_id::rpoplpush) {
        if (auto e =
                authorize(s, upper, {a[1]}, redis_key_access::read | redis_key_access::write)) {
            return e;
        }
        if (auto e = authorize(s, upper, {a[2]}, redis_key_access::write)) {
            return e;
        }
        std::string from = "RIGHT";
        std::string to = "LEFT";
        if (id == redis_command_id::lmove) {
            const auto f = side(a[3]);
            const auto t = side(a[4]);
            if (!f || !t) {
                return s._writer.error("ERR syntax error");
            }
            from = *f;
            to = *t;
        }
        return propose_exec(s, cmd, a[1], redis_command_id::lmove,
                            {a[1], a[2], from, to, max_bytes, max_count}, true);
    }
    if (id == redis_command_id::lmpop) {
        const auto n = parse_int64(a[1]);
        if (!n) {
            return not_integer();
        }
        if (*n <= 0) {
            return s._writer.error("ERR numkeys should be greater than 0");
        }
        const auto numkeys = static_cast<std::size_t>(*n);
        if (a.size() < numkeys + 3) {
            return s._writer.error("ERR syntax error");
        }
        const auto dir = side(a[numkeys + 2]);
        if (!dir) {
            return s._writer.error("ERR syntax error");
        }
        std::string count = "1";
        if (a.size() == numkeys + 5 && resp_to_upper(a[numkeys + 3]) == "COUNT") {
            const auto c = parse_int64(a[numkeys + 4]);
            if (!c || *c <= 0) {
                return s._writer.error("ERR count should be greater than 0");
            }
            count = a[numkeys + 4];
        } else if (a.size() != numkeys + 3) {
            return s._writer.error("ERR syntax error");
        }
        std::vector<std::string_view> keys(a.begin() + 2,
                                           a.begin() + 2 + static_cast<std::ptrdiff_t>(numkeys));
        if (auto e = authorize(s, upper, keys, redis_key_access::read | redis_key_access::write)) {
            return e;
        }
        std::vector<std::string> args{a[1]};
        args.insert(args.end(), keys.begin(), keys.end());
        args.push_back(*dir);
        args.push_back(count);
        return propose_exec(s, cmd, a[2], id, std::move(args), false);
    }

    const auto& key = a[1];
    if (auto e = authorize(s, upper, {key})) {
        return e;
    }
    switch (id) {
        case redis_command_id::lpush:
        case redis_command_id::rpush:
        case redis_command_id::lpushx:
        case redis_command_id::rpushx: {
            std::vector<std::string> args{key, max_bytes, max_count};
            args.insert(args.end(), a.begin() + 2, a.end());
            return propose_exec(s, cmd, key, id, std::move(args), true);
        }
        case redis_command_id::lpop:
        case redis_command_id::rpop: {
            if (a.size() == 3) {
                const auto c = parse_int64(a[2]);
                if (!c || *c < 0) {
                    return s._writer.error("ERR value is out of range, must be positive");
                }
                return propose_exec(s, cmd, key, id, {key, "1", a[2]}, false);
            }
            return propose_exec(s, cmd, key, id, {key, "0", "1"}, false);
        }
        case redis_command_id::lset:
            if (!parse_int64(a[2])) {
                return not_integer();
            }
            return propose_exec(s, cmd, key, id, {key, a[2], a[3], max_bytes}, true);
        case redis_command_id::linsert: {
            const auto where = resp_to_upper(a[2]);
            if (where != "BEFORE" && where != "AFTER") {
                return s._writer.error("ERR syntax error");
            }
            return propose_exec(s, cmd, key, id, {key, where, a[3], a[4], max_bytes, max_count},
                                true);
        }
        case redis_command_id::lrem:
            if (!parse_int64(a[2])) {
                return not_integer();
            }
            return propose_exec(s, cmd, key, id, {key, a[2], a[3]}, false);
        case redis_command_id::ltrim:
            if (!parse_int64(a[2]) || !parse_int64(a[3])) {
                return not_integer();
            }
            return propose_exec(s, cmd, key, id, {key, a[2], a[3]}, false);
        default:
            return std::nullopt;
    }
}

// ── the SCAN family (redis-general-data-types task 12) ──────────────────────

namespace redis_gateway_detail {
/// What a SCAN page does with `key` for `identity` (Requirement 7.6).
inline auto scan_verdict(const redis_identity& identity, const redis_scan_filter& filter,
                         const std::string& key, redis_value_type type) -> redis_scan_verdict {
    if (!redis_acl::key_permits(identity, key, redis_key_access::read)) {
        return redis_scan_verdict::hidden;
    }
    return filter.keeps(key, type) ? redis_scan_verdict::kept : redis_scan_verdict::filtered;
}
}  // namespace redis_gateway_detail

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::cursor_index_of(const node_id_type& node) const
    -> std::uint16_t {
    if constexpr (std::is_integral_v<node_id_type>) {
        if (node >= 1 && static_cast<std::uint64_t>(node) <= k_redis_cursor_max_index) {
            return static_cast<std::uint16_t>(node);
        }
    }
    const auto h = std::hash<std::string>{}(redis_gateway_detail::describe_id(node));
    return static_cast<std::uint16_t>(1 + h % k_redis_cursor_max_index);
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::node_of_cursor_index(std::uint16_t index)
    -> std::optional<node_id_type> {
    if (cursor_index_of(data().self()) == index) {
        return data().self();
    }
    for (const auto& r : data().all_routes()) {
        for (const auto& n : r.voters()) {
            if (cursor_index_of(n) == index) {
                return n;
            }
        }
        for (const auto& n : r.learners()) {
            if (cursor_index_of(n) == index) {
                return n;
            }
        }
    }
    return std::nullopt;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::keep_cursor(scan_cursor c, std::uint64_t id)
    -> std::uint64_t {
    std::lock_guard lock(_cursor_mutex);
    c._touched = std::chrono::steady_clock::now();
    while (id == 0) {
        id = _cursor_rng() & k_redis_cursor_id_mask;
        if (_cursors.contains(id)) {
            id = 0;
        }
    }
    _cursors.insert_or_assign(id, std::move(c));
    while (_cursors.size() > std::max<std::size_t>(_config._max_cursors, 1)) {
        auto oldest = _cursors.begin();
        for (auto it = _cursors.begin(); it != _cursors.end(); ++it) {
            if (it->second._touched < oldest->second._touched) {
                oldest = it;
            }
        }
        _cursors.erase(oldest);
    }
    return redis_cursor_make(cursor_index_of(data().self()), id);
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::find_cursor(std::uint64_t cursor,
                                                         const std::string& user)
    -> std::optional<scan_cursor> {
    std::lock_guard lock(_cursor_mutex);
    auto it = _cursors.find(redis_cursor_id(cursor));
    if (it == _cursors.end()) {
        return std::nullopt;
    }
    const auto now = std::chrono::steady_clock::now();
    if (now - it->second._touched > _config._cursor_idle) {
        _cursors.erase(it);
        emit("redis.cursors_expired", "SCAN");
        return std::nullopt;
    }
    if (it->second._user != user) {
        return std::nullopt;
    }
    it->second._touched = now;
    return it->second;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::drop_cursor(std::uint64_t cursor) -> void {
    std::lock_guard lock(_cursor_mutex);
    _cursors.erase(redis_cursor_id(cursor));
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::forward_cursor(session& s, std::uint64_t cursor,
                                                            const resp_command& cmd)
    -> std::string {
    auto invalid = s._writer.error("ERR invalid cursor");
    if (s._internal) {
        return invalid;  // one hop: the issuer never forwards again
    }
    const auto node = node_of_cursor_index(redis_cursor_index(cursor));
    if (!node || *node == data().self()) {
        return invalid;
    }
    std::vector<std::string> argv{"KYTHIRA.CURSOR", s._identity->_user};
    argv.insert(argv.end(), cmd._argv.begin(), cmd._argv.end());
    auto reply = forward_argv(argv, *node, "KYTHIRA.CURSOR");
    if (!reply) {
        return invalid;
    }
    return *reply;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::fetch_page(session& s, const std::string& from,
                                                        const std::optional<std::string>& to,
                                                        std::size_t count, std::size_t skip,
                                                        const redis_scan_filter& filter,
                                                        std::string& error,
                                                        std::optional<redis_keyspace> keyspace)
    -> std::optional<redis_scan_page> {
    const bool any_replica = _config._read_consistency == redis_read_consistency::any_replica;
    // With both keyspaces' hosts on the node a page names its keyspace, here
    // and to the peer that answers it (task 33); a node with one host pages
    // the host it has, as before.
    auto* host = keyspace ? data_of(*keyspace) : &data();
    if (host == nullptr) {
        error = s._writer.error("ERR keyspace " + std::string(redis_keyspace_name(*keyspace)) +
                                " is not served here, retry");
        return std::nullopt;
    }
    auto& d = *host;
    const auto& identity = *s._identity;
    const auto keep = [&](const std::string& key, redis_value_type type) {
        return redis_gateway_detail::scan_verdict(identity, filter, key, type);
    };
    const auto deadline = std::chrono::steady_clock::now() + _config._command_timeout;
    std::string last = "no reachable leader for the key's shard";
    for (;;) {
        auto outcome = d.page(from, to, count, skip, any_replica, now_ms(), keep);
        if (outcome._status == redis_data_status::ok) {
            return std::move(outcome._page);
        }
        if (outcome._leader && *outcome._leader != d.self()) {
            std::vector<std::string> argv{
                "KYTHIRA.DATA",       "PAGE",          from,
                to ? "1" : "0",       to.value_or(""), std::to_string(count),
                std::to_string(skip), filter._pattern, filter._type,
                identity._user};
            if (_other_data) {
                argv.emplace_back(redis_keyspace_name(d.keyspace()));
            }
            auto reply = forward_argv(argv, *outcome._leader, "KYTHIRA.DATA");
            if (reply) {
                auto parsed = redis_gateway_detail::parse_peer_reply(*reply);
                using kind = redis_gateway_detail::peer_reply::kind;
                if (parsed._kind == kind::bulk) {
                    try {
                        return decode_redis_scan_page(parsed._body);
                    } catch (const std::exception& e) {
                        error = s._writer.error(std::string("ERR ") + e.what());
                        return std::nullopt;
                    }
                }
                if (parsed._kind != kind::error ||
                    parsed._body.find("retry") == std::string::npos) {
                    error =
                        s._writer.error("ERR peer gateway refused a SCAN page: " + parsed._body);
                    return std::nullopt;
                }
                last = parsed._body;
            }
        }
        if (!_running.load() || std::chrono::steady_clock::now() >= deadline) {
            error = s._writer.error("ERR " + last + ", retry");
            return std::nullopt;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{10});
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_internal_page(session& s,
                                                                  const resp_command& cmd)
    -> std::string {
    if (!s._internal) {
        audit(s, "KYTHIRA.DATA", "internal command from a client");
        return s._writer.error("NOPERM KYTHIRA.DATA is internal to the gateways");
    }
    const auto& a = cmd._argv;
    if (a.size() == 9 && resp_to_upper(a[1]) == "USAGE") {
        return handle_internal_usage(s, cmd);
    }
    if ((a.size() != 10 && a.size() != 11) || resp_to_upper(a[1]) != "PAGE" ||
        (a[3] != "0" && a[3] != "1")) {
        return s._writer.error("ERR syntax error");
    }
    // The 11th argument names the keyspace's host to page, from a node
    // running both (task 33).
    auto* host = &data();
    if (a.size() == 10) {
        if (auto refused = unnamed_keyspace_refusal(s)) {
            return *refused;
        }
    }
    if (a.size() == 11) {
        const auto ks = parse_redis_keyspace(a[10]);
        if (!ks) {
            return s._writer.error("ERR syntax error");
        }
        host = data_of(*ks);
        if (host == nullptr) {
            return s._writer.error("ERR keyspace " + a[10] + " is not served here, retry");
        }
    }
    const auto count = redis_string_detail::parse_u64(a[5]);
    const auto skip = redis_string_detail::parse_u64(a[6]);
    if (!count || !skip) {
        return s._writer.error("ERR syntax error");
    }
    auto identity = _acl.identity_of(a[9]);
    if (!identity) {
        return s._writer.error("ERR invalid cursor");
    }
    redis_scan_filter filter{a[7], a[8]};
    const auto keep = [&](const std::string& key, redis_value_type type) {
        return redis_gateway_detail::scan_verdict(*identity, filter, key, type);
    };
    const std::optional<std::string> to = a[3] == "1" ? std::optional(a[4]) : std::nullopt;
    auto outcome = host->page(
        a[2], to, static_cast<std::size_t>(*count), static_cast<std::size_t>(*skip),
        _config._read_consistency == redis_read_consistency::any_replica, now_ms(), keep);
    if (outcome._status != redis_data_status::ok) {
        return s._writer.error("ERR shard has no reachable leader, retry");
    }
    return s._writer.bulk(encode_redis_scan_page(outcome._page));
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_internal_cursor(session& s,
                                                                    const resp_command& cmd)
    -> std::string {
    if (!s._internal) {
        audit(s, "KYTHIRA.CURSOR", "internal command from a client");
        return s._writer.error("NOPERM KYTHIRA.CURSOR is internal to the gateways");
    }
    if (cmd._argv.size() < 4) {
        return s._writer.error("ERR syntax error");
    }
    auto identity = _acl.identity_of(cmd._argv[1]);
    if (!identity) {
        return s._writer.error("ERR invalid cursor");
    }
    resp_command inner;
    inner._argv.assign(cmd._argv.begin() + 2, cmd._argv.end());
    const auto upper = resp_to_upper(inner._argv[0]);
    if (upper != "SCAN" && upper != "HSCAN" && upper != "SSCAN" && upper != "ZSCAN") {
        return s._writer.error("ERR syntax error");
    }
    // The call runs as the user who holds the cursor: their scopes filter
    // the keys, and the cursor's owner must be them.
    auto saved = std::exchange(s._identity, std::move(identity));
    std::string reply;
    try {
        reply = upper == "SCAN" ? handle_scan(s, inner) : handle_member_scan(s, upper, inner);
    } catch (...) {
        s._identity = std::move(saved);
        throw;
    }
    s._identity = std::move(saved);
    return reply;
}

namespace redis_gateway_detail {
/// The `[cursor, [elements]]` reply of the SCAN family.
inline auto scan_reply(const resp_writer& w, std::uint64_t cursor,
                       const std::vector<std::string>& elements) -> std::string {
    std::vector<std::string> encoded;
    encoded.reserve(elements.size());
    for (const auto& e : elements) {
        encoded.push_back(w.bulk(e));
    }
    return w.array({w.bulk(std::to_string(cursor)), w.array(encoded)});
}

/// Parses `[MATCH p] [COUNT n] [TYPE t]` from `argv[first]` on; `type_ok`
/// says whether TYPE is allowed. The error reply, or nothing.
inline auto parse_scan_options(const resp_writer& w, const std::vector<std::string>& argv,
                               std::size_t first, bool type_ok, redis_scan_filter& filter,
                               std::size_t& count) -> std::optional<std::string> {
    for (std::size_t i = first; i < argv.size(); i += 2) {
        const auto opt = resp_to_upper(argv[i]);
        if (i + 1 >= argv.size()) {
            return w.error("ERR syntax error");
        }
        if (opt == "MATCH") {
            filter._pattern = argv[i + 1];
        } else if (opt == "COUNT") {
            const auto n = redis_string_detail::parse_int64(argv[i + 1]);
            if (!n) {
                return w.error("ERR value is not an integer or out of range");
            }
            if (*n < 1) {
                return w.error("ERR syntax error");
            }
            count = static_cast<std::size_t>(std::min<std::int64_t>(*n, 1000000));
        } else if (opt == "TYPE" && type_ok) {
            filter._type = argv[i + 1];
        } else {
            return w.error("ERR syntax error");
        }
    }
    return std::nullopt;
}
}  // namespace redis_gateway_detail

/// Design Component 7. The cursor's state is the next key to read (and
/// the end of a MATCH prefix's range); each call reads pages from the
/// groups owning the keys after it, in key order, until it has examined
/// `COUNT` live keys or reached the end. Because the position is a key,
/// a split, merge or leader change between calls moves nothing a later
/// page would miss or repeat.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_scan(session& s, const resp_command& cmd)
    -> std::string {
    if (auto e = authorize(s, "SCAN", {})) {
        return *e;
    }
    const auto cursor = redis_cursor_parse(cmd._argv[1]);
    if (!cursor) {
        return s._writer.error("ERR invalid cursor");
    }
    redis_scan_filter filter;
    std::size_t count = 10;
    if (auto e = redis_gateway_detail::parse_scan_options(s._writer, cmd._argv, 2, true, filter,
                                                          count)) {
        return *e;
    }
    const auto& identity = *s._identity;
    const auto prefix = redis_glob_literal_prefix(filter._pattern);
    // Mid-migration the walk reads the source keyspace, then the target
    // (walked_keyspaces); a cursor whose keyspace a cut-over retired goes
    // on to the next, and may then repeat keys, as SCAN may.
    const auto walked = walked_keyspaces();
    const auto bit = [](redis_keyspace k) {
        return static_cast<std::uint8_t>(1U << static_cast<unsigned>(k));
    };
    const auto begin_next = [&](scan_cursor& c) {
        for (const auto k : walked) {
            auto* d = data_of(k);
            if ((c._walked & bit(k)) == 0 && d != nullptr) {
                c._keyspace = k;
                std::tie(c._from, c._to) = d->prefix_positions(prefix);
                return true;
            }
        }
        return false;
    };
    scan_cursor state;
    if (*cursor == 0) {
        // A MATCH outside every scope the user may read returns nothing
        // (Requirement 7.6): the same answer as a keyspace without them.
        const auto compatible = [&](const std::vector<std::string>& scopes) {
            return std::ranges::any_of(scopes, [&](const std::string& scope) {
                return prefix.starts_with(scope) || scope.starts_with(prefix);
            });
        };
        if (!compatible(identity._key_prefixes) && !compatible(identity._read_prefixes)) {
            return redis_gateway_detail::scan_reply(s._writer, 0, {});
        }
        state._user = identity._user;
        if (!begin_next(state)) {
            return redis_gateway_detail::scan_reply(s._writer, 0, {});
        }
    } else {
        if (redis_cursor_index(*cursor) != cursor_index_of(data().self())) {
            return forward_cursor(s, *cursor, cmd);
        }
        auto found = find_cursor(*cursor, identity._user);
        if (!found || found->_members) {
            return s._writer.error("ERR invalid cursor");
        }
        state = std::move(*found);
        if (std::ranges::find(walked, state._keyspace) == walked.end()) {
            state._walked |= bit(state._keyspace);
            if (!begin_next(state)) {
                drop_cursor(*cursor);
                return redis_gateway_detail::scan_reply(s._writer, 0, {});
            }
        }
    }
    std::vector<std::string> keys;
    std::size_t budget = count;
    bool done = false;
    while (budget > 0) {
        std::string error;
        auto page =
            fetch_page(s, state._from, state._to, budget, 0, filter, error, state._keyspace);
        if (!page) {
            return error;
        }
        keys.insert(keys.end(), std::make_move_iterator(page->_keys.begin()),
                    std::make_move_iterator(page->_keys.end()));
        if (page->_last) {
            state._from = *page->_last + '\0';
        }
        if (!page->_exhausted) {
            break;
        }
        budget -= std::min<std::size_t>(budget, page->_examined);
        if (!page->_range_end || (state._to && *page->_range_end >= *state._to)) {
            state._walked |= bit(state._keyspace);
            if (!begin_next(state)) {
                done = true;
                break;
            }
            continue;
        }
        state._from = std::max(state._from, *page->_range_end);
    }
    if (done) {
        if (*cursor != 0) {
            drop_cursor(*cursor);
        }
        return redis_gateway_detail::scan_reply(s._writer, 0, keys);
    }
    const auto next = keep_cursor(std::move(state), *cursor == 0 ? 0 : redis_cursor_id(*cursor));
    return redis_gateway_detail::scan_reply(s._writer, next, keys);
}

/// `HSCAN` / `SSCAN`: a collection small enough for Redis's compact
/// encodings comes back whole with cursor 0, as from Redis; a larger one is
/// walked in element order, its cursor holding the last element returned.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_member_scan(session& s, std::string_view upper,
                                                                const resp_command& cmd)
    -> std::string {
    const auto& key = cmd._argv[1];
    if (auto e = authorize(s, upper, {key})) {
        return *e;
    }
    const auto cursor = redis_cursor_parse(cmd._argv[2]);
    if (!cursor) {
        return s._writer.error("ERR invalid cursor");
    }
    redis_scan_filter filter;
    std::size_t count = 10;
    if (auto e = redis_gateway_detail::parse_scan_options(s._writer, cmd._argv, 3, false, filter,
                                                          count)) {
        return *e;
    }
    if constexpr (k_string_only_store) {
        return s._writer.error(std::string(k_redis_string_only_store_error));
    } else {
        const auto& user = s._identity->_user;
        scan_cursor state;
        if (*cursor != 0) {
            if (redis_cursor_index(*cursor) != cursor_index_of(data().self())) {
                return forward_cursor(s, *cursor, cmd);
            }
            auto found = find_cursor(*cursor, user);
            if (!found || !found->_members || found->_key != key) {
                return s._writer.error("ERR invalid cursor");
            }
            state = std::move(*found);
        } else {
            state._members = true;
            state._user = user;
            state._key = key;
        }
        auto r = read_local(s, key);
        if (!r._error.empty()) {
            if (*cursor == 0 && r._forward_to && !s._internal) {
                // The walk's cursor lives where the collection is read.
                std::vector<std::string> argv{"KYTHIRA.CURSOR", user};
                argv.insert(argv.end(), cmd._argv.begin(), cmd._argv.end());
                if (auto reply = forward_argv(argv, *r._forward_to, "KYTHIRA.CURSOR")) {
                    return *reply;
                }
            }
            return r._error;
        }
        const bool zscan = upper == "ZSCAN";
        if (auto refused =
                format_refusal(s, key, zscan ? k_redis_zset_level : k_redis_typed_values_level)) {
            return *refused;
        }
        const auto t = now_ms();
        const bool present =
            r._entry && (r._entry->_expire_at_ms == 0 || r._entry->_expire_at_ms > t);
        if (!present) {
            if (*cursor != 0) {
                drop_cursor(*cursor);
            }
            return redis_gateway_detail::scan_reply(s._writer, 0, {});
        }
        const auto want = upper == "HSCAN" ? redis_value_type::hash
                          : zscan          ? redis_value_type::zset
                                           : redis_value_type::set;
        if (redis_entry_type(*r._entry) != want) {
            return s._writer.error(std::string(k_redis_wrongtype));
        }
        std::vector<std::string> out;
        const auto matches = [&](const std::string& element) {
            return filter._pattern.empty() || redis_glob_match(filter._pattern, element);
        };
        bool more = false;
        std::size_t examined = 0;
        const auto take = [&](const std::string& element, const std::string* value) {
            if (examined == count) {
                more = true;
                return false;
            }
            ++examined;
            state._from = element;
            state._started = true;
            if (matches(element)) {
                out.push_back(element);
                if (value != nullptr) {
                    out.push_back(*value);
                }
            }
            return true;
        };
        bool whole = false;
        if (want == redis_value_type::hash) {
            // Without the fields past their deadline (task 42).
            const auto h = r._entry->_hash->visible_at(now_ms());
            const auto encoding = redis_hash_encoding(h);
            whole = *cursor == 0 && (encoding == "listpack" || encoding == "listpackex");
            if (whole) {
                h.for_each([&](const std::string& f, const std::string& v) {
                    if (matches(f)) {
                        out.push_back(f);
                        out.push_back(v);
                    }
                });
            } else {
                h.visit_after(state._from, !state._started,
                              [&](const auto& e) { return take(e.first, &e.second); });
            }
        } else if (zscan) {
            // In score order. A listpack-sized set comes back whole, as
            // Redis sends one; a larger one is walked, the cursor holding
            // the last element as its score's bits and its member.
            const auto& z = *r._entry->_zset;
            whole = *cursor == 0 && redis_zset_detail::listpack_sized(
                                        z.size(), redis_zset_detail::longest_member(z));
            if (whole) {
                z.for_each([&](const redis_zset_entry& e) {
                    if (matches(e._member)) {
                        out.push_back(e._member);
                        out.push_back(redis_double_text(e._score));
                    }
                });
            } else {
                std::size_t from = 0;
                if (state._started && state._from.size() >= 16) {
                    const auto score = redis_zset_detail::parse_score_arg(
                        std::string_view(state._from).substr(0, 16));
                    const auto member = std::string_view(state._from).substr(16);
                    from = z.rank_of(score.value_or(0), member);
                    if (from < z.size() && z.at(from)._member == member) {
                        ++from;
                    }
                }
                if (from < z.size()) {
                    z.visit(from, z.size() - 1, [&](std::size_t, const redis_zset_entry& e) {
                        const auto text = redis_double_text(e._score);
                        if (!take(e._member, &text)) {
                            return false;
                        }
                        state._from = redis_zset_detail::score_arg(e._score) + e._member;
                        return true;
                    });
                }
            }
        } else {
            const auto& set = *r._entry->_set;
            bool small = set.size() <= 128;
            set.for_each([&](const std::string& m) { small = small && m.size() <= 64; });
            whole = *cursor == 0 && (small || redis_set_encoding(set) == "intset");
            if (whole) {
                set.for_each([&](const std::string& m) {
                    if (matches(m)) {
                        out.push_back(m);
                    }
                });
            } else {
                set.visit_after(state._from, !state._started,
                                [&](const std::string& m) { return take(m, nullptr); });
            }
        }
        if (whole || !more) {
            if (*cursor != 0) {
                drop_cursor(*cursor);
            }
            return redis_gateway_detail::scan_reply(s._writer, 0, out);
        }
        const auto next =
            keep_cursor(std::move(state), *cursor == 0 ? 0 : redis_cursor_id(*cursor));
        return redis_gateway_detail::scan_reply(s._writer, next, out);
    }
}

/// `KEYS pattern`: admin only (by its ACL role); every matching key the
/// user may read, or an error past `_keys_limit` rather than a truncated
/// list (Requirement 7.7).
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_keys(session& s, const resp_command& cmd)
    -> std::string {
    if (auto e = authorize(s, "KEYS", {})) {
        return *e;
    }
    redis_scan_filter filter{cmd._argv[1], {}};
    const auto prefix = redis_glob_literal_prefix(filter._pattern);
    // Mid-migration both keyspaces, source first (task 33); a key that
    // moved while they were read appears once.
    const auto walked = walked_keyspaces();
    std::vector<std::string> keys;
    for (const auto ks : walked) {
        auto* d = data_of(ks);
        if (d == nullptr) {
            continue;
        }
        auto [from, to] = d->prefix_positions(prefix);
        for (;;) {
            std::string error;
            auto page = fetch_page(s, from, to, 1000, 0, filter, error, ks);
            if (!page) {
                return error;
            }
            keys.insert(keys.end(), std::make_move_iterator(page->_keys.begin()),
                        std::make_move_iterator(page->_keys.end()));
            if (keys.size() > _config._keys_limit) {
                return s._writer.error("ERR KEYS would return more than " +
                                       std::to_string(_config._keys_limit) +
                                       " keys (KYTHIRA_REDIS_KEYS_LIMIT); use SCAN");
            }
            if (page->_last) {
                from = *page->_last + '\0';
            }
            if (!page->_exhausted) {
                continue;
            }
            if (!page->_range_end || (to && *page->_range_end >= *to)) {
                break;
            }
            from = std::max(from, *page->_range_end);
        }
    }
    if (walked.size() > 1) {
        std::ranges::sort(keys);
        const auto [first, last] = std::ranges::unique(keys);
        keys.erase(first, last);
    }
    std::vector<std::string> encoded;
    encoded.reserve(keys.size());
    for (const auto& k : keys) {
        encoded.push_back(s._writer.bulk(k));
    }
    return s._writer.array(encoded);
}

/// `RANDOMKEY`: a group chosen with probability proportional to its
/// approximate key count (Requirement 7.8), then a key at a random rank in
/// it. The rank walk costs up to the group's key count; a user with scopes
/// gets a key in them, or nil.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_randomkey(session& s) -> std::string {
    if (auto e = authorize(s, "RANDOMKEY", {})) {
        return *e;
    }
    struct candidate {
        std::string _from;
        std::uint64_t _keys = 0;
        redis_keyspace _keyspace = redis_keyspace::ordered;
    };
    std::vector<candidate> groups;
    std::uint64_t total = 0;
    const redis_scan_filter all;
    // Mid-migration the groups of both keyspaces (task 33).
    for (const auto ks : walked_keyspaces()) {
        auto* d = data_of(ks);
        if (d == nullptr) {
            continue;
        }
        for (const auto& r : d->all_routes()) {
            candidate c{r.range()._start.value_or(std::string{}), 0, ks};
            std::string error;
            auto page = fetch_page(s, c._from, std::nullopt, 0, 0, all, error, ks);
            if (!page) {
                return error;
            }
            c._keys = page->_approximate_keys;
            total += c._keys;
            groups.push_back(std::move(c));
        }
    }
    thread_local std::mt19937_64 rng{std::random_device{}()};
    for (int attempt = 0; attempt < 4 && total > 0; ++attempt) {
        auto pick = rng() % total;
        const candidate* chosen = &groups.front();
        for (const auto& g : groups) {
            if (pick < g._keys) {
                chosen = &g;
                break;
            }
            pick -= g._keys;
        }
        const auto rank = chosen->_keys == 0 ? 0 : rng() % chosen->_keys;
        for (const auto skip : {rank, std::uint64_t{0}}) {
            std::string error;
            auto page = fetch_page(s, chosen->_from, std::nullopt, 64,
                                   static_cast<std::size_t>(skip), all, error, chosen->_keyspace);
            if (!page) {
                return error;
            }
            if (!page->_keys.empty()) {
                return s._writer.bulk(page->_keys.front());
            }
        }
    }
    return s._writer.null();
}

// ── admin tools (redis-general-data-types task 13) ──────────────────────────

namespace redis_gateway_detail {
/// The internal `KYTHIRA.RANGEDEL` reply body: the count, then a space and
/// the last key removed when there is one.
inline auto encode_range_delete(std::uint64_t count, const std::optional<std::string>& last)
    -> std::string {
    auto out = std::to_string(count);
    if (last) {
        out += ' ';
        out += *last;
    }
    return out;
}

/// `bytes` for an audit line: printable ASCII as it is, anything else and
/// the backslash as `\xHH`.
inline auto printable_bytes(std::string_view bytes) -> std::string {
    static constexpr std::string_view k_hex = "0123456789abcdef";
    std::string out;
    for (const char c : bytes) {
        const auto u = static_cast<unsigned char>(c);
        if (u >= 0x20 && u < 0x7F && c != '\\') {
            out.push_back(c);
        } else {
            out += "\\x";
            out.push_back(k_hex[u >> 4U]);
            out.push_back(k_hex[u & 0xFU]);
        }
    }
    return out;
}
}  // namespace redis_gateway_detail

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::range_delete_page(session& s, const std::string& at,
                                                               const std::string& lo,
                                                               const std::optional<std::string>& hi,
                                                               std::string& error)
    -> std::optional<range_delete_result> {
    if constexpr (k_string_only_store) {
        error = s._writer.error(std::string(k_redis_string_only_store_error));
        return std::nullopt;
    } else {
        const auto max_keys = std::max<std::uint32_t>(_config._range_delete_keys, 1);
        std::optional<node_id_type> forward_to;
        auto* node = locate(at, error, forward_to);
        if (node != nullptr && !node->is_leader()) {
            forward_to = node->known_leader();
            error = s._writer.error("ERR shard has no reachable leader, retry");
            node = nullptr;
        }
        const auto via_peer = [&]() -> std::optional<range_delete_result> {
            if (!forward_to || s._internal) {
                return std::nullopt;
            }
            std::vector<std::string> argv{"KYTHIRA.RANGEDEL", lo, hi ? "1" : "0", hi.value_or("")};
            if (at != lo) {
                argv.push_back(at);
            }
            auto reply = forward_argv(argv, *forward_to, "KYTHIRA.RANGEDEL");
            if (!reply) {
                return std::nullopt;
            }
            const auto parsed = redis_gateway_detail::parse_peer_reply(*reply);
            if (parsed._kind != redis_gateway_detail::peer_reply::kind::bulk) {
                if (parsed._kind == redis_gateway_detail::peer_reply::kind::error) {
                    error = s._writer.error(parsed._body);
                }
                return std::nullopt;
            }
            const auto space = parsed._body.find(' ');
            const auto count = redis_string_detail::parse_u64(parsed._body.substr(0, space));
            if (!count) {
                error = s._writer.error("ERR malformed KYTHIRA.RANGEDEL reply");
                return std::nullopt;
            }
            range_delete_result r{*count, std::nullopt};
            if (space != std::string::npos) {
                r._last = parsed._body.substr(space + 1);
            }
            return r;
        };
        if (node == nullptr) {
            return via_peer();
        }
        if (auto refused = format_refusal(s, at, k_redis_typed_values_level)) {
            error = *refused;
            return std::nullopt;
        }
        const auto record = encode_redis_kv_command(
            redis_kv_range_delete_command{at, lo, hi.value_or(std::string{}), max_keys});
        std::vector<std::byte> result;
        if (!submit(s, at, record, error, forward_to, &result)) {
            return via_peer();
        }
        if (_track_registrations.load(std::memory_order_relaxed) != 0 && !data().remote_for(at)) {
            // A range delete names no keys: every tracking gateway flushes,
            // as Redis's FLUSHALL tells every tracking client (task 46).
            note_tracked(nullptr, 0);
        }
        if (result.size() == 1 &&
            result[0] == static_cast<std::byte>(redis_v3_apply_status::refused_before_gate)) {
            error = s._writer.error(std::string(k_redis_format_gate_error));
            return std::nullopt;
        }
        try {
            const auto reply = decode_redis_reply(result);
            if (reply._elements.size() != 2) {
                throw redis_reply_error("range delete reply is not a pair");
            }
            range_delete_result r{static_cast<std::uint64_t>(reply._elements[0]._integer),
                                  std::nullopt};
            if (reply._elements[1]._kind != redis_reply_kind::null) {
                r._last = reply._elements[1]._text;
            }
            return r;
        } catch (const std::exception& e) {
            _logger.log(log_level::error, "redis gateway: undecodable range delete reply",
                        {{"error", e.what()}});
            error = s._writer.error("ERR internal error decoding the reply");
            return std::nullopt;
        }
    }
}

/// Design Component 7 "Prefix delete": the group owning `from` deletes up
/// to `_range_delete_keys` keys of `[from, min(hi, its range end))`; a full
/// entry goes again from its last key, a short one moves on to the next
/// group. The next group starts where the group owning `from` ends after
/// the entry applied, so a split that moved part of the range away
/// between routing and apply sends the walk on to the child rather than
/// past it.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::range_delete(session& s, const std::string& lo,
                                                          const std::optional<std::string>& hi,
                                                          std::uint64_t& deleted,
                                                          std::string& error) -> bool {
    if (data().keyspace() != redis_keyspace::ordered) {
        return range_delete_slots(s, lo, hi, deleted, error);
    }
    const auto max_keys = std::max<std::uint32_t>(_config._range_delete_keys, 1);
    std::string from = lo;
    const auto end_of =
        [this](const std::string& key) -> std::optional<std::optional<std::string>> {
        auto desc = data().route(key);
        if (!desc) {
            return std::nullopt;
        }
        return desc->range()._end;
    };
    const auto earlier = [](const std::optional<std::string>& a,
                            const std::optional<std::string>& b) {
        if (!a) {
            return b;
        }
        if (!b) {
            return a;
        }
        return std::min(*a, *b) == *a ? a : b;
    };
    for (;;) {
        const auto end = end_of(from);
        if (!end) {
            error = s._writer.error("ERR no shard owns this key");
            return false;
        }
        const auto bound = earlier(hi, *end);
        auto page = range_delete_page(s, from, from, bound, error);
        if (!page) {
            return false;
        }
        deleted += page->_count;
        emit("redis.prefix_delete_keys", "KYTHIRA.DELPREFIX",
             static_cast<std::int64_t>(page->_count));
        if (page->_count >= max_keys && page->_last) {
            from = *page->_last + '\0';
            continue;
        }
        const auto now = end_of(from);
        const auto next = now ? earlier(bound, *now) : bound;
        if (!next || (hi && *next >= *hi)) {
            return true;
        }
        from = *next;
    }
}

/// The slot key space keeps a group's keys in routing order, so the keys
/// of `[lo, hi)` are spread over every slot: each group is asked in turn,
/// in routing order, by a key of its first slot, and its state machine
/// walks its whole store for them (`scan_user_range`). A full entry may
/// have left more, so the same entry goes again until a short one; then
/// the walk moves to the group owning the position where this one ends
/// now, so a split that landed meanwhile sends it on to the new child
/// rather than past it (the left part was emptied before the cut).
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::range_delete_slots(
    session& s, const std::string& lo, const std::optional<std::string>& hi, std::uint64_t& deleted,
    std::string& error) -> bool {
    const auto max_keys = std::max<std::uint32_t>(_config._range_delete_keys, 1);
    std::string position;
    for (;;) {
        auto route = data().route_at(position);
        if (!route) {
            error = s._writer.error("ERR no shard owns this key");
            return false;
        }
        const auto at = data().key_in(*route);
        for (;;) {
            auto page = range_delete_page(s, at, lo, hi, error);
            if (!page) {
                return false;
            }
            deleted += page->_count;
            emit("redis.prefix_delete_keys", "KYTHIRA.DELPREFIX",
                 static_cast<std::int64_t>(page->_count));
            if (page->_count < max_keys) {
                break;
            }
        }
        const auto now = data().route_at(position);
        const auto end = now ? now->range()._end : route->range()._end;
        if (!end || *end <= position) {
            return true;
        }
        position = *end;
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_delprefix(session& s, const resp_command& cmd)
    -> std::string {
    if (auto e = authorize(s, "KYTHIRA.DELPREFIX", {})) {
        return *e;
    }
    const auto& prefix = cmd._argv[1];
    if (prefix.empty()) {
        return s._writer.error("ERR KYTHIRA.DELPREFIX needs a non-empty prefix; use FLUSHALL");
    }
    std::uint64_t deleted = 0;
    std::string error;
    const bool ok = range_delete(s, prefix, redis_prefix_successor(prefix), deleted, error);
    audit(s, "KYTHIRA.DELPREFIX",
          "prefix=" + redis_gateway_detail::printable_bytes(prefix) +
              " deleted=" + std::to_string(deleted) + (ok ? "" : " failed"));
    if (!ok) {
        return error;
    }
    return s._writer.integer(static_cast<std::int64_t>(deleted));
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_flush(session& s, std::string_view upper,
                                                          const resp_command& cmd) -> std::string {
    if (auto e = authorize(s, upper, {})) {
        return *e;
    }
    if (cmd._argv.size() == 2) {
        const auto mode = resp_to_upper(cmd._argv[1]);
        if (mode != "ASYNC" && mode != "SYNC") {
            return s._writer.error("ERR syntax error");
        }
    }
    if (!_config._allow_flush) {
        audit(s, upper, "refused: KYTHIRA_REDIS_ALLOW_FLUSH is off");
        return s._writer.error("ERR " + std::string(upper) +
                               " is disabled on this cluster (KYTHIRA_REDIS_ALLOW_FLUSH)");
    }
    std::uint64_t deleted = 0;
    std::string error;
    bool ok = range_delete(s, std::string{}, std::nullopt, deleted, error);
    // FLUSHALL empties every database (task 44): each other key space this
    // node has a host of, the connection's own done above.
    if (ok && upper == "FLUSHALL") {
        const auto& scope = redis_gateway_detail::t_database;
        const std::uint32_t own = scope._owner == static_cast<const void*>(this) ? scope._space : 0;
        for (const auto& [space, d] : local_spaces()) {
            if (space == own || !ok) {
                continue;
            }
            // Key space 0 is `data()` outside any scope.
            const redis_gateway_detail::database_scope in_space(space == 0 ? nullptr : this, d,
                                                                space);
            ok = range_delete(s, std::string{}, std::nullopt, deleted, error);
        }
    }
    audit(s, upper, "range=all deleted=" + std::to_string(deleted) + (ok ? "" : " failed"));
    if (!ok) {
        return error;
    }
    return s._writer.simple_string("OK");
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_internal_rangedel(session& s,
                                                                      const resp_command& cmd)
    -> std::string {
    if (!s._internal) {
        audit(s, "KYTHIRA.RANGEDEL", "internal command from a client");
        return s._writer.error("NOPERM KYTHIRA.RANGEDEL is internal to the gateways");
    }
    const auto& a = cmd._argv;
    if ((a.size() != 4 && a.size() != 5) || (a[2] != "0" && a[2] != "1")) {
        return s._writer.error("ERR syntax error");
    }
    const std::optional<std::string> hi = a[2] == "1" ? std::optional(a[3]) : std::nullopt;
    std::string error;
    auto page = range_delete_page(s, a.size() == 5 ? a[4] : a[1], a[1], hi, error);
    if (!page) {
        return error.empty() ? s._writer.error("ERR shard has no reachable leader, retry") : error;
    }
    return s._writer.bulk(redis_gateway_detail::encode_range_delete(page->_count, page->_last));
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::fetch_usage(session& s, const std::string& from,
                                                         const std::optional<std::string>& to,
                                                         std::size_t depth,
                                                         const std::string& delim,
                                                         std::string& error)
    -> std::optional<redis_usage_page> {
    const bool any_replica = _config._read_consistency == redis_read_consistency::any_replica;
    const auto& identity = *s._identity;
    const auto keep = [&](const std::string& key) {
        return redis_acl::key_permits(identity, key, redis_key_access::read);
    };
    const auto deadline = std::chrono::steady_clock::now() + _config._command_timeout;
    std::string last = "no reachable leader for the key's shard";
    for (;;) {
        auto outcome = data().usage(from, to, k_usage_page_keys, any_replica, now_ms(), depth,
                                    delim, k_usage_max_buckets, keep);
        if (outcome._status == redis_data_status::ok) {
            return std::move(outcome._page);
        }
        if (outcome._leader && *outcome._leader != data().self() && !s._internal) {
            auto reply =
                forward_argv({"KYTHIRA.DATA", "USAGE", from, to ? "1" : "0", to.value_or(""),
                              std::to_string(depth), delim, identity._user, "0"},
                             *outcome._leader, "KYTHIRA.DATA");
            if (reply) {
                auto parsed = redis_gateway_detail::parse_peer_reply(*reply);
                using kind = redis_gateway_detail::peer_reply::kind;
                if (parsed._kind == kind::bulk) {
                    try {
                        return decode_redis_usage_page(parsed._body);
                    } catch (const std::exception& e) {
                        error = s._writer.error(std::string("ERR ") + e.what());
                        return std::nullopt;
                    }
                }
                if (parsed._kind != kind::error ||
                    parsed._body.find("retry") == std::string::npos) {
                    error =
                        s._writer.error("ERR peer gateway refused a usage page: " + parsed._body);
                    return std::nullopt;
                }
                last = parsed._body;
            }
        }
        if (!_running.load() || std::chrono::steady_clock::now() >= deadline) {
            error = s._writer.error("ERR " + last + ", retry");
            return std::nullopt;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{10});
    }
}

/// `KYTHIRA.DATA USAGE from has_to to depth delim user 0`.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_internal_usage(session& s,
                                                                   const resp_command& cmd)
    -> std::string {
    const auto& a = cmd._argv;
    const auto depth = redis_string_detail::parse_u64(a[5]);
    if ((a[3] != "0" && a[3] != "1") || !depth) {
        return s._writer.error("ERR syntax error");
    }
    auto identity = _acl.identity_of(a[7]);
    if (!identity) {
        return s._writer.error("ERR unknown user");
    }
    const auto keep = [&](const std::string& key) {
        return redis_acl::key_permits(*identity, key, redis_key_access::read);
    };
    const std::optional<std::string> to = a[3] == "1" ? std::optional(a[4]) : std::nullopt;
    auto outcome =
        data().usage(a[2], to, k_usage_page_keys,
                     _config._read_consistency == redis_read_consistency::any_replica, now_ms(),
                     static_cast<std::size_t>(*depth), a[6], k_usage_max_buckets, keep);
    if (outcome._status != redis_data_status::ok) {
        return s._writer.error("ERR shard has no reachable leader, retry");
    }
    return s._writer.bulk(encode_redis_usage_page(outcome._page));
}

/// `KYTHIRA.USAGE [prefix] [DEPTH d] [DELIM c]` (Requirement 8.4): keys and
/// approximate bytes (key plus value) per bucket, the key cut after its
/// `d`-th `c`, over the prefix's range, read from each group's replica
/// without a log entry and merged here. Buckets past `k_usage_max_buckets`
/// are summed in a last row whose name is nil. Rows come largest first.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_usage(session& s, const resp_command& cmd)
    -> std::string {
    if (auto e = authorize(s, "KYTHIRA.USAGE", {})) {
        return *e;
    }
    const auto& a = cmd._argv;
    std::string prefix;
    std::size_t first = 1;
    if (a.size() % 2 == 0) {
        prefix = a[1];
        first = 2;
    }
    std::size_t depth = 1;
    std::string delim = ":";
    for (std::size_t i = first; i + 1 < a.size(); i += 2) {
        const auto opt = resp_to_upper(a[i]);
        if (opt == "DEPTH") {
            const auto d = redis_string_detail::parse_u64(a[i + 1]);
            if (!d || *d > 1024) {
                return s._writer.error("ERR value is not an integer or out of range");
            }
            depth = static_cast<std::size_t>(*d);
        } else if (opt == "DELIM") {
            delim = a[i + 1];
        } else {
            return s._writer.error("ERR syntax error");
        }
    }
    if (!prefix.empty() && data().keyspace() != redis_keyspace::ordered) {
        // A prefix's keys are spread over every slot, and a usage page
        // sums the keys it walks: there is no prefix range to walk.
        return s._writer.error("ERR KYTHIRA.USAGE with a prefix needs the ordered keyspace");
    }
    std::string from = prefix;
    const std::optional<std::string> to =
        prefix.empty() ? std::nullopt : redis_prefix_successor(prefix);
    redis_usage_page total;
    for (;;) {
        std::string error;
        auto page = fetch_usage(s, from, to, depth, delim, error);
        if (!page) {
            return error;
        }
        for (const auto& [bucket, t] : page->_buckets) {
            total.add(bucket, t._keys, t._bytes, k_usage_max_buckets);
        }
        total._other._keys += page->_other._keys;
        total._other._bytes += page->_other._bytes;
        if (!page->_exhausted && page->_last) {
            from = *page->_last + '\0';
            continue;
        }
        if (!page->_range_end || (to && *page->_range_end >= *to) || *page->_range_end <= from) {
            break;
        }
        from = *page->_range_end;
    }
    std::vector<std::pair<std::string, redis_usage_page::tally>> rows(total._buckets.begin(),
                                                                      total._buckets.end());
    std::stable_sort(rows.begin(), rows.end(), [](const auto& x, const auto& y) {
        return x.second._bytes > y.second._bytes;
    });
    std::vector<std::string> out;
    out.reserve(rows.size() + 1);
    for (const auto& [bucket, t] : rows) {
        out.push_back(s._writer.array({s._writer.bulk(bucket),
                                       s._writer.integer(static_cast<std::int64_t>(t._keys)),
                                       s._writer.integer(static_cast<std::int64_t>(t._bytes))}));
    }
    if (total._other._keys > 0) {
        out.push_back(s._writer.array(
            {s._writer.null(), s._writer.integer(static_cast<std::int64_t>(total._other._keys)),
             s._writer.integer(static_cast<std::int64_t>(total._other._bytes))}));
    }
    audit(s, "KYTHIRA.USAGE",
          "prefix=" + redis_gateway_detail::printable_bytes(prefix) +
              " buckets=" + std::to_string(rows.size()));
    return s._writer.array(out);
}

/// `MEMORY USAGE key [SAMPLES n]` (Requirement 8.5): the key's and its
/// value's bytes plus 16, as collections count each element; nil for a
/// missing key. `STATS`, `DOCTOR`, `MALLOC-STATS`, `PURGE` and `HELP`
/// (task 45, Requirement 45.6) answer for this node: its groups' data and
/// its allocator, with Redis's zero values where a field has no meaning
/// here (no replication backlog, AOF buffer or cluster bus).
/// `DEBUG` (task 45, Requirement 45.8, D19): off unless
/// `enable-debug-command` allows the connection, as Redis 7's; then the
/// subcommands client test suites use, answered as Redis 7.4 answers them,
/// the tuning ones accepted as inert, and those that would crash, reload
/// or diverge a replica on purpose refused. `SLEEP` holds this connection
/// only (Redis stops the whole server).
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_debug(session& s, const resp_command& cmd)
    -> std::string {
    if (auto e = authorize(s, "DEBUG", {})) {
        return *e;
    }
    const auto& mode = _config._enable_debug_command;
    const auto loopback = [&] {
        const auto colon = s._source.rfind(':');
        const auto host = s._source.substr(0, colon == std::string::npos ? 0 : colon);
        return host.starts_with("127.") || host == "::1" || host == "[::1]";
    };
    if (!(mode == "yes" || (mode == "local" && (s._internal || loopback())))) {
        return s._writer.error(std::string(redis_debug::k_not_allowed));
    }
    const auto& a = cmd._argv;
    const auto sub = resp_to_upper(a[1]);
    const auto* e = redis_debug::find(sub);
    if (e == nullptr || a.size() < e->min || a.size() > e->max) {
        return s._writer.error(redis_debug::unknown_error(a[1]));
    }
    switch (e->what) {
        case redis_debug::kind::refused:
            audit(s, "DEBUG", "refused " + sub);
            return s._writer.error("ERR DEBUG " + sub +
                                   " is refused: it would crash, reload or diverge a replica of a "
                                   "replicated store on purpose");
        case redis_debug::kind::unsupported:
            return s._writer.error("ERR DEBUG " + sub +
                                   " is not supported: it describes Redis's own memory layout");
        case redis_debug::kind::inert:
            if (sub == "QUICKLIST-PACKED-THRESHOLD") {
                const auto v = redis_config::detail::memtoull(a[2]);
                if (!v || *v > (std::uint64_t{1} << 32U) - (std::uint64_t{1} << 20U)) {
                    return s._writer.error(
                        "ERR argument must be a memory value bigger than 1 and smaller than 4gb");
                }
            }
            return s._writer.simple_string("OK");
        case redis_debug::kind::served:
            break;
    }
    if (sub == "HELP") {
        std::vector<std::string> lines;
        lines.reserve(redis_debug::k_help.size());
        for (const auto* l : redis_debug::k_help) {
            lines.push_back(s._writer.simple_string(l));
        }
        return s._writer.array(lines);
    }
    if (sub == "SLEEP") {
        // Redis: strtod, so "x" sleeps 0.
        const auto seconds = std::strtod(a[2].c_str(), nullptr);
        if (seconds > 0) {
            std::this_thread::sleep_for(std::chrono::duration<double>(seconds));
        }
        return s._writer.simple_string("OK");
    }
    if (sub == "ERROR") {
        // As Redis's addReplyErrorSdsSafe: line breaks become spaces.
        auto text = a[2];
        std::ranges::replace_if(text, [](char c) { return c == '\r' || c == '\n'; }, ' ');
        return "-" + text + "\r\n";
    }
    if (sub == "LOG") {
        _logger.log(log_level::warning, "DEBUG LOG", {{"message", a[2].substr(0, 1024)}});
        return s._writer.simple_string("OK");
    }
    if (sub == "PROTOCOL") {
        if (auto r = redis_debug::protocol_reply(a[2], s._writer.version())) {
            return *r;
        }
        return s._writer.error(std::string(redis_debug::k_protocol_error));
    }
    // OBJECT <key>: the key's encoding, idle time and RDB length, read
    // with the same commands a client would use.
    const auto& key = a[2];
    const auto encoding =
        parse_resp2_reply(execute_command(s, "OBJECT", {{"OBJECT", "ENCODING", key}}));
    if (!encoding || encoding->_kind != redis_reply_kind::bulk) {
        return encoding && encoding->_kind == redis_reply_kind::error
                   ? "-" + encoding->_text + "\r\n"
                   : s._writer.error("ERR no such key");
    }
    const auto idle =
        parse_resp2_reply(execute_command(s, "OBJECT", {{"OBJECT", "IDLETIME", key}}));
    const auto dump = parse_resp2_reply(execute_command(s, "DUMP", {{"DUMP", key}}));
    std::string value;
    if (encoding->_text == "int") {
        if (auto v = parse_resp2_reply(execute_command(s, "GET", {{"GET", key}}));
            v && v->_kind == redis_reply_kind::bulk) {
            value = v->_text;
        }
    }
    // A DUMP payload is the type byte, the value, the RDB version (2
    // bytes) and the CRC (8): Redis's serializedlength is the value alone.
    const std::uint64_t serialized =
        dump && dump->_kind == redis_reply_kind::bulk && dump->_text.size() > 11
            ? dump->_text.size() - 11
            : 0;
    const auto now = std::chrono::duration_cast<std::chrono::seconds>(
                         std::chrono::system_clock::now().time_since_epoch())
                         .count();
    return s._writer.simple_string(redis_debug::object_line(
        encoding->_text, value, serialized,
        idle && idle->_kind == redis_reply_kind::integer ? idle->_integer : 0, now));
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_memory(session& s, const resp_command& cmd)
    -> std::string {
    const auto& a = cmd._argv;
    const auto sub = resp_to_upper(a[1]);
    const auto wrong_arity = [&] {
        std::string lower = sub;
        for (auto& c : lower) {
            c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        }
        return s._writer.error("ERR wrong number of arguments for 'memory|" + lower + "' command");
    };
    if (sub == "HELP" || sub == "STATS" || sub == "DOCTOR" || sub == "MALLOC-STATS" ||
        sub == "PURGE") {
        if (a.size() != 2) {
            return wrong_arity();
        }
        if (auto e = authorize(s, "MEMORY|" + sub, {})) {
            return *e;
        }
        return memory_report(s, sub);
    }
    if (sub != "USAGE") {
        return s._writer.error("ERR unknown subcommand '" + a[1].substr(0, 128) +
                               "'. Try MEMORY HELP.");
    }
    if (a.size() < 3) {
        return wrong_arity();
    }
    if (a.size() == 4 || (a.size() == 5 && (resp_to_upper(a[3]) != "SAMPLES" ||
                                            !redis_string_detail::parse_int64(a[4])))) {
        return s._writer.error("ERR syntax error");
    }
    const auto& key = a[2];
    if (auto e = authorize(s, "MEMORY|USAGE", {key})) {
        return *e;
    }
    auto r = read_local(s, key);
    if (!r._error.empty()) {
        if (r._forward_to) {
            if (auto reply = forward(s, cmd, *r._forward_to)) {
                return *reply;
            }
        }
        return r._error;
    }
    if (!r._entry || is_expired(*r._entry)) {
        return s._writer.null();
    }
    return s._writer.integer(
        static_cast<std::int64_t>(key.size() + redis_gateway_detail::entry_bytes(*r._entry) + 16));
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::local_data_totals()
    -> std::tuple<std::size_t, std::size_t, std::size_t> {
    std::size_t keys = 0;
    std::size_t expiring = 0;
    std::size_t bytes = 0;
    for (const auto& g : data().local_groups()) {
        if (auto* node = data().local_replica(g)) {
            auto [k, e, b] = node->with_state_machine([](auto& sm) {
                return std::tuple{redis_gateway_detail::kv_of(sm).approximate_key_count(),
                                  redis_gateway_detail::kv_of(sm).expiring_key_count(),
                                  redis_gateway_detail::kv_of(sm).approximate_size_bytes()};
            });
            keys += k;
            expiring += e;
            bytes += b;
        }
    }
    return {keys, expiring, bytes};
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::memory_report(session& s, const std::string& sub)
    -> std::string {
    const auto& w = s._writer;
    if (sub == "HELP") {
        std::vector<std::string> lines;
        for (const auto* l :
             {"MEMORY <subcommand> [<arg> [value] [opt] ...]. Subcommands are:", "DOCTOR",
              "    Return memory problems reports.", "MALLOC-STATS",
              "    Return internal statistics report from the memory allocator.", "PURGE",
              "    Attempt to purge dirty pages for reclamation by the allocator.", "STATS",
              "    Return information about the memory usage of the server.",
              "USAGE <key> [SAMPLES <count>]",
              "    Return memory in bytes used by <key> and its value. Nested values are",
              "    sampled up to <count> times (default: 5, 0 means sample all).", "HELP",
              "    Print this help."}) {
            lines.push_back(w.simple_string(l));
        }
        return w.array(lines);
    }
    if (sub == "PURGE") {
#if defined(__GLIBC__)
        ::malloc_trim(0);
#endif
        return w.simple_string("OK");
    }
    if (sub == "MALLOC-STATS") {
        // Redis answers this for libc malloc, which Kythira uses.
        return w.bulk("Stats not supported for the current allocator");
    }
    auto [keys, expiring, dataset] = local_data_totals();
    (void)expiring;
    if (sub == "DOCTOR") {
        // Redis's verdicts: an instance under 5 MB gets the "empty" text;
        // fragmentation and big-client checks have no meaning for a
        // replicated store whose memory is its groups'.
        if (dataset < 5U * 1024U * 1024U) {
            return w.verbatim(
                "Hi Sam, this instance is empty or is using very little memory, my issues "
                "detector can't be used in these conditions. Please, leave for your mission on "
                "Earth and fill it with some data. The new Sam and I will be back to our "
                "programming as soon as I finished rebooting.");
        }
        return w.verbatim(
            "Hi Sam, I can't find any memory issue in your instance. I can only "
            "account for what occurs on this base.");
    }
    // STATS: the fields Redis 7.4 lists, in its order.
    const auto alloc = redis_gateway_detail::allocator_now();
    std::uint64_t scripts = 0;
    {
        std::lock_guard lock(_scripts_mu);
        scripts = _scripts_bytes;
    }
    const auto total = std::max<std::uint64_t>(alloc._allocated, dataset);
    const auto peak = std::max(total, _memory_peak.load(std::memory_order_relaxed));
    _memory_peak.store(peak, std::memory_order_relaxed);
    const auto overhead = total > dataset ? total - dataset : 0;
    const auto dbl = [&](double d) {
        if (w.version() >= 3) {
            std::ostringstream o;
            o.precision(17);
            o << d;
            return "," + o.str() + "\r\n";
        }
        std::ostringstream o;
        o.precision(17);
        o << d;
        return w.bulk(o.str());
    };
    const auto i = [&](std::uint64_t v) { return w.integer(static_cast<std::int64_t>(v)); };
    std::vector<std::pair<std::string, std::string>> m = {
        {"peak.allocated", i(peak)},   {"total.allocated", i(total)}, {"startup.allocated", i(0)},
        {"replication.backlog", i(0)}, {"clients.slaves", i(0)},      {"clients.normal", i(0)},
        {"cluster.links", i(0)},       {"aof.buffer", i(0)},          {"lua.caches", i(scripts)},
        {"functions.caches", i(0)},
    };
    if (keys > 0) {
        m.emplace_back("db.0", w.map({{"overhead.hashtable.main", i(0)},
                                      {"overhead.hashtable.expires", i(0)},
                                      {"overhead.db.hashtable.lut", i(0)},
                                      {"overhead.db.hashtable.rehashing", i(0)}}));
    }
    const std::vector<std::pair<std::string, std::string>> rest = {
        {"overhead.total", i(overhead)},
        {"db.dict.rehashing.count", i(0)},
        {"keys.count", i(keys)},
        {"keys.bytes-per-key", i(keys == 0 ? 0 : dataset / keys)},
        {"dataset.bytes", i(dataset)},
        {"dataset.percentage", dbl(100.0 * redis_gateway_detail::ratio(dataset, total))},
        {"peak.percentage", dbl(100.0 * redis_gateway_detail::ratio(total, peak))},
        {"allocator.allocated", i(alloc._allocated)},
        {"allocator.active", i(alloc._active)},
        {"allocator.resident", i(alloc._resident)},
        {"allocator.muzzy", i(0)},
        {"allocator-fragmentation.ratio",
         dbl(redis_gateway_detail::ratio(alloc._active, alloc._allocated))},
        {"allocator-fragmentation.bytes",
         i(alloc._active > alloc._allocated ? alloc._active - alloc._allocated : 0)},
        {"allocator-rss.ratio", dbl(redis_gateway_detail::ratio(alloc._resident, alloc._active))},
        {"allocator-rss.bytes",
         i(alloc._resident > alloc._active ? alloc._resident - alloc._active : 0)},
        {"rss-overhead.ratio", dbl(1.0)},
        {"rss-overhead.bytes", i(0)},
        {"fragmentation", dbl(redis_gateway_detail::ratio(alloc._resident, total))},
        {"fragmentation.bytes", i(alloc._resident > total ? alloc._resident - total : 0)},
    };
    m.insert(m.end(), rest.begin(), rest.end());
    return w.map(m);
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_lolwut(session& s, const resp_command& cmd)
    -> std::string {
    const std::vector<std::string> args(cmd._argv.begin() + 1, cmd._argv.end());
    // Redis draws from an unseeded rand(); each call here draws afresh.
    redis_lolwut::dice d(
        static_cast<std::uint32_t>(std::chrono::steady_clock::now().time_since_epoch().count()));
    auto r = redis_lolwut::lolwut(args, _config._redis_compat_version, d);
    if (!r._text) {
        return s._writer.error(r._error);
    }
    return s._writer.verbatim(*r._text);
}

/// `WAITAOF numlocal numreplicas timeout` (D18): Kythira's log is always
/// on and a write is fsynced on a quorum of its group before its reply, so
/// the answer is at once `[1, n]` where n is the followers a quorum holds
/// in the smallest group this node routes to (half its voters, rounded
/// down); it does not wait for more than that guarantee.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_waitaof(session& s, const resp_command& cmd)
    -> std::string {
    const auto& a = cmd._argv;
    const auto local = redis_string_detail::parse_int64(a[1]);
    if (!local) {
        return s._writer.error("ERR value is not an integer or out of range");
    }
    if (*local < 0 || *local > 1) {
        return s._writer.error("ERR value is out of range, value must between 0 and 1");
    }
    const auto replicas = redis_string_detail::parse_int64(a[2]);
    if (!replicas || *replicas < 0) {
        return s._writer.error("ERR value is out of range, must be positive");
    }
    const auto timeout = redis_string_detail::parse_int64(a[3]);
    if (!timeout) {
        return s._writer.error("ERR timeout is not an integer or out of range");
    }
    if (*timeout < 0) {
        return s._writer.error("ERR timeout is negative");
    }
    std::optional<std::size_t> fewest;
    for (const auto& r : data().routes(shard_range<std::string>{})) {
        if (!r._voters.empty()) {
            fewest = std::min(fewest.value_or(r._voters.size()), r._voters.size());
        }
    }
    return s._writer.array({s._writer.integer(1),
                            s._writer.integer(static_cast<std::int64_t>(fewest.value_or(1) / 2))});
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_latency(session& s, const resp_command& cmd)
    -> std::string {
    const auto& a = cmd._argv;
    const auto& w = s._writer;
    const auto sub = resp_to_upper(a[1]);
    std::string lower = sub;
    for (auto& c : lower) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    const auto wrong_arity = [&] {
        return w.error("ERR wrong number of arguments for 'latency|" + lower + "' command");
    };
    static const std::map<std::string, std::pair<std::size_t, std::size_t>, std::less<>> k_arity = {
        {"DOCTOR", {2, 2}},
        {"GRAPH", {3, 3}},
        {"HELP", {2, 2}},
        {"HISTOGRAM", {2, std::numeric_limits<std::size_t>::max()}},
        {"HISTORY", {3, 3}},
        {"LATEST", {2, 2}},
        {"RESET", {2, std::numeric_limits<std::size_t>::max()}}};
    const auto known = k_arity.find(sub);
    if (known == k_arity.end()) {
        return w.error("ERR unknown subcommand '" + a[1].substr(0, 128) + "'. Try LATENCY HELP.");
    }
    if (a.size() < known->second.first || a.size() > known->second.second) {
        return wrong_arity();
    }
    if (auto e = authorize(s, "LATENCY|" + sub, {})) {
        return *e;
    }
    const auto now = std::chrono::duration_cast<std::chrono::seconds>(
                         std::chrono::system_clock::now().time_since_epoch())
                         .count();
    if (sub == "HELP") {
        static constexpr const char* k_histogram_help =
            "    Return a cumulative distribution of latencies in the format of a histogram for "
            "the specified command names.";
        std::vector<std::string> lines;
        for (const auto* l :
             {"LATENCY <subcommand> [<arg> [value] [opt] ...]. Subcommands are:", "DOCTOR",
              "    Return a human readable latency analysis report.", "GRAPH <event>",
              "    Return an ASCII latency graph for the <event> class.", "HISTORY <event>",
              "    Return time-latency samples for the <event> class.", "LATEST",
              "    Return the latest latency samples for all events.", "RESET [<event> ...]",
              "    Reset latency data of one or more <event> classes.",
              "    (default: reset all data for all event classes)", "HISTOGRAM [COMMAND ...]",
              k_histogram_help, "    If no commands are specified then all histograms are replied.",
              "HELP", "    Print this help."}) {
            lines.push_back(w.simple_string(l));
        }
        return w.array(lines);
    }
    if (sub == "RESET") {
        return w.integer(_latency.reset(std::vector<std::string>(a.begin() + 2, a.end())));
    }
    if (sub == "HISTOGRAM") {
        const auto one = [&](const redis_command_info& c) {
            const auto [calls, buckets] =
                _command_tallies[static_cast<std::size_t>(&c - k_redis_commands.data())]
                    ._histogram.cumulative();
            std::vector<std::pair<std::string, std::string>> h;
            for (const auto& [bound, count] : buckets) {
                h.emplace_back(w.integer(static_cast<std::int64_t>(bound)),
                               w.integer(static_cast<std::int64_t>(count)));
            }
            return std::pair{calls,
                             w.map({{"calls", w.integer(static_cast<std::int64_t>(calls))},
                                    {"histogram_usec", redis_gateway_detail::raw_map(w, h)}})};
        };
        std::vector<std::pair<std::string, std::string>> out;
        const auto add = [&](const redis_command_info& c) {
            auto [calls, body] = one(c);
            if (calls == 0) {
                return;
            }
            std::string name(c.name);
            for (auto& ch : name) {
                ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
            }
            out.emplace_back(std::move(name), std::move(body));
        };
        if (a.size() == 2) {
            for (const auto& c : k_redis_commands) {
                if (serves(&c)) {
                    add(c);
                }
            }
        } else {
            std::set<const redis_command_info*> seen;
            for (std::size_t j = 2; j < a.size(); ++j) {
                const auto* c = find_redis_command(resp_to_upper(a[j]));
                if (c != nullptr && serves(c) && seen.insert(c).second) {
                    add(*c);
                }
            }
        }
        return w.map(out);
    }
    const auto events = _latency.snapshot();
    if (sub == "LATEST") {
        std::vector<std::string> rows;
        for (const auto& [event, ts] : events) {
            const auto& last = ts.latest();
            rows.push_back(w.array({w.bulk(event), w.integer(last._time), w.integer(last._latency),
                                    w.integer(ts._max)}));
        }
        return w.array(rows);
    }
    if (sub == "HISTORY") {
        std::vector<std::string> rows;
        if (auto it = events.find(a[2]); it != events.end()) {
            for (const auto& sample : it->second.in_order()) {
                rows.push_back(w.array({w.integer(sample._time), w.integer(sample._latency)}));
            }
        }
        return w.array(rows);
    }
    if (sub == "GRAPH") {
        auto it = events.find(a[2]);
        if (it == events.end()) {
            return w.error("ERR No samples available for event '" + a[2] + "'");
        }
        return w.verbatim(redis_latency::graph(it->first, it->second, now));
    }
    // DOCTOR
    return w.verbatim(redis_latency::doctor(events, _live._latency_monitor_threshold_ms.load(),
                                            _live._slowlog_slower_than_us.load(),
                                            _live._slowlog_max_len.load(), now));
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::latencystats_text() const -> std::string {
    // Redis's latency_percentiles_usec: p50, p99 and p99.9 of each command
    // with calls, each the bound of the bucket that reaches it.
    std::ostringstream out;
    for (std::size_t i = 0; i < k_redis_commands.size(); ++i) {
        const auto [calls, buckets] = _command_tallies[i]._histogram.cumulative();
        if (calls == 0) {
            continue;
        }
        const auto at = [&](double p) {
            const auto want =
                static_cast<std::uint64_t>(std::ceil(p / 100.0 * static_cast<double>(calls)));
            for (const auto& [bound, count] : buckets) {
                if (count >= want) {
                    return bound;
                }
            }
            return buckets.back().first;
        };
        std::string name(k_redis_commands[i].name);
        for (auto& ch : name) {
            ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
        }
        out << "latency_percentiles_usec_" << name << ":p50=" << at(50) << ".000,p99=" << at(99)
            << ".000,p99.9=" << at(99.9) << ".000\r\n";
    }
    return out.str();
}

// ── commandstats, errorstats and the slow log (task 13, Requirement 22) ─────

namespace redis_gateway_detail {
/// The first word of an error reply (`ERR`, `WRONGTYPE`, ...), or nothing
/// when `reply` is not an error.
inline auto error_code(const std::string& reply) -> std::optional<std::string> {
    if (reply.empty() || reply[0] != '-') {
        return std::nullopt;
    }
    const auto end = reply.find_first_of(" \r", 1);
    return reply.substr(1, (end == std::string::npos ? reply.size() : end) - 1);
}

/// Whether an error refused the command before it ran (Redis's
/// `rejected_calls`) rather than during it (`failed_calls`).
inline auto is_rejection(const std::string& reply) -> bool {
    return reply.starts_with("-NOAUTH") || reply.starts_with("-NOPERM") ||
           reply.starts_with("-ERR wrong number of arguments") ||
           reply.starts_with("-ERR unknown command") || reply.starts_with("-EXECABORT");
}

/// Whether `name` (any case) is a command whose second argument names a
/// subcommand.
inline auto container_command(std::string_view name) -> bool {
    static constexpr std::string_view containers[] = {
        "ACL",    "CLIENT", "CLUSTER", "COMMAND", "CONFIG", "DEBUG",   "FUNCTION", "LATENCY",
        "MEMORY", "MODULE", "OBJECT",  "PUBSUB",  "SCRIPT", "SLOWLOG", "XGROUP",   "XINFO"};
    for (const auto c : containers) {
        if (c.size() == name.size() &&
            std::equal(c.begin(), c.end(), name.begin(), [](char a, char b) {
                return a == static_cast<char>(std::toupper(static_cast<unsigned char>(b)));
            })) {
            return true;
        }
    }
    return false;
}

/// A slow-log argument list: the command name and its keys as sent, every
/// other argument (values, options, credentials) replaced, at most 32
/// arguments of at most 128 bytes, as Redis truncates them.
inline auto slowlog_args(const redis_command_info* info, const std::vector<std::string>& argv)
    -> std::vector<std::string> {
    std::vector<std::string> out;
    const auto n = static_cast<std::ptrdiff_t>(argv.size());
    std::vector<bool> is_key(argv.size(), false);
    if (info != nullptr && info->first_key > 0) {
        const auto first = static_cast<std::ptrdiff_t>(static_cast<unsigned char>(info->first_key));
        const std::ptrdiff_t last = info->last_key < 0 ? n + info->last_key : info->last_key;
        const std::ptrdiff_t step = std::max<std::ptrdiff_t>(info->step, 1);
        for (std::ptrdiff_t i = first; i <= last && i < n; i += step) {
            is_key[static_cast<std::size_t>(i)] = true;
        }
    }
    for (std::size_t i = 0; i < argv.size(); ++i) {
        if (out.size() == 31 && argv.size() > 32) {
            out.push_back("... (" + std::to_string(argv.size() - 31) + " more arguments)");
            break;
        }
        // A container command's subcommand (SLOWLOG RESET, CONFIG SET) is a
        // name, not a value, and Redis's clients look for it.
        if (i == 0 || is_key[i] || (i == 1 && container_command(argv[0]))) {
            const auto& a = argv[i];
            out.push_back(a.size() > 128 ? a.substr(0, 128) + "... (" +
                                               std::to_string(a.size() - 128) + " more bytes)"
                                         : a);
        } else {
            out.emplace_back("(redacted)");
        }
    }
    return out;
}
}  // namespace redis_gateway_detail

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::record_command(
    const session& s, std::string_view upper, const resp_command& cmd, const std::string& reply,
    std::chrono::steady_clock::duration elapsed) -> void {
    const auto usec = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(elapsed).count());
    const auto* info = find_redis_command(upper);
    const auto code = redis_gateway_detail::error_code(reply);
    if (info != nullptr) {
        auto& t = _command_tallies[static_cast<std::size_t>(info - k_redis_commands.data())];
        if (code && redis_gateway_detail::is_rejection(reply)) {
            t._rejected.fetch_add(1, std::memory_order_relaxed);
        } else {
            t._calls.fetch_add(1, std::memory_order_relaxed);
            t._usec.fetch_add(usec, std::memory_order_relaxed);
            t._histogram.add(usec);
            if (code) {
                t._failed.fetch_add(1, std::memory_order_relaxed);
            }
        }
    }
    if (code) {
        std::lock_guard lock(_errorstats_mutex);
        // Bounded as Redis bounds it: past 128 codes only known ones count.
        if (auto it = _errorstats.find(*code); it != _errorstats.end()) {
            ++it->second;
        } else if (_errorstats.size() < 128) {
            _errorstats.emplace(*code, 1);
        }
    }
    if (const auto limit = _live._latency_monitor_threshold_ms.load();
        limit != 0 && usec / 1000 >= limit) {
        // latencyAddSampleIfNeeded: `fast-command` for commands flagged
        // fast, `command` for the rest (and for commands not in the
        // registry, which Redis would not run at all).
        const bool fast = info != nullptr && (info->flags & redis_command_flag::fast) != 0;
        _latency.add(fast ? "fast-command" : "command",
                     std::chrono::duration_cast<std::chrono::seconds>(
                         std::chrono::system_clock::now().time_since_epoch())
                         .count(),
                     static_cast<std::uint32_t>(std::min<std::uint64_t>(usec / 1000, 0xFFFFFFFFU)));
    }
    const auto threshold = _live._slowlog_slower_than_us.load();
    const auto max_len = _live._slowlog_max_len.load();
    if (threshold < 0 || usec < static_cast<std::uint64_t>(threshold) || upper == "AUTH" ||
        upper == "HELLO" || max_len == 0 ||
        (info != nullptr && (info->flags & redis_command_flag::skip_slowlog) != 0)) {
        return;
    }
    slowlog_entry e;
    e._usec = usec;
    e._unix_seconds = std::chrono::duration_cast<std::chrono::seconds>(
                          std::chrono::system_clock::now().time_since_epoch())
                          .count();
    e._args = redis_gateway_detail::slowlog_args(info, cmd._argv);
    e._client = s._source;
    e._name = s._client_name;
    std::lock_guard lock(_slowlog_mutex);
    e._id = _slowlog_next_id++;
    _slowlog.push_front(std::move(e));
    while (_slowlog.size() > max_len) {
        _slowlog.pop_back();
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::commandstats_text() const -> std::string {
    std::ostringstream out;
    for (std::size_t i = 0; i < k_redis_commands.size(); ++i) {
        const auto& t = _command_tallies[i];
        const auto calls = t._calls.load(std::memory_order_relaxed);
        const auto rejected = t._rejected.load(std::memory_order_relaxed);
        if (calls == 0 && rejected == 0) {
            continue;
        }
        std::string name(k_redis_commands[i].name);
        for (auto& c : name) {
            c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        }
        const auto usec = t._usec.load(std::memory_order_relaxed);
        char per_call[32];
        std::snprintf(per_call, sizeof(per_call), "%.2f",
                      calls == 0 ? 0.0 : static_cast<double>(usec) / static_cast<double>(calls));
        out << "cmdstat_" << name << ":calls=" << calls << ",usec=" << usec
            << ",usec_per_call=" << per_call << ",rejected_calls=" << rejected
            << ",failed_calls=" << t._failed.load(std::memory_order_relaxed) << "\r\n";
    }
    return out.str();
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::errorstats_text() const -> std::string {
    std::ostringstream out;
    std::lock_guard lock(_errorstats_mutex);
    for (const auto& [code, count] : _errorstats) {
        out << "errorstat_" << code << ":count=" << count << "\r\n";
    }
    return out.str();
}

/// `SLOWLOG GET [n] | LEN | RESET | HELP`, as Redis answers it: each entry
/// is `[id, unix time, microseconds, [arguments], client address, client
/// name]`, newest first, with values never shown.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_slowlog(session& s, const resp_command& cmd)
    -> std::string {
    const auto sub = resp_to_upper(cmd._argv[1]);
    if (sub == "LEN" && cmd._argv.size() == 2) {
        std::lock_guard lock(_slowlog_mutex);
        return s._writer.integer(static_cast<std::int64_t>(_slowlog.size()));
    }
    if (sub == "RESET" && cmd._argv.size() == 2) {
        {
            std::lock_guard lock(_slowlog_mutex);
            _slowlog.clear();
        }
        audit(s, "SLOWLOG", "reset");
        return s._writer.simple_string("OK");
    }
    if (sub == "GET") {
        std::size_t count = 10;
        if (cmd._argv.size() == 3) {
            const auto n = redis_string_detail::parse_int64(cmd._argv[2]);
            if (!n || *n < -1) {
                return s._writer.error("ERR count should be greater than or equal to -1");
            }
            count =
                *n == -1 ? std::numeric_limits<std::size_t>::max() : static_cast<std::size_t>(*n);
        }
        std::vector<std::string> entries;
        std::lock_guard lock(_slowlog_mutex);
        for (const auto& e : _slowlog) {
            if (entries.size() >= count) {
                break;
            }
            std::vector<std::string> args;
            args.reserve(e._args.size());
            for (const auto& a : e._args) {
                args.push_back(s._writer.bulk(a));
            }
            entries.push_back(s._writer.array(
                {s._writer.integer(static_cast<std::int64_t>(e._id)),
                 s._writer.integer(e._unix_seconds),
                 s._writer.integer(static_cast<std::int64_t>(e._usec)), s._writer.array(args),
                 s._writer.bulk(e._client), s._writer.bulk(e._name)}));
        }
        return s._writer.array(entries);
    }
    if (sub == "HELP" && cmd._argv.size() == 2) {
        std::vector<std::string> lines;
        for (const auto* l :
             {"SLOWLOG <subcommand> [<arg> [value] [opt] ...]. Subcommands are:", "GET [<count>]",
              "    Return top <count> entries from the slowlog (default: 10, -1 mean all).", "LEN",
              "    Return the length of the slowlog.", "RESET", "    Reset the slowlog.", "HELP",
              "    Print this help."}) {
            lines.push_back(s._writer.simple_string(l));
        }
        return s._writer.array(lines);
    }
    return s._writer.error("ERR unknown subcommand or wrong number of arguments for '" +
                           cmd._argv[1] + "'. Try SLOWLOG HELP.");
}

// ── blocking list commands (redis-general-data-types task 24) ──────────────

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_blocking(session& s, redis_command_id id,
                                                             const resp_command& cmd)
    -> std::string {
    if (!_config._blocking) {
        // CONFIG_REDIS_GATEWAY_BLOCKING=n: as any command this build lacks.
        std::string args;
        for (std::size_t i = 1; i < cmd._argv.size(); ++i) {
            args += "'" + cmd._argv[i].substr(0, 32) + "' ";
        }
        return s._writer.error("ERR unknown command '" + cmd._argv[0] +
                               "', with args beginning with: " + args);
    }
    auto parsed = redis_blocking::parse(id, cmd._argv);
    if (const auto* e = std::get_if<std::string>(&parsed)) {
        return s._writer.error(*e);
    }
    auto& r = std::get<redis_blocking::request>(parsed);
    const auto upper = resp_to_upper(cmd._argv[0]);
    {
        std::vector<std::string_view> keys(r._keys.begin(), r._keys.end());
        if (auto e = authorize(s, upper, keys, redis_key_access::read | redis_key_access::write)) {
            return *e;
        }
    }
    auto [result, reply] = block_attempt(s, r, false);
    using redis_blocking::attempt_result;
    if (result == attempt_result::served || result == attempt_result::final_error) {
        return reply;
    }
    if (s._txn_view != nullptr) {
        // Inside MULTI a blocking command never blocks (Requirement 27.5).
        if (result == attempt_result::transient) {
            return reply;
        }
        return r._null_array ? s._writer.null_array() : s._writer.null();
    }
    if (!s._can_block) {
        // A KYTHIRA.CALL: the gateway that owns the connection parks it
        // and calls with the non-blocking forms (task 24b); only a gateway
        // from before that sends the blocking command itself.
        return s._writer.error(
            "ERR blocking commands are parked at the client's gateway, which "
            "must be upgraded to send them");
    }
    auto client = std::make_shared<blocked_client>();
    client->_session = &s;
    client->_request = std::move(r);
    s._block = std::move(client);
    return {};
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::block_attempt(session& s,
                                                           const redis_blocking::request& r,
                                                           bool probe)
    -> std::pair<redis_blocking::attempt_result, std::string> {
    using redis_blocking::attempt_result;
    // One command, here or at the connection's front end (task 24b).
    const auto run = [&](const std::vector<std::string>& argv) -> std::string {
        if (_block_call) {
            return _block_call(s, argv);
        }
        const auto* info = find_redis_command(argv[0]);
        if (info == nullptr) {
            return s._writer.error("ERR internal error");
        }
        resp_command c;
        c._argv = argv;
        if (info->group == "sortedset") {
            return handle_zset(s, *info, c);
        }
        if (info->id == static_cast<std::uint16_t>(redis_command_id::xreadgroup)) {
            return handle_stream_group(s, *info, c);
        }
        if (info->group == "stream") {
            return handle_xread(s, c);
        }
        return handle_collection(s, *info, c);
    };
    // Whether XREADGROUP's group on `key` has an entry past its
    // last-delivered ID, asked as reads before a retry: an empty
    // XREADGROUP still writes (the consumer's seen time), and that write
    // would wake every other client waiting on the key, which would write
    // in turn. A missing key or group, or any error, retries, so the
    // attempt answers Redis's error.
    const auto group_has_new = [&](const std::string& group, const std::string& key) {
        // Reply trees, whatever protocol the waiting client speaks.
        auto info = stream_read(s, {"XINFO", "GROUPS", key});
        auto* groups = std::get_if<redis_reply>(&info);
        if (groups == nullptr || groups->_kind != redis_reply_kind::array) {
            return true;
        }
        std::optional<redis_stream_id> delivered;
        for (const auto& g : groups->_elements) {
            for (std::size_t k = 0; k + 1 < g._elements.size(); k += 2) {
                if (g._elements[k]._text == "name" && g._elements[k + 1]._text == group) {
                    for (std::size_t j = 0; j + 1 < g._elements.size(); j += 2) {
                        if (g._elements[j]._text == "last-delivered-id") {
                            delivered =
                                redis_stream_detail::parse_id(g._elements[j + 1]._text, 0, true);
                        }
                    }
                }
            }
        }
        if (!delivered) {
            return true;
        }
        auto tail = stream_read(s, {"XREVRANGE", key, "+", "-", "COUNT", "1"});
        auto* last = std::get_if<redis_reply>(&tail);
        if (last == nullptr || last->_kind != redis_reply_kind::array) {
            return true;
        }
        if (last->_elements.empty() || last->_elements[0]._elements.empty()) {
            return false;
        }
        const auto top =
            redis_stream_detail::parse_id(last->_elements[0]._elements[0]._text, 0, true);
        return !top || *delivered < *top;
    };
    std::optional<std::string> transient;
    for (const auto& argv : r._attempts) {
        // A pop is a log entry even when the list is empty; a length is a
        // read. After the first try (whose pop reports every argument and
        // CROSSSLOT error), pop only when some key may hold an element; an
        // error such as WRONGTYPE is the pop's to report.
        std::vector<std::string> lists;
        if (probe && argv[0] == "XREADGROUP") {
            // GROUP g c ... STREAMS keys... ids...
            if (std::ranges::none_of(
                    r._keys, [&](const std::string& k) { return group_has_new(argv[2], k); })) {
                continue;
            }
        } else if (!probe || argv[0] == "XREAD") {
            // An XREAD attempt is only reads.
        } else if (argv[0] == "LMPOP" || argv[0] == "ZMPOP") {
            lists = r._keys;
        } else if (argv.size() > 1) {
            lists.push_back(argv[1]);
        }
        if (!lists.empty() && std::ranges::all_of(lists, [&](const std::string& k) {
                return run({r._length, k}) == ":0\r\n";
            })) {
            continue;
        }
        auto reply = run(argv);
        switch (redis_blocking::classify(reply)) {
            case attempt_result::empty:
                continue;
            case attempt_result::transient:
                if (!transient) {
                    transient = std::move(reply);
                }
                continue;
            case attempt_result::final_error:
                return {attempt_result::final_error, std::move(reply)};
            case attempt_result::served:
                if (r._splice && reply.starts_with("*2\r\n")) {
                    // [member, score] becomes [key, member, score].
                    reply = "*3\r\n" + s._writer.bulk(argv[1]) + reply.substr(4);
                } else if (r._wrap_key) {
                    reply = "*2\r\n" + s._writer.bulk(argv[1]) + reply;
                }
                return {attempt_result::served, std::move(reply)};
        }
    }
    if (transient) {
        return {attempt_result::transient, std::move(*transient)};
    }
    return {attempt_result::empty, {}};
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::park(std::shared_ptr<blocked_client> client) -> void {
    const auto now = redis_blocking::clock::now();
    std::optional<redis_blocking::clock::time_point> deadline;
    if (client->_request._timeout.count() > 0) {
        deadline = now + client->_request._timeout;
    }
    std::unique_lock lock(_block_mu);
    if (_block_stop || !_block_thread.joinable()) {
        lock.unlock();
        // Stopping: answer as a timeout would, so the connection moves on.
        auto resume = std::move(client->_resume);
        auto& w = client->_session->_writer;
        resume(client->_request._null_array ? w.null_array() : w.null());
        return;
    }
    const auto keys = client->_request._keys;
    const auto id = _waiters.add(keys, deadline, std::move(client));
    // Once its watches are up, try once more: a push between the first try
    // and the watch's registration would otherwise wake nobody.
    _block_retry[id] = now;
    ++_stats._blocked_clients;
    ++_stats._blocked_total;
    _block_cv.notify_all();
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_block_data(session& s, const resp_command& cmd)
    -> std::string {
    const auto sub = resp_to_upper(cmd._argv[1]);
    if (sub == "WOKEN") {
        ++_stats._block_wakes_received;
        std::lock_guard lock(_block_mu);
        for (std::size_t i = 2; i < cmd._argv.size(); ++i) {
            _woken_keys.push_back(cmd._argv[i]);
        }
        _block_cv.notify_all();
        return s._writer.simple_string("OK");
    }
    // WATCH <key> <lease-ms> <endpoint>
    if (cmd._argv.size() != 5) {
        return s._writer.error("ERR wrong number of arguments for 'kythira.data watch'");
    }
    std::uint64_t lease_ms = 0;
    const auto& l = cmd._argv[3];
    if (std::from_chars(l.data(), l.data() + l.size(), lease_ms).ec != std::errc{} ||
        lease_ms == 0 || lease_ms > 3600000) {
        return s._writer.error("ERR malformed lease for 'kythira.data watch'");
    }
    const auto& key = cmd._argv[2];
    redis_data_status status{};
    std::optional<node_id_type> leader;
    auto* node = data().local().replica_for(key, status, leader);
    if (node == nullptr || !node->is_leader()) {
        return s._writer.error("ERR not the leader of the key's group, retry");
    }
    std::lock_guard lock(_block_mu);
    _watches.watch(key, cmd._argv[4],
                   redis_blocking::clock::now() + std::chrono::milliseconds{lease_ms});
    _watched_keys = _watches.size();
    return s._writer.simple_string("OK");
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::note_written(const std::vector<std::string>& keys,
                                                          std::uint64_t origin) -> void {
    if (_track_registrations.load(std::memory_order_relaxed) != 0) {
        note_tracked(&keys, origin);
    }
    if (_live._maxmemory.load(std::memory_order_relaxed) != 0) {
        // A write is an access for the memory policies, as Redis's
        // lookupKeyWrite counts it, and makes a new key a candidate.
        for (const auto& k : keys) {
            if (const auto group = data().group_of(k)) {
                touch_lru(*group, k);
            }
        }
    }
    if (_watched_keys.load(std::memory_order_relaxed) == 0) {
        return;
    }
    std::lock_guard lock(_block_mu);
    auto woken = _watches.woken(keys, redis_blocking::clock::now());
    _watched_keys = _watches.size();
    if (woken.empty()) {
        return;
    }
    for (auto& [endpoint, ks] : woken) {
        _wakes_to_send.emplace_back(endpoint, std::move(ks));
    }
    _block_cv.notify_all();
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::note_written_entry(const std::vector<std::byte>& entry)
    -> void {
    if (_watched_keys.load(std::memory_order_relaxed) == 0 &&
        _track_registrations.load(std::memory_order_relaxed) == 0 &&
        _live._maxmemory.load(std::memory_order_relaxed) == 0) {
        return;
    }
    if (is_redis_fenced_record(entry)) {
        // Inbound replication's fence names the keys of the record inside.
        try {
            const auto inner = redis_unfenced(entry);
            note_written_entry(std::vector<std::byte>(inner.begin(), inner.end()));
        } catch (const std::exception&) {
        }
        return;
    }
    std::vector<std::string> keys;
    try {
        if (peek_redis_kv_opcode(entry) == redis_kv_opcode::exec) {
            const auto record = decode_redis_kv_v3_command(entry);
            if (const auto* exec = std::get_if<redis_kv_exec_command>(&record)) {
                keys =
                    redis_exec_keys(static_cast<redis_command_id>(exec->_command_id), exec->_args);
            }
        }
        if (keys.empty()) {
            keys.push_back(redis_kv_command_key(entry));
        }
    } catch (const std::exception&) {
        return;  // not an entry naming keys
    }
    note_written(keys);
}

// ---- client-side caching, a leader's half (task 46) ----------------------------

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::track_register(const std::string& endpoint,
                                                            std::span<const std::string> keys,
                                                            std::chrono::milliseconds lease)
    -> std::vector<std::optional<std::pair<group_id_type, std::uint64_t>>> {
    std::vector<std::optional<std::pair<group_id_type, std::uint64_t>>> out;
    out.reserve(keys.size());
    const auto until = redis_tracking::clock::now() + lease;
    for (const auto& key : keys) {
        redis_data_status status{};
        std::optional<node_id_type> hint;
        auto* node = data().local().replica_for(key, status, hint);
        const auto group = data().local().group_of(key);
        if (node == nullptr || !node->is_leader() || !group) {
            out.emplace_back();
            continue;
        }
        const auto term = static_cast<std::uint64_t>(node->get_current_term());
        {
            std::lock_guard lock(_track_mu);
            _track_leader.track(endpoint, *group, term, std::span<const std::string>(&key, 1),
                                until);
            _track_registrations = _track_leader.size();
        }
        out.emplace_back(std::pair{*group, term});
    }
    return out;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::track_renew(
    const std::string& endpoint, const std::vector<std::pair<group_id_type, std::uint64_t>>& groups,
    std::chrono::milliseconds lease) -> std::vector<group_id_type> {
    const auto now = redis_tracking::clock::now();
    std::vector<group_id_type> lost;
    std::lock_guard lock(_track_mu);
    const bool live = _track_leader.renew(endpoint, now + lease, now);
    for (const auto& [group, term] : groups) {
        auto* node = data().local_replica(group);
        const auto held = live ? _track_leader.term_of(endpoint, group, now) : std::nullopt;
        if (node == nullptr || !node->is_leader() ||
            static_cast<std::uint64_t>(node->get_current_term()) != term || held != term) {
            lost.push_back(group);
        }
    }
    _track_registrations = _track_leader.size();
    return lost;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::track_prefixes(const std::string& endpoint,
                                                            std::set<std::string> prefixes,
                                                            std::chrono::milliseconds lease)
    -> void {
    std::lock_guard lock(_track_mu);
    _track_leader.track_prefixes(endpoint, std::move(prefixes),
                                 redis_tracking::clock::now() + lease);
    _track_registrations = _track_leader.size();
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_track_data(session& s, const resp_command& cmd)
    -> std::string {
    const auto sub = resp_to_upper(cmd._argv[1]);
    if (cmd._argv.size() < 4) {
        return s._writer.error("ERR wrong number of arguments for 'kythira.data track'");
    }
    std::uint64_t lease_ms = 0;
    const auto& l = cmd._argv[2];
    if (std::from_chars(l.data(), l.data() + l.size(), lease_ms).ec != std::errc{} ||
        lease_ms == 0 || lease_ms > 3600000) {
        return s._writer.error("ERR malformed lease for 'kythira.data track'");
    }
    const std::chrono::milliseconds lease{lease_ms};
    const auto& endpoint = cmd._argv[3];
    start_tracking_sender();
    const std::span<const std::string> rest(cmd._argv.begin() + 4, cmd._argv.end());
    if (sub == "TRACKPREFIX") {
        track_prefixes(endpoint, std::set<std::string>(rest.begin(), rest.end()), lease);
        return s._writer.simple_string("OK");
    }
    if (sub == "TRACKRENEW") {
        if (rest.size() % 2 != 0) {
            return s._writer.error("ERR wrong number of arguments for 'kythira.data trackrenew'");
        }
        std::vector<std::pair<group_id_type, std::uint64_t>> groups;
        for (std::size_t i = 0; i < rest.size(); i += 2) {
            std::uint64_t g = 0;
            std::uint64_t t = 0;
            if (std::from_chars(rest[i].data(), rest[i].data() + rest[i].size(), g).ec !=
                    std::errc{} ||
                std::from_chars(rest[i + 1].data(), rest[i + 1].data() + rest[i + 1].size(), t)
                        .ec != std::errc{}) {
                return s._writer.error("ERR malformed group for 'kythira.data trackrenew'");
            }
            groups.emplace_back(static_cast<group_id_type>(g), t);
        }
        std::vector<std::string> out;
        for (const auto& g : track_renew(endpoint, groups, lease)) {
            out.push_back(s._writer.integer(static_cast<std::int64_t>(g)));
        }
        return s._writer.array(out);
    }
    // TRACK: per key, [group, term], or a null where this node does not lead.
    std::vector<std::string> out;
    for (const auto& r : track_register(endpoint, rest, lease)) {
        out.push_back(r ? s._writer.array({s._writer.integer(static_cast<std::int64_t>(r->first)),
                                           s._writer.integer(static_cast<std::int64_t>(r->second))})
                        : s._writer.null_array());
    }
    return s._writer.array(out);
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::note_tracked(const std::vector<std::string>* keys,
                                                          std::uint64_t origin) -> void {
    const auto now = redis_tracking::clock::now();
    std::vector<track_message> out;
    if (keys == nullptr) {
        std::lock_guard lock(_track_mu);
        for (auto& e : _track_leader.endpoints(now)) {
            out.push_back(track_message{std::move(e), true, {}, origin});
        }
        _track_registrations = _track_leader.size();
    } else {
        std::map<std::optional<group_id_type>, std::vector<std::string>> by_group;
        for (const auto& k : *keys) {
            by_group[data().group_of(k)].push_back(k);
        }
        std::map<std::string, std::vector<std::string>> merged;
        {
            std::lock_guard lock(_track_mu);
            for (const auto& [group, ks] : by_group) {
                for (auto& [endpoint, hit] : _track_leader.modified(group, ks, now)) {
                    auto& m = merged[endpoint];
                    m.insert(m.end(), hit.begin(), hit.end());
                }
            }
            _track_registrations = _track_leader.size();
        }
        for (auto& [endpoint, ks] : merged) {
            out.push_back(track_message{endpoint, false, std::move(ks), origin});
        }
    }
    if (out.empty()) {
        return;
    }
    const auto self = block_endpoint();
    std::vector<track_message> remote;
    for (auto& m : out) {
        if (self && m._endpoint == *self && _track_local) {
            _track_local(m._flush ? nullptr : &m._keys, m._origin);
        } else {
            m._origin = 0;  // a connection id means nothing on another node
            remote.push_back(std::move(m));
        }
    }
    if (remote.empty()) {
        return;
    }
    {
        std::lock_guard lock(_track_mu);
        for (auto& m : remote) {
            _track_outbox.push_back(std::move(m));
        }
        // A gateway that stopped reading loses its oldest invalidations, and
        // flushes on its next renewal when the leader answers without it.
        while (_track_outbox.size() > 100000) {
            _track_outbox.pop_front();
        }
    }
    _track_cv.notify_all();
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::start_tracking_sender() -> void {
    std::lock_guard lock(_track_mu);
    if (_track_thread.joinable() || _track_stop) {
        return;
    }
    _track_thread = std::thread([this] { tracking_sender(); });
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::tracking_sender() -> void {
    std::unique_lock lock(_track_mu);
    while (!_track_stop) {
        _track_cv.wait(lock, [this] { return _track_stop || !_track_outbox.empty(); });
        if (_track_stop) {
            break;
        }
        // One message per gateway per round: its keys, or a flush.
        std::map<std::string, track_message> batch;
        while (!_track_outbox.empty()) {
            auto m = std::move(_track_outbox.front());
            _track_outbox.pop_front();
            auto& b = batch[m._endpoint];
            b._endpoint = m._endpoint;
            b._flush = b._flush || m._flush;
            b._keys.insert(b._keys.end(), m._keys.begin(), m._keys.end());
        }
        lock.unlock();
        for (auto& [endpoint, m] : batch) {
            std::vector<std::string> argv{"KYTHIRA.CLIENTS", "INVALIDATE"};
            if (m._flush) {
                argv.emplace_back("FLUSH");
            } else {
                argv.emplace_back("KEYS");
                std::sort(m._keys.begin(), m._keys.end());
                m._keys.erase(std::unique(m._keys.begin(), m._keys.end()), m._keys.end());
                argv.insert(argv.end(), m._keys.begin(), m._keys.end());
            }
            if (!can_call_peers()) {
                continue;
            }
            const auto r = exchange(argv, endpoint, std::chrono::milliseconds{1000});
            if (r._kind == exchange_result::kind::answered) {
                ++_stats._tracking_invalidations_sent;
            }
        }
        lock.lock();
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::stop_tracking_sender() -> void {
    {
        std::lock_guard lock(_track_mu);
        _track_stop = true;
    }
    _track_cv.notify_all();
    if (_track_thread.joinable()) {
        _track_thread.join();
    }
    std::lock_guard lock(_track_mu);
    _track_outbox.clear();
    _track_leader.clear();
    _track_registrations = 0;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::block_endpoint() -> std::optional<std::string> {
    if (_resolver) {
        if (auto e = _resolver(data().self())) {
            return e;
        }
    }
    if (!_config._advertise_address.empty()) {
        return _config._advertise_address;
    }
    if (auto a = data().address_of(data().self())) {
        return a;
    }
    if (_self_address) {
        return _self_address();
    }
    return std::nullopt;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::start_blocking() -> void {
    if (!_config._blocking) {
        return;
    }
    std::lock_guard lock(_block_mu);
    if (_block_thread.joinable()) {
        return;
    }
    _block_stop = false;
    _block_thread = std::thread([this] { blocking_loop(); });
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::stop_blocking() -> void {
    {
        std::lock_guard lock(_block_mu);
        _block_stop = true;
    }
    _block_cv.notify_all();
    if (_block_thread.joinable()) {
        _block_thread.join();
    }
    std::lock_guard lock(_block_mu);
    // The connections are closing: drop each client, and the reference its
    // resume function holds to its connection.
    for (auto id : _waiters.ids()) {
        if (auto c = _waiters.remove(id)) {
            (*c)->_resume = nullptr;
            --_stats._blocked_clients;
        }
    }
    _block_retry.clear();
    _watch_regs.clear();
    _watch_failed.clear();
    _woken_keys.clear();
    _wakes_to_send.clear();
    _watches.clear();
    _watched_keys = 0;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::send_watch(const std::string& key,
                                                        const node_id_type& leader) -> bool {
    const auto endpoint = block_endpoint();
    if (!endpoint) {
        return false;
    }
    const auto lease = _config._block_watch_lease;
    if (leader == data().self() && !data().remote_for(key)) {
        redis_data_status status{};
        std::optional<node_id_type> hint;
        auto* node = data().local().replica_for(key, status, hint);
        if (node == nullptr || !node->is_leader()) {
            return false;
        }
        std::lock_guard lock(_block_mu);
        _watches.watch(key, *endpoint, redis_blocking::clock::now() + lease);
        _watched_keys = _watches.size();
        return true;
    }
    if (!can_call_peers()) {
        return false;
    }
    const auto to = forward_endpoint(leader);
    if (!to) {
        return false;
    }
    auto r = exchange({"KYTHIRA.DATA", "WATCH", key, std::to_string(lease.count()), *endpoint}, *to,
                      std::chrono::milliseconds{1000});
    return r._kind == exchange_result::kind::answered && r._reply.rfind("+OK", 0) == 0;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::serve_blocked(std::uint64_t id)
    -> std::optional<bool> {
    std::shared_ptr<blocked_client> c;
    {
        std::lock_guard lock(_block_mu);
        auto* w = _waiters.find(id);
        if (w == nullptr) {
            return std::nullopt;  // answered already
        }
        c = w->_payload;
        _block_retry.erase(id);
    }
    if (c->_gone.load()) {
        return std::nullopt;
    }
    auto [result, reply] = block_attempt(*c->_session, c->_request, true);
    using redis_blocking::attempt_result;
    if (result == attempt_result::empty) {
        return false;
    }
    if (result == attempt_result::transient) {
        std::lock_guard lock(_block_mu);
        if (_waiters.find(id) != nullptr) {
            _block_retry[id] = redis_blocking::clock::now() + std::chrono::milliseconds{100};
        }
        return false;
    }
    {
        std::lock_guard lock(_block_mu);
        (void)_waiters.remove(id);
    }
    --_stats._blocked_clients;
    auto resume = std::move(c->_resume);
    c->_resume = nullptr;
    if (resume) {
        resume(std::move(reply));
    }
    return true;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::blocking_loop() -> void {
    using namespace std::chrono_literals;
    using redis_blocking::clock;
    const auto renew_every = std::max<clock::duration>(_config._block_watch_lease / 3, 50ms);
    std::unique_lock lock(_block_mu);
    while (!_block_stop) {
        _block_cv.wait_for(lock, _waiters.empty() ? 200ms : 20ms, [this] {
            return _block_stop || !_wakes_to_send.empty() || !_woken_keys.empty();
        });
        if (_block_stop) {
            break;
        }
        const auto now = clock::now();
        auto sends = std::exchange(_wakes_to_send, {});
        auto woken = std::exchange(_woken_keys, {});
        // Clients whose connection closed, and those whose time is up.
        std::vector<std::shared_ptr<blocked_client>> gone;
        std::vector<std::shared_ptr<blocked_client>> timed_out;
        for (auto id : _waiters.ids()) {
            if (_waiters.find(id)->_payload->_gone.load()) {
                gone.push_back(*_waiters.remove(id));
                _block_retry.erase(id);
            }
        }
        for (auto id : _waiters.expired(now)) {
            timed_out.push_back(*_waiters.remove(id));
            _block_retry.erase(id);
        }
        // The watches to (re)register: a key nobody had registered, whose
        // group has a new leader, or whose renewal is due. The leader is
        // read outside the lock.
        // A gateway without a front end watches nothing (task 24b).
        const auto keys = _block_call ? std::vector<std::string>{} : _waiters.keys();
        std::erase_if(_watch_regs, [&](const auto& r) {
            return !std::binary_search(keys.begin(), keys.end(), r.first);
        });
        std::erase_if(_watch_failed, [&](const auto& r) {
            return !std::binary_search(keys.begin(), keys.end(), r.first);
        });
        const auto regs = _watch_regs;
        const auto failed = _watch_failed;
        lock.unlock();

        const auto self_endpoint = block_endpoint();
        std::vector<std::string> self_woken;
        for (auto& [endpoint, ks] : sends) {
            if (self_endpoint && endpoint == *self_endpoint) {
                self_woken.insert(self_woken.end(), ks.begin(), ks.end());
                continue;
            }
            if (!can_call_peers()) {
                continue;
            }
            std::vector<std::string> argv{"KYTHIRA.DATA", "WOKEN"};
            argv.insert(argv.end(), ks.begin(), ks.end());
            (void)exchange(argv, endpoint, std::chrono::milliseconds{500});
            ++_stats._block_wakes_sent;
        }
        for (auto& c : gone) {
            c->_resume = nullptr;
            --_stats._blocked_clients;
        }
        for (auto& c : timed_out) {
            auto& w = c->_session->_writer;
            auto reply = c->_request._null_array ? w.null_array() : w.null();
            auto resume = std::move(c->_resume);
            c->_resume = nullptr;
            --_stats._blocked_clients;
            ++_stats._block_timeouts;
            if (resume) {
                resume(std::move(reply));
            }
        }
        std::vector<std::pair<std::string, watch_registration>> registered;
        std::vector<std::string> unregistered;
        for (const auto& key : keys) {
            const auto leader = data().leader_of(key);
            if (!leader) {
                unregistered.push_back(key);
                continue;
            }
            auto it = regs.find(key);
            const bool moved = it == regs.end() || it->second._leader != *leader;
            const bool due = it != regs.end() && now - it->second._renewed >= renew_every;
            if (!moved && !due) {
                continue;
            }
            if (auto f = failed.find(key); f != failed.end() && now - f->second < 200ms) {
                continue;
            }
            if (send_watch(key, *leader)) {
                registered.emplace_back(key, watch_registration{*leader, now});
            } else {
                unregistered.push_back(key);
            }
        }

        lock.lock();
        for (auto& [key, reg] : registered) {
            _watch_regs[key] = reg;
            _watch_failed.erase(key);
            // A new leader's table was empty until now: a push in that gap
            // woke nobody, so every client on the key tries again.
            for (auto id : _waiters.on_key(key)) {
                _block_retry.try_emplace(id, now);
            }
        }
        for (auto& key : unregistered) {
            _watch_regs.erase(key);
            _watch_failed[key] = now;
        }
        // Clients nothing will wake: those of a gateway without a front
        // end, and those on a key whose watch is not registered. Tried
        // every poll interval.
        if (now - _block_polled >= _config._block_poll_interval) {
            _block_polled = now;
            if (_block_call) {
                for (auto id : _waiters.ids()) {
                    _block_retry.try_emplace(id, now);
                }
            } else {
                for (const auto& key : keys) {
                    if (!_watch_regs.contains(key)) {
                        for (auto id : _waiters.on_key(key)) {
                            _block_retry.try_emplace(id, now);
                        }
                    }
                }
            }
        }
        woken.insert(woken.end(), self_woken.begin(), self_woken.end());
        // Woken keys first, each key's clients oldest first; a pop that
        // finds the list empty ends that key's turn.
        std::vector<std::vector<std::uint64_t>> turns;
        std::set<std::string> seen;
        for (const auto& key : woken) {
            if (seen.insert(key).second) {
                turns.push_back(_waiters.on_key(key));
            }
        }
        std::vector<std::uint64_t> retries;
        for (const auto& [id, at] : _block_retry) {
            if (at <= now) {
                retries.push_back(id);
            }
        }
        lock.unlock();
        for (const auto& turn : turns) {
            for (auto id : turn) {
                // Still waiting (it found nothing): later clients of this
                // turn would find nothing either.
                if (const auto served = serve_blocked(id); served.has_value() && !*served) {
                    break;
                }
            }
        }
        for (auto id : retries) {
            (void)serve_blocked(id);
        }
        lock.lock();
    }
}

// ── scripts (redis-general-data-types task 26) ──────────────────────────────

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::unknown_command(session& s, const resp_command& cmd)
    -> std::string {
    std::string args;
    for (std::size_t i = 1; i < cmd._argv.size(); ++i) {
        args += "'" + cmd._argv[i].substr(0, 32) + "' ";
    }
    return s._writer.error("ERR unknown command '" + cmd._argv[0] +
                           "', with args beginning with: " + args);
}

namespace redis_gateway_detail {
inline auto lower_text(std::string_view v) -> std::string {
    std::string out(v);
    for (auto& c : out) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return out;
}

/// A seed for `math.random`: any value will do, as long as every replica of
/// a logged script gets the same one, which the record carries.
inline auto script_seed() -> std::uint64_t {
    thread_local std::mt19937_64 engine{std::random_device{}()};
    return engine();
}
}  // namespace redis_gateway_detail

/// `EVAL script numkeys key... arg...` and its forms (Requirement 28.1).
/// The body is cached by SHA-1 for `EVALSHA` (28.6); a `#!lua` line's
/// flags are Redis 7's; the keys need read and write access, or read only
/// for a read-only script.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_eval(session& s, redis_command_id id,
                                                         const resp_command& cmd) -> std::string {
    if constexpr (k_string_only_store || !k_redis_has_scripting) {
        return unknown_command(s, cmd);
    } else {
        if (!_config._scripting) {
            return unknown_command(s, cmd);
        }
        const auto& a = cmd._argv;
        const auto upper = resp_to_upper(a[0]);
        if (a.size() < 3) {
            return s._writer.error("ERR wrong number of arguments for '" +
                                   redis_gateway_detail::lower_text(a[0]) + "' command");
        }
        const bool by_sha = id == redis_command_id::evalsha || id == redis_command_id::evalsha_ro;
        const bool ro_command =
            id == redis_command_id::eval_ro || id == redis_command_id::evalsha_ro;
        std::string body;
        if (by_sha) {
            std::lock_guard lock(_scripts_mu);
            auto it = _scripts.find(redis_gateway_detail::lower_text(a[1]));
            if (it == _scripts.end()) {
                ++_stats._script_cache_misses;
                return s._writer.error(std::string(k_redis_noscript));
            }
            body = it->second;
        } else {
            body = a[1];
        }
        const auto n = redis_string_detail::parse_int64(a[2]);
        if (!n) {
            return s._writer.error("ERR value is not an integer or out of range");
        }
        if (*n < 0) {
            return s._writer.error("ERR Number of keys can't be negative");
        }
        if (static_cast<std::uint64_t>(*n) > a.size() - 3) {
            return s._writer.error("ERR Number of keys can't be greater than number of args");
        }
        auto parsed = parse_redis_script_shebang(body);
        if (const auto* e = std::get_if<std::string>(&parsed)) {
            return s._writer.error(*e);
        }
        const auto& shebang = std::get<redis_script_shebang>(parsed);
        if (shebang._no_cluster) {
            return s._writer.error("ERR Can not run script on cluster, 'no-cluster' flag is set.");
        }
        if (ro_command && shebang._present && !shebang._no_writes) {
            return s._writer.error(
                "ERR Can not execute a script with write flag using *_ro command.");
        }
        if (!by_sha) {
            auto sha = redis_script_sha1(body);
            std::lock_guard lock(_scripts_mu);
            if (_scripts.try_emplace(std::move(sha), body).second) {
                _scripts_bytes += body.size();
            }
        }
        const bool read_only = ro_command || shebang._no_writes;
        const auto split = a.begin() + 3 + static_cast<std::ptrdiff_t>(*n);
        const std::vector<std::string> keys(a.begin() + 3, split);
        const std::vector<std::string> args(split, a.end());
        {
            std::vector<std::string_view> views(keys.begin(), keys.end());
            if (auto e = authorize(s, upper, views,
                                   read_only ? redis_key_access::read
                                             : redis_key_access::read | redis_key_access::write)) {
                return *e;
            }
        }
        return run_script(s, body, shebang, keys, args, read_only, std::nullopt);
    }
}

/// `SCRIPT LOAD|EXISTS|FLUSH|KILL|HELP` on this front end's cache.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_script(session& s, const resp_command& cmd)
    -> std::string {
    if constexpr (k_string_only_store || !k_redis_has_scripting) {
        return unknown_command(s, cmd);
    } else {
        if (!_config._scripting) {
            return unknown_command(s, cmd);
        }
        const auto& a = cmd._argv;
        if (a.size() < 2) {
            return s._writer.error("ERR wrong number of arguments for 'script' command");
        }
        if (auto e = authorize(s, "SCRIPT", {})) {
            return *e;
        }
        const auto sub = resp_to_upper(a[1]);
        const auto wrong = [&] {
            return s._writer.error("ERR unknown subcommand or wrong number of arguments for '" +
                                   redis_gateway_detail::lower_text(a[1]) + "'. Try SCRIPT HELP.");
        };
        if (sub == "LOAD") {
            if (a.size() != 3) {
                return wrong();
            }
            auto parsed = parse_redis_script_shebang(a[2]);
            if (const auto* e = std::get_if<std::string>(&parsed)) {
                return s._writer.error(*e);
            }
            auto sha = redis_script_sha1(a[2]);
            std::lock_guard lock(_scripts_mu);
            if (_scripts.try_emplace(sha, a[2]).second) {
                _scripts_bytes += a[2].size();
            }
            return s._writer.bulk(sha);
        }
        if (sub == "EXISTS") {
            if (a.size() < 3) {
                return wrong();
            }
            std::vector<std::string> out;
            std::lock_guard lock(_scripts_mu);
            for (std::size_t i = 2; i < a.size(); ++i) {
                out.push_back(s._writer.integer(
                    _scripts.contains(redis_gateway_detail::lower_text(a[i])) ? 1 : 0));
            }
            return s._writer.array(out);
        }
        if (sub == "FLUSH") {
            if (a.size() > 3 || (a.size() == 3 && resp_to_upper(a[2]) != "ASYNC" &&
                                 resp_to_upper(a[2]) != "SYNC")) {
                return s._writer.error("ERR SCRIPT FLUSH only support SYNC|ASYNC option");
            }
            std::lock_guard lock(_scripts_mu);
            _scripts.clear();
            _scripts_bytes = 0;
            return s._writer.simple_string("OK");
        }
        if (sub == "KILL") {
            if (a.size() != 2) {
                return wrong();
            }
            // Only scripts running on this front end (read-only, keyless,
            // inside MULTI, cross-shard) can stop: each buffers its writes,
            // so a killed one leaves none and none is UNKILLABLE. A logged
            // script runs inside apply() on every replica and cannot.
            std::lock_guard lock(_scripts_mu);
            if (_running_scripts.empty()) {
                return s._writer.error("NOTBUSY No scripts in execution right now.");
            }
            for (const auto& flag : _running_scripts) {
                flag->store(true, std::memory_order_relaxed);
            }
            return s._writer.simple_string("OK");
        }
        if (sub == "HELP") {
            std::vector<std::string> lines;
            constexpr const char* k_exists_help =
                "    Return information about the existence of the scripts in the script cache.";
            for (const auto* l : {"SCRIPT <subcommand> [<arg> [value] [opt] ...]. Subcommands are:",
                                  "EXISTS <sha1> [<sha1> ...]", k_exists_help, "FLUSH [ASYNC|SYNC]",
                                  "    Flush the Lua scripts cache.", "KILL",
                                  "    Kill the currently executing Lua script.", "LOAD <script>",
                                  "    Load a script into the scripts cache without executing it.",
                                  "HELP", "    Print this help."}) {
                lines.push_back(s._writer.simple_string(l));
            }
            return s._writer.array(lines);
        }
        return s._writer.error("ERR unknown subcommand '" + a[1].substr(0, 128) +
                               "'. Try SCRIPT HELP.");
    }
}

template<typename Host, typename Logger, typename Metrics>
template<typename Store>
auto redis_front_end<Host, Logger, Metrics>::script_attempt(
    session& s, Store& store, const std::string& body, const std::vector<std::string>& keys,
    const std::vector<std::string>& args, bool read_only, const std::string& mutable_bits,
    const std::string& function) -> script_run {
    // The sandbox's types exist only in a build with Lua, so the body is
    // left out by the preprocessor, not by `if constexpr`.
#if defined(KYTHIRA_REDIS_SCRIPTING) && KYTHIRA_REDIS_SCRIPTING
    if constexpr (k_string_only_store) {
        return {s._writer.error(std::string(k_redis_string_only_store_error)), false};
    } else {
        redis_script_env env;
        env._keys = keys;
        env._now_ms = now_ms();
        env._immutable_rule = _config._immutable_values;
        env._mutable_keys = redis_mutable_bitmap(mutable_bits);
        env._max_value_bytes = _config._max_value_bytes;
        env._max_collection_bytes = _config._max_collection_bytes;
        env._max_collection_elements = _config._max_collection_elements;
        env._read_only = read_only;
        lua_sandbox_config config;
        config.mode = lua_script_mode::front_end;
        config.limits.instruction_budget = _config._script_instruction_budget;
        config.limits.memory_cap = static_cast<std::size_t>(_config._script_memory_cap);
        config.limits.wall_time = _config._script_time_limit;
        config.redis_version = _config._redis_compat_version;
        lua_script_call call{body, keys, args, redis_gateway_detail::script_seed()};
        call.function = function;
        // SCRIPT KILL finds the run by its flag while it runs. Every
        // front-end run buffers its writes, so a killed one leaves none.
        auto kill = std::make_shared<std::atomic<bool>>(false);
        {
            std::lock_guard lock(_scripts_mu);
            _running_scripts.push_back(kill);
        }
        const auto unregister = [&] {
            std::lock_guard lock(_scripts_mu);
            std::erase(_running_scripts, kill);
        };
        // Writes reach `store` only if the run keeps them.
        redis_script_overlay<Store> overlay(store);
        lua_script_result result;
        try {
            result = run_redis_script(overlay, env, config, call, kill.get());
        } catch (...) {
            unregister();
            throw;
        }
        unregister();
        if (result.status == lua_script_status::killed) {
            ++_stats._scripts_killed;
        }
        const bool kept = redis_script_keeps_writes(result.status);
        if (kept) {
            overlay.commit();
        }
        return {render_redis_reply(lua_reply_to_redis(result.reply), s._writer.version()), kept};
    }
#else
    (void)store;
    (void)body;
    (void)keys;
    (void)args;
    (void)read_only;
    (void)mutable_bits;
    (void)function;
    return {s._writer.error(std::string(k_redis_string_only_store_error)), false};
#endif
}

template<typename Host, typename Logger, typename Metrics>
template<typename Store>
auto redis_front_end<Host, Logger, Metrics>::script_here(
    session& s, Store& store, const std::string& body, const std::vector<std::string>& keys,
    const std::vector<std::string>& args, bool read_only, const std::string& mutable_bits,
    const std::string& function) -> std::string {
    script_run run;
    try {
        run = script_attempt(s, store, body, keys, args, read_only, mutable_bits, function);
    } catch (const std::exception& e) {
        return s._writer.error(std::string("ERR script failed reading its keys: ") + e.what() +
                               ", retry");
    }
    ++_stats._scripts_local;
    emit("redis.scripts_local", "EVAL");
    return std::move(run._reply);
}

/// A cross-shard script (task 27, design Component 13, Requirement
/// 28.4-28.5). The script runs once here against a transaction's view: each
/// key it reads is read through the transaction, and its writes stay in
/// the view until the commit, which installs every changed key's resulting
/// value in one multi-Raft transaction. The reply is sent only after the
/// commit, so a client never sees an effect that then aborts.
///
/// Where the build offers it the transaction is `serializable`: every key
/// the script read is validated at the commit, so a writer that changed
/// one in between aborts it, and the script is re-run from the start (up
/// to `_txn_max_retries` times) against fresh reads. That is the
/// optimistic form of the design's locked reads, with the same outcome: a
/// script's reads and writes are one atomic step. A build without
/// snapshot isolation runs it at the connection's isolation, as `EXEC`
/// does, and retries only a conflict with a live lock.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::cross_shard_script(
    session& s, const std::string& body, const std::vector<std::string>& keys,
    const std::vector<std::string>& args, bool read_only, const std::string& mutable_bits,
    const std::string& function) -> std::string {
    if constexpr (!k_transactional || k_string_only_store || !k_redis_has_scripting) {
        return s._writer.error("CROSSSLOT Keys in request don't hash to the same slot");
    } else {
        if (!_config._transactions) {
            return s._writer.error("CROSSSLOT Keys in request don't hash to the same slot");
        }
        ++_stats._scripts_cross_shard;
        emit("redis.scripts_cross_shard", "EVAL");
        try {
            for (std::size_t attempt = 0;; ++attempt) {
                txn_client client(*this);
                coordinator_type coordinator(client);
                auto options = make_options(s);
                if constexpr (k_snapshot) {
                    options.isolation = txn_isolation::serializable;
                }
                // The retry is the whole script, never the same writes
                // again: they were computed from reads that are now stale.
                options.max_retries = 0;
                coordinator.begin(options);
                auto view = make_txn_view(coordinator, client);
                script_run run;
                try {
                    run = script_attempt(s, view, body, keys, args, read_only, mutable_bits,
                                         function);
                } catch (...) {
                    if (auto failed = view.failure()) {
                        std::rethrow_exception(failed);
                    }
                    throw;
                }
                if (auto failed = view.failure()) {
                    // A read the transaction could not make: a reply built
                    // around it is not the script's.
                    std::rethrow_exception(failed);
                }
                if (!run._kept || view.writes().empty()) {
                    // Nothing to write: the reads were the transaction's
                    // own, so the answer stands without a commit.
                    coordinator.rollback();
                    return std::move(run._reply);
                }
                if (auto refused = stage_txn_writes(s, coordinator, view)) {
                    coordinator.rollback();
                    return *refused;
                }
                auto outcome = coordinator.commit();
                const bool conflict = outcome._kind == txn_outcome_kind::aborted &&
                                      (outcome._reason == txn_abort_reason::write_conflict ||
                                       outcome._reason == txn_abort_reason::read_conflict);
                if (conflict && attempt < _config._txn_max_retries) {
                    ++_stats._script_retries;
                    emit("redis.script_retries", "EVAL");
                    std::this_thread::sleep_for(std::chrono::milliseconds{10} * (attempt + 1));
                    continue;
                }
                if (auto e = outcome_error(s, outcome); !e.empty()) {
                    return e;
                }
                for (const auto& [key, entry] : view.writes()) {
                    if (entry) {
                        ++_stats._writes;
                    } else {
                        ++_stats._deletes;
                    }
                    if (auto desc = data().route(key)) {
                        if (entry) {
                            touch_lru(desc->group_id(), key);
                        } else {
                            forget_lru(desc->group_id(), key);
                        }
                    }
                }
                return std::move(run._reply);
            }
        } catch (const std::exception& e) {
            return s._writer.error(std::string("ERR transaction failed: ") + e.what() + ", retry");
        }
    }
}

/// Where a script runs (design Component 13): inside `MULTI`, against the
/// transaction; without keys, or read-only, here (Requirement 28.7: a
/// read-only script reads each declared key at the connection's
/// consistency and writes no entry); with keys in several groups, here
/// inside a transaction (28.4, `cross_shard_script`); otherwise as one
/// `script` entry in the log of the group every key routes to (28.3).
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::run_script(
    session& s, const std::string& body, const redis_script_shebang& shebang,
    const std::vector<std::string>& keys, const std::vector<std::string>& args, bool read_only,
    const std::optional<std::string>& mutable_bits, const std::string& function) -> std::string {
    if constexpr (k_string_only_store || !k_redis_has_scripting) {
        return s._writer.error(std::string(k_redis_string_only_store_error));
    } else {
        std::string bits;
        if (mutable_bits) {
            bits = *mutable_bits;
        } else {
            for (const auto& k : keys) {
                bits += s._identity && redis_acl::key_is_mutable(*s._identity, k) ? '1' : '0';
            }
        }
        if (s._txn_view != nullptr) {
            return script_here(s, *s._txn_view, shebang._body, keys, args, read_only, bits,
                               function);
        }
        if (keys.empty()) {
            redis_script_snapshot<entry_type> none;
            return script_here(s, none, shebang._body, keys, args, read_only, bits, function);
        }
        // Every key in one group runs in one entry; keys in several groups
        // run here inside a transaction (task 27).
        std::optional<group_id_type> group;
        for (const auto& k : keys) {
            auto desc = data().route(k);
            if (!desc) {
                return s._writer.error("ERR no shard owns this key");
            }
            if (group && *group != desc->group_id()) {
                return cross_shard_script(s, shebang._body, keys, args, read_only, bits, function);
            }
            group = desc->group_id();
        }
        const auto& key = keys.front();
        if (read_only) {
            redis_script_snapshot<entry_type> snapshot;
            for (const auto& k : keys) {
                auto r = read_local(s, k);
                if (!r._error.empty()) {
                    if (r._forward_to) {
                        // A function goes by name: every node has the
                        // library once FUNCTION LOAD has answered.
                        resp_command hop;
                        hop._argv = function.empty()
                                        ? std::vector<std::string>{"EVAL_RO", body,
                                                                   std::to_string(keys.size())}
                                        : std::vector<std::string>{"FCALL_RO", function,
                                                                   std::to_string(keys.size())};
                        hop._argv.insert(hop._argv.end(), keys.begin(), keys.end());
                        hop._argv.insert(hop._argv.end(), args.begin(), args.end());
                        if (auto reply = forward(s, hop, *r._forward_to)) {
                            return *reply;
                        }
                    }
                    return r._error;
                }
                snapshot.add(k, r._entry);
            }
            return script_here(s, snapshot, shebang._body, keys, args, true, bits, function);
        }
        // The hop to a leader elsewhere carries the body and the bits.
        // A function hops by name; the leader resolves it from its own copy
        // of the catalog, which FUNCTION LOAD brought up to date.
        resp_command hop;
        hop._argv = {"KYTHIRA.EXEC",
                     std::to_string(static_cast<unsigned>(
                         function.empty() ? redis_command_id::eval : redis_command_id::fcall)),
                     bits,
                     "0",
                     function.empty() ? body : function,
                     std::to_string(keys.size())};
        hop._argv.insert(hop._argv.end(), keys.begin(), keys.end());
        hop._argv.insert(hop._argv.end(), args.begin(), args.end());
        std::string error;
        std::optional<node_id_type> forward_to;
        if (!data().remote_for(key)) {
            auto* node = locate(key, error, forward_to);
            if (node != nullptr && !node->is_leader()) {
                forward_to = node->known_leader();
                error = s._writer.error("ERR shard has no reachable leader, retry");
                node = nullptr;
            }
            if (node == nullptr) {
                if (forward_to) {
                    if (auto reply = forward(s, hop, *forward_to)) {
                        return *reply;
                    }
                }
                return error;
            }
        }
        if (auto have = group_format_level(key); have && *have < k_redis_scripts_level) {
            return s._writer.error(std::string(k_redis_scripts_gate_error));
        }
        redis_kv_script_command record;
        record._key = key;
        record._now_ms = now_ms();
        record._seed = redis_gateway_detail::script_seed();
        record._policy = _config._immutable_values ? redis_kv_exec_policy::immutable_rule : 0;
        record._instruction_budget = _config._script_instruction_budget;
        record._memory_cap = _config._script_memory_cap;
        record._max_value_bytes = _config._max_value_bytes;
        record._max_collection_bytes = _config._max_collection_bytes;
        record._max_collection_elements = _config._max_collection_elements;
        record._body = shebang._body;
        record._function = function;
        record._keys = keys;
        record._args = args;
        if (_config._immutable_values) {
            record._mutable_keys = redis_mutable_bitmap(bits);
        }
        const auto encoded = encode_redis_kv_command(record);
        std::vector<std::byte> result;
        for (int replans = 0;; ++replans) {
            bool moved = false;
            if (submit(s, key, encoded, error, forward_to, &result,
                       keys.size() > 1 ? &keys : nullptr, &moved)) {
                break;
            }
            if (moved && replans < 3) {
                continue;
            }
            if (forward_to) {
                if (auto reply = forward(s, hop, *forward_to)) {
                    return *reply;
                }
            }
            return error;
        }
        if (result.size() == 1 &&
            result[0] == static_cast<std::byte>(redis_v3_apply_status::refused_before_gate)) {
            return s._writer.error(std::string(k_redis_scripts_gate_error));
        }
        redis_reply reply;
        try {
            reply = decode_redis_reply(result);
        } catch (const redis_reply_error& e) {
            _logger.log(log_level::error, "redis gateway: undecodable script reply",
                        {{"error", e.what()}});
            return s._writer.error("ERR internal error decoding the reply");
        }
        ++_stats._scripts_logged;
        emit("redis.scripts_logged", "EVAL");
        return render_redis_reply(reply, s._writer.version());
    }
}

// ---- functions (redis-general-data-types task 28) -------------------------

namespace redis_gateway_detail {

/// `FUNCTION DUMP`'s payload: "KYFN", a version byte, a u32 BE library
/// count, each library's code as u32 BE length and bytes, then the first 16
/// hex digits of the SHA-1 of everything before them. Opaque to clients,
/// as Redis's is; a real Redis dump is not read (it is RDB-encoded).
inline constexpr std::string_view k_function_dump_magic = "KYFN";
inline constexpr char k_function_dump_version = 1;

inline auto function_dump(const std::vector<std::string>& codes) -> std::string {
    std::string out(k_function_dump_magic);
    out.push_back(k_function_dump_version);
    const auto put_u32 = [&](std::uint32_t v) {
        for (int i = 3; i >= 0; --i) {
            out.push_back(static_cast<char>((v >> (8 * i)) & 0xFFU));
        }
    };
    put_u32(static_cast<std::uint32_t>(codes.size()));
    for (const auto& c : codes) {
        put_u32(static_cast<std::uint32_t>(c.size()));
        out += c;
    }
    out += redis_script_sha1(out).substr(0, 16);
    return out;
}

inline auto function_undump(std::string_view in) -> std::optional<std::vector<std::string>> {
    if (in.size() < k_function_dump_magic.size() + 1 + 4 + 16 ||
        in.substr(0, k_function_dump_magic.size()) != k_function_dump_magic ||
        in[k_function_dump_magic.size()] != k_function_dump_version) {
        return std::nullopt;
    }
    const auto body = in.substr(0, in.size() - 16);
    if (redis_script_sha1(body).substr(0, 16) != in.substr(in.size() - 16)) {
        return std::nullopt;
    }
    std::size_t at = k_function_dump_magic.size() + 1;
    const auto get_u32 = [&](std::uint32_t& v) {
        if (body.size() - at < 4) {
            return false;
        }
        v = 0;
        for (int i = 0; i < 4; ++i) {
            v = (v << 8) | static_cast<unsigned char>(body[at++]);
        }
        return true;
    };
    std::uint32_t n = 0;
    if (!get_u32(n)) {
        return std::nullopt;
    }
    std::vector<std::string> out;
    for (std::uint32_t i = 0; i < n; ++i) {
        std::uint32_t len = 0;
        if (!get_u32(len) || body.size() - at < len) {
            return std::nullopt;
        }
        out.emplace_back(body.substr(at, len));
        at += len;
    }
    if (at != body.size()) {
        return std::nullopt;
    }
    return out;
}

}  // namespace redis_gateway_detail

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::write_libraries(session& s,
                                                             const redis_catalog::batch& b)
    -> std::variant<redis_catalog::apply_status, std::string> {
    auto r = catalog().write(b);
    if (r.index() == 1) {
        return s._writer.error(std::get<1>(r));
    }
    const auto& out = std::get<0>(r);
    if (!out._unconfirmed.empty()) {
        std::string names;
        for (const auto& n : out._unconfirmed) {
            names += (names.empty() ? "" : ", ") + n;
        }
        _logger.log(log_level::warning,
                    "redis functions: a change applied but these nodes did not confirm it",
                    {{"nodes", names}, {"version", std::to_string(out._result._version)}});
        return s._writer.error("TRYAGAIN the change applied (catalog version " +
                               std::to_string(out._result._version) +
                               ") but these nodes did not confirm it: " + names);
    }
    return out._result._status;
}

/// The library index follows the catalog (Requirement 29.2): a library is
/// loaded into a sandbox once per catalog version that changes it, to learn
/// its functions and flags; every node holds the same libraries because
/// they come from the one catalog.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::refresh_functions(session& s)
    -> std::optional<std::string> {
#if defined(KYTHIRA_REDIS_SCRIPTING) && KYTHIRA_REDIS_SCRIPTING
    const auto st = catalog().read(_config._catalog_max_age);
    if (!st) {
        return s._writer.error("ERR this cluster has no catalog yet (KYTHIRA.FORMAT UPGRADE " +
                               std::to_string(redis_catalog::k_redis_catalog_level) + ")");
    }
    std::lock_guard lock(_functions_mu);
    if (st->_version == _functions_version && _functions_version != 0) {
        return std::nullopt;
    }
    lua_script_limits limits;
    limits.instruction_budget = _config._script_instruction_budget;
    limits.memory_cap = static_cast<std::size_t>(_config._script_memory_cap);
    limits.wall_time = _config._script_time_limit;
    std::map<std::string, redis_function_library> libraries;
    std::map<std::string, std::string> owner;
    for (const auto& [name, code] : st->list(redis_catalog::section::library)) {
        // A library that loaded once loads again unchanged; keep the parse.
        if (auto it = _libraries.find(name); it != _libraries.end() && it->second._code == code) {
            libraries.emplace(name, it->second);
        } else {
            auto loaded = load_redis_function_library(code, limits, _config._redis_compat_version);
            if (auto* e = std::get_if<std::string>(&loaded)) {
                _logger.log(log_level::error, "redis functions: a catalog library does not load",
                            {{"library", name}, {"error", *e}});
                continue;
            }
            libraries.emplace(name, std::move(std::get<redis_function_library>(loaded)));
        }
        // Function names match without case, as in Redis.
        for (const auto& f : libraries.at(name)._functions) {
            owner.emplace(redis_gateway_detail::lower_text(f._name), name);
        }
    }
    _libraries = std::move(libraries);
    _function_owner = std::move(owner);
    _functions_version = st->_version;
    return std::nullopt;
#else
    return s._writer.error("ERR unknown command 'FUNCTION'");
#endif
}

/// `FUNCTION ...` (Requirement 29.1). Libraries live in the catalog's
/// `library` section, by name, as the code the client loaded; a write
/// replies once every node has the new catalog version, so the next
/// `FCALL` anywhere sees it (29.2).
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_function(session& s, const resp_command& cmd)
    -> std::string {
#if defined(KYTHIRA_REDIS_SCRIPTING) && KYTHIRA_REDIS_SCRIPTING
    if constexpr (k_string_only_store) {
        return unknown_command(s, cmd);
    } else {
        if (!_config._scripting) {
            return unknown_command(s, cmd);
        }
        const auto& a = cmd._argv;
        if (a.size() < 2) {
            return s._writer.error("ERR wrong number of arguments for 'function' command");
        }
        if (auto e = authorize(s, "FUNCTION", {})) {
            return *e;
        }
        const auto sub = resp_to_upper(a[1]);
        const auto wrong = [&] {
            return s._writer.error("ERR unknown subcommand or wrong number of arguments for '" +
                                   redis_gateway_detail::lower_text(a[1]) +
                                   "'. Try FUNCTION HELP.");
        };
        if (sub == "HELP") {
            std::vector<std::string> lines;
            const std::string list_help = "    Return general information on all the libraries.";
            for (const auto* l :
                 {"FUNCTION <subcommand> [<arg> [value] [opt] ...]. Subcommands are:",
                  "LOAD [REPLACE] <FUNCTION CODE>", "    Create a new library with the given code.",
                  "DELETE <LIBRARY NAME>", "    Delete the given library.",
                  "LIST [LIBRARYNAME PATTERN] [WITHCODE]", list_help.c_str(), "FLUSH [ASYNC|SYNC]",
                  "    Delete all the libraries.", "DUMP",
                  "    Return a serialized payload representing the current libraries.",
                  "RESTORE <PAYLOAD> [FLUSH|APPEND|REPLACE]",
                  "    Restore the libraries represented by the given payload.", "STATS",
                  "    Return information about the current function running.", "KILL",
                  "    Kill the current running function.", "HELP", "    Print this help."}) {
                lines.push_back(s._writer.simple_string(l));
            }
            return s._writer.array(lines);
        }
        if (sub == "KILL") {
            if (a.size() != 2) {
                return wrong();
            }
            std::lock_guard lock(_scripts_mu);
            if (_running_scripts.empty()) {
                return s._writer.error("NOTBUSY No scripts in execution right now.");
            }
            for (const auto& flag : _running_scripts) {
                flag->store(true, std::memory_order_relaxed);
            }
            return s._writer.simple_string("OK");
        }
        if (auto e = refresh_functions(s)) {
            return *e;
        }
        lua_script_limits limits;
        limits.instruction_budget = _config._script_instruction_budget;
        limits.memory_cap = static_cast<std::size_t>(_config._script_memory_cap);
        limits.wall_time = _config._script_time_limit;
        if (sub == "LOAD") {
            if (a.size() != 3 && (a.size() != 4 || resp_to_upper(a[2]) != "REPLACE")) {
                return wrong();
            }
            const bool replace = a.size() == 4;
            const auto& code = a.back();
            auto loaded = load_redis_function_library(code, limits, _config._redis_compat_version);
            if (auto* e = std::get_if<std::string>(&loaded)) {
                return s._writer.error(*e);
            }
            auto& lib = std::get<redis_function_library>(loaded);
            for (int attempt = 0; attempt < 5; ++attempt) {
                redis_catalog::batch b;
                {
                    std::lock_guard lock(_functions_mu);
                    if (!replace && _libraries.contains(lib._name)) {
                        return s._writer.error("ERR Library '" + lib._name + "' already exists");
                    }
                    for (const auto& f : lib._functions) {
                        if (auto it =
                                _function_owner.find(redis_gateway_detail::lower_text(f._name));
                            it != _function_owner.end() && it->second != lib._name) {
                            return s._writer.error("ERR Function " + f._name + " already exists");
                        }
                    }
                    b._expect = _functions_version;
                }
                b._ops.emplace_back(
                    redis_catalog::put_op{redis_catalog::section::library, lib._name, code});
                audit(s, "FUNCTION", "LOAD " + lib._name);
                auto r = write_libraries(s, b);
                if (auto* e = std::get_if<std::string>(&r)) {
                    return *e;
                }
                if (std::get<redis_catalog::apply_status>(r) !=
                    redis_catalog::apply_status::conflict) {
                    return s._writer.bulk(lib._name);
                }
                // Another change landed first: check again against it.
                if (auto e = refresh_functions(s)) {
                    return *e;
                }
            }
            return s._writer.error("TRYAGAIN the function libraries kept changing, retry");
        }
        if (sub == "DELETE") {
            if (a.size() != 3) {
                return wrong();
            }
            {
                std::lock_guard lock(_functions_mu);
                if (!_libraries.contains(a[2])) {
                    return s._writer.error("ERR Library not found");
                }
            }
            redis_catalog::batch b;
            b._ops.emplace_back(redis_catalog::delete_op{redis_catalog::section::library, a[2]});
            audit(s, "FUNCTION", "DELETE " + a[2]);
            auto r = write_libraries(s, b);
            if (auto* e = std::get_if<std::string>(&r)) {
                return *e;
            }
            return s._writer.simple_string("OK");
        }
        if (sub == "FLUSH") {
            if (a.size() > 3 || (a.size() == 3 && resp_to_upper(a[2]) != "ASYNC" &&
                                 resp_to_upper(a[2]) != "SYNC")) {
                return s._writer.error("ERR FUNCTION FLUSH only supports SYNC|ASYNC option");
            }
            redis_catalog::batch b;
            b._ops.emplace_back(redis_catalog::clear_op{redis_catalog::section::library});
            audit(s, "FUNCTION", "FLUSH");
            auto r = write_libraries(s, b);
            if (auto* e = std::get_if<std::string>(&r)) {
                return *e;
            }
            return s._writer.simple_string("OK");
        }
        if (sub == "LIST") {
            std::optional<std::string> pattern;
            bool with_code = false;
            for (std::size_t i = 2; i < a.size(); ++i) {
                const auto opt = resp_to_upper(a[i]);
                if (opt == "WITHCODE" && !with_code) {
                    with_code = true;
                } else if (opt == "LIBRARYNAME" && !pattern && i + 1 < a.size()) {
                    pattern = a[++i];
                } else {
                    return s._writer.error("ERR Unknown argument " + a[i]);
                }
            }
            std::vector<std::string> out;
            std::lock_guard lock(_functions_mu);
            for (const auto& [name, lib] : _libraries) {
                if (pattern && !redis_glob_match(*pattern, name)) {
                    continue;
                }
                std::vector<std::string> functions;
                for (const auto& f : lib._functions) {
                    std::vector<std::string> flags;
                    for (const auto& n : redis_function_flag_names(f._flags)) {
                        flags.push_back(s._writer.bulk(n));
                    }
                    functions.push_back(s._writer.map({{"name", s._writer.bulk(f._name)},
                                                       {"description", s._writer.null()},
                                                       {"flags", s._writer.array(flags)}}));
                }
                std::vector<std::pair<std::string, std::string>> entry{
                    {"library_name", s._writer.bulk(name)},
                    {"engine", s._writer.bulk("LUA")},
                    {"functions", s._writer.array(functions)}};
                if (with_code) {
                    entry.emplace_back("library_code", s._writer.bulk(lib._code));
                }
                out.push_back(s._writer.map(entry));
            }
            return s._writer.array(out);
        }
        if (sub == "DUMP") {
            if (a.size() != 2) {
                return wrong();
            }
            std::vector<std::string> codes;
            std::lock_guard lock(_functions_mu);
            for (const auto& [name, lib] : _libraries) {
                codes.push_back(lib._code);
            }
            return s._writer.bulk(redis_gateway_detail::function_dump(codes));
        }
        if (sub == "RESTORE") {
            if (a.size() != 3 && a.size() != 4) {
                return wrong();
            }
            std::string policy = a.size() == 4 ? resp_to_upper(a[3]) : "APPEND";
            if (policy != "APPEND" && policy != "REPLACE" && policy != "FLUSH") {
                return s._writer.error(
                    "ERR Wrong restore policy given, value should be either "
                    "FLUSH, APPEND or REPLACE.");
            }
            const auto codes = redis_gateway_detail::function_undump(a[2]);
            if (!codes) {
                return s._writer.error("ERR payload version or checksum are wrong");
            }
            std::vector<redis_function_library> incoming;
            for (const auto& c : *codes) {
                auto loaded = load_redis_function_library(c, limits, _config._redis_compat_version);
                if (auto* e = std::get_if<std::string>(&loaded)) {
                    return s._writer.error(*e);
                }
                incoming.push_back(std::move(std::get<redis_function_library>(loaded)));
            }
            redis_catalog::batch b;
            {
                std::lock_guard lock(_functions_mu);
                // The libraries after the restore, to check function names
                // are still unique across them.
                std::map<std::string, std::vector<redis_function_info>> after;
                if (policy != "FLUSH") {
                    for (const auto& [name, lib] : _libraries) {
                        after[name] = lib._functions;
                    }
                }
                for (const auto& lib : incoming) {
                    if (policy == "APPEND" && after.contains(lib._name)) {
                        return s._writer.error("ERR Library " + lib._name + " already exists");
                    }
                    after[lib._name] = lib._functions;
                }
                std::set<std::string> seen;
                for (const auto& [name, functions] : after) {
                    for (const auto& f : functions) {
                        if (!seen.insert(redis_gateway_detail::lower_text(f._name)).second) {
                            return s._writer.error("ERR Function " + f._name + " already exists");
                        }
                    }
                }
                b._expect = _functions_version;
            }
            if (policy == "FLUSH") {
                b._ops.emplace_back(redis_catalog::clear_op{redis_catalog::section::library});
            }
            for (const auto& lib : incoming) {
                b._ops.emplace_back(
                    redis_catalog::put_op{redis_catalog::section::library, lib._name, lib._code});
            }
            audit(s, "FUNCTION", "RESTORE " + policy);
            auto r = write_libraries(s, b);
            if (auto* e = std::get_if<std::string>(&r)) {
                return *e;
            }
            if (std::get<redis_catalog::apply_status>(r) == redis_catalog::apply_status::conflict) {
                return s._writer.error("TRYAGAIN the function libraries changed meanwhile, retry");
            }
            return s._writer.simple_string("OK");
        }
        if (sub == "STATS") {
            if (a.size() != 2) {
                return wrong();
            }
            std::size_t functions = 0;
            std::size_t libraries = 0;
            {
                std::lock_guard lock(_functions_mu);
                libraries = _libraries.size();
                for (const auto& [name, lib] : _libraries) {
                    functions += lib._functions.size();
                }
            }
            const auto lua = s._writer.map(
                {{"libraries_count", s._writer.integer(static_cast<std::int64_t>(libraries))},
                 {"functions_count", s._writer.integer(static_cast<std::int64_t>(functions))}});
            return s._writer.map(
                {{"running_script", s._writer.null()}, {"engines", s._writer.map({{"LUA", lua}})}});
        }
        return wrong();
    }
#else
    return unknown_command(s, cmd);
#endif
}

/// `FCALL function numkeys key... arg...` and `FCALL_RO` (Requirement
/// 29.3): the function's library body runs as a script does, by the same
/// split (one group in the log, several in a transaction, read-only and
/// keyless here); a logged entry carries the library's code and the
/// function's name, so apply() needs no catalog.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_fcall(session& s, redis_command_id id,
                                                          const resp_command& cmd) -> std::string {
    if constexpr (k_string_only_store || !k_redis_has_scripting) {
        return unknown_command(s, cmd);
    } else {
        if (!_config._scripting) {
            return unknown_command(s, cmd);
        }
        const auto& a = cmd._argv;
        if (a.size() < 3) {
            return s._writer.error("ERR wrong number of arguments for '" +
                                   redis_gateway_detail::lower_text(a[0]) + "' command");
        }
        const auto n = redis_string_detail::parse_int64(a[2]);
        if (!n) {
            return s._writer.error("ERR value is not an integer or out of range");
        }
        if (*n < 0) {
            return s._writer.error("ERR Number of keys can't be negative");
        }
        if (static_cast<std::uint64_t>(*n) > a.size() - 3) {
            return s._writer.error("ERR Number of keys can't be greater than number of args");
        }
        const auto split = a.begin() + 3 + static_cast<std::ptrdiff_t>(*n);
        const std::vector<std::string> keys(a.begin() + 3, split);
        const std::vector<std::string> args(split, a.end());
        return run_function(s, a[1], keys, args, id == redis_command_id::fcall_ro, std::nullopt);
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::run_function(
    session& s, const std::string& name, const std::vector<std::string>& keys,
    const std::vector<std::string>& args, bool ro_command,
    const std::optional<std::string>& mutable_bits) -> std::string {
    if (auto e = refresh_functions(s)) {
        return *e;
    }
    redis_script_shebang shebang;
    // The name as the library registered it, which the sandbox looks up.
    std::string registered;
    {
        std::lock_guard lock(_functions_mu);
        const auto lower = redis_gateway_detail::lower_text(name);
        auto owner = _function_owner.find(lower);
        if (owner == _function_owner.end()) {
            return s._writer.error("ERR Function not found");
        }
        const auto& lib = _libraries.at(owner->second);
        std::uint8_t flags = 0;
        for (const auto& f : lib._functions) {
            if (redis_gateway_detail::lower_text(f._name) == lower) {
                flags = f._flags;
                registered = f._name;
            }
        }
        shebang._present = true;
        shebang._no_writes = (flags & redis_function_flag::no_writes) != 0;
        shebang._allow_oom = (flags & redis_function_flag::allow_oom) != 0;
        shebang._allow_stale = (flags & redis_function_flag::allow_stale) != 0;
        shebang._no_cluster = (flags & redis_function_flag::no_cluster) != 0;
        shebang._allow_cross_slot_keys = (flags & redis_function_flag::allow_cross_slot_keys) != 0;
        shebang._body = lib._body;
    }
    if (shebang._no_cluster) {
        return s._writer.error("ERR Can not run function on cluster, 'no-cluster' flag is set.");
    }
    if (ro_command && !shebang._no_writes) {
        return s._writer.error("ERR Can not execute a script with write flag using *_ro command.");
    }
    const bool read_only = ro_command || shebang._no_writes;
    if (!mutable_bits) {
        std::vector<std::string_view> views(keys.begin(), keys.end());
        if (auto e = authorize(s, ro_command ? "FCALL_RO" : "FCALL", views,
                               read_only ? redis_key_access::read
                                         : redis_key_access::read | redis_key_access::write)) {
            return *e;
        }
    }
    ++_stats._functions_called;
    return run_script(s, {}, shebang, keys, args, read_only, mutable_bits, registered);
}

// ─────────────────────────────────────────────────────────────────────────────
// pub/sub (redis-general-data-types task 29, Requirement 31)
// ─────────────────────────────────────────────────────────────────────────────

/// A RESP2 connection with subscriptions takes only the subscription
/// commands, `PING`, `QUIT` and `RESET`, as in Redis; its `PING` answers
/// in the message shape. RESP3 has pushes, so it is not restricted.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::subscribed_refusal(session& s, std::string_view upper,
                                                                const resp_command& cmd)
    -> std::optional<std::string> {
    if (!s._subscriber || s._writer.version() >= 3 || !_pubsub.subscribed(s._subscriber)) {
        return std::nullopt;
    }
    if (upper == "PING") {
        if (cmd._argv.size() > 2) {
            return s._writer.error("ERR wrong number of arguments for 'ping' command");
        }
        return s._writer.array(
            {s._writer.bulk("pong"), s._writer.bulk(cmd._argv.size() == 2 ? cmd._argv[1] : "")});
    }
    if (redis_pubsub::allowed_while_subscribed(upper)) {
        return std::nullopt;
    }
    return s._writer.error("ERR Can't execute '" + redis_gateway_detail::lower_text(cmd._argv[0]) +
                           "': only (P|S)SUBSCRIBE / (P|S)UNSUBSCRIBE / PING / QUIT / RESET are "
                           "allowed in this context");
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_pubsub(session& s, std::string_view upper,
                                                           const resp_command& cmd) -> std::string {
    const auto& a = cmd._argv;
    const auto wrong_args = [&] {
        return s._writer.error("ERR wrong number of arguments for '" +
                               redis_gateway_detail::lower_text(a[0]) + "' command");
    };
    if (!_config._pubsub) {
        return unknown_command(s, cmd);
    }
    if (s._in_multi) {
        // Not queued: a subscription changes the connection, not data, and
        // a PUBLISH at EXEC would need EXEC to fan out. Refused, and the
        // transaction aborts as for any command refused while queuing.
        s._multi_failed = true;
        return s._writer.error("ERR Command not allowed inside a transaction");
    }
    if (auto e = authorize(s, upper, {})) {
        return *e;
    }
    const auto noperm = [&] {
        audit(s, upper, "channel denied");
        return s._writer.error(
            "NOPERM this user has no permissions to access one of the channels used as "
            "arguments");
    };
    const auto& id = *s._identity;
    if (upper == "PUBLISH") {
        if (a.size() != 3) {
            return wrong_args();
        }
        if (!redis_acl::channel_permitted(id, a[1])) {
            return noperm();
        }
        ++_stats._pubsub_published;
        const auto receivers = _pubsub.publish(a[1], a[2]);
        // The other gateways, at most once and without waiting: the reply
        // counts this gateway's receivers, as a Redis Cluster node's does.
        if (_pubsub_outbox) {
            (void)_pubsub_outbox->put(a[1], a[2]);
        }
        return s._writer.integer(static_cast<std::int64_t>(receivers));
    }
    if (upper == "PUBSUB") {
        if (a.size() < 2) {
            return wrong_args();
        }
        const auto sub = resp_to_upper(a[1]);
        if (sub == "HELP" && a.size() == 2) {
            std::vector<std::string> lines;
            const std::string shard_help =
                "    Return the currently active shard level channels matching a <pattern> "
                "(default: '*').";
            for (const auto* l :
                 {"PUBSUB <subcommand> [<arg> [value] [opt] ...]. Subcommands are:",
                  "CHANNELS [<pattern>]",
                  "    Return the currently active channels matching a <pattern> (default: '*').",
                  "NUMPAT", "    Return number of subscriptions to patterns.",
                  "NUMSUB [<channel> ...]",
                  "    Return the number of subscribers for the specified channels, excluding",
                  "    pattern subscriptions(default: no channels).", "SHARDCHANNELS [<pattern>]",
                  shard_help.c_str(), "SHARDNUMSUB [<shardchannel> ...]",
                  "    Return the number of subscribers for the specified shard level channel(s)",
                  "HELP", "    Print this help."}) {
                lines.push_back(s._writer.simple_string(l));
            }
            return s._writer.array(lines);
        }
        if ((sub == "CHANNELS" || sub == "SHARDCHANNELS") && a.size() <= 3) {
            const auto pattern =
                a.size() == 3 ? std::optional<std::string_view>(a[2]) : std::nullopt;
            std::vector<std::string> out;
            for (const auto& c : sub == "CHANNELS" ? _pubsub.active_channels(pattern)
                                                   : _pubsub.shard_active_channels(pattern)) {
                out.push_back(s._writer.bulk(c));
            }
            return s._writer.array(out);
        }
        if (sub == "NUMSUB" || sub == "SHARDNUMSUB") {
            // A flat channel, count, channel, count array in RESP3 too, as
            // Redis sends it: redis-py's cluster client merges the pairs and
            // fails on a map.
            std::vector<std::string> out;
            for (std::size_t i = 2; i < a.size(); ++i) {
                const auto n = sub == "NUMSUB" ? _pubsub.numsub(a[i]) : _pubsub.shard_numsub(a[i]);
                out.push_back(s._writer.bulk(a[i]));
                out.push_back(s._writer.integer(static_cast<std::int64_t>(n)));
            }
            return s._writer.array(out);
        }
        if (sub == "NUMPAT" && a.size() == 2) {
            return s._writer.integer(static_cast<std::int64_t>(_pubsub.numpat()));
        }
        return s._writer.error("ERR unknown subcommand or wrong number of arguments for '" +
                               redis_gateway_detail::lower_text(a[1]) + "'. Try PUBSUB HELP.");
    }
    if (upper == "SPUBLISH") {
        if (a.size() != 3) {
            return wrong_args();
        }
        if (!redis_acl::channel_permitted(id, a[1])) {
            return noperm();
        }
        ++_stats._pubsub_published;
        return spublish(s, a[1], a[2]);
    }
    if (!s._subscriber) {
        return s._writer.error("ERR " + std::string(upper) +
                               " needs a client connection to deliver messages to");
    }
    if (upper == "SSUBSCRIBE" || upper == "SUNSUBSCRIBE") {
        return shard_subscription(s, upper == "SSUBSCRIBE", cmd);
    }
    const bool pattern = upper == "PSUBSCRIBE" || upper == "PUNSUBSCRIBE";
    const bool subscribing = upper == "SUBSCRIBE" || upper == "PSUBSCRIBE";
    const auto proto = s._writer.version();
    s._subscriber->set_protocol(proto);
    s._subscriber->set_user(id._user);
    std::string reply;
    if (subscribing) {
        if (a.size() < 2) {
            return wrong_args();
        }
        // All or nothing, as Redis checks every channel before any.
        for (std::size_t i = 1; i < a.size(); ++i) {
            if (pattern ? !redis_acl::pattern_permitted(id, a[i])
                        : !redis_acl::channel_permitted(id, a[i])) {
                return noperm();
            }
        }
        for (std::size_t i = 1; i < a.size(); ++i) {
            const auto n = pattern ? _pubsub.psubscribe(s._subscriber, a[i])
                                   : _pubsub.subscribe(s._subscriber, a[i]);
            reply +=
                redis_pubsub::confirmation(proto, pattern ? "psubscribe" : "subscribe", a[i], n);
        }
        return reply;
    }
    const char* kind = pattern ? "punsubscribe" : "unsubscribe";
    std::vector<std::string> names(a.begin() + 1, a.end());
    if (names.empty()) {
        names = pattern ? _pubsub.patterns_of(s._subscriber) : _pubsub.channels_of(s._subscriber);
        if (names.empty()) {
            return redis_pubsub::confirmation(proto, kind, std::nullopt,
                                              _pubsub.count(s._subscriber));
        }
    }
    for (const auto& name : names) {
        const auto n = pattern ? _pubsub.punsubscribe(s._subscriber, name)
                               : _pubsub.unsubscribe(s._subscriber, name);
        reply += redis_pubsub::confirmation(proto, kind, name, n);
    }
    return reply;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_internal_publish(session& s,
                                                                     const resp_command& cmd)
    -> std::string {
    if (!s._internal) {
        const auto name = resp_to_upper(cmd._argv[0]);
        audit(s, name, "internal command from a client");
        return s._writer.error("NOPERM " + name + " is internal to the gateways");
    }
    // KYTHIRA.PUBLISH <origin> <channel> <message> [<channel> <message> ...]
    const auto& a = cmd._argv;
    if (a.size() < 4 || a.size() % 2 != 0) {
        return s._writer.error("ERR wrong number of arguments for 'kythira.publish' command");
    }
    // This gateway under another of its addresses: its subscribers have
    // the messages already.
    if (a[1] == _pubsub_origin) {
        return s._writer.integer(0);
    }
    ++_stats._pubsub_received;
    std::size_t receivers = 0;
    if (_config._pubsub) {
        const bool shard = resp_to_upper(a[0]) == "KYTHIRA.SPUBLISH";
        for (std::size_t i = 2; i + 1 < a.size(); i += 2) {
            receivers += shard ? _pubsub.spublish(a[i], a[i + 1]) : _pubsub.publish(a[i], a[i + 1]);
        }
    }
    return s._writer.integer(static_cast<std::int64_t>(receivers));
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::pubsub_forget(
    const std::shared_ptr<redis_pubsub::subscriber>& sub) -> void {
    if (sub) {
        _pubsub.remove(sub);
    }
}

/// Every other gateway this node knows (31.3, broadcast form): the
/// configured or catalog peers, the membership group's gateways the
/// gateway adds, and the gateways of the nodes holding its groups.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::pubsub_peers() -> std::vector<std::string> {
    std::set<std::string> out;
    if (_config._catalog_peers) {
        for (auto& e : _config._catalog_peers()) {
            out.insert(std::move(e));
        }
    }
    if (_config._pubsub_peers) {
        for (auto& e : _config._pubsub_peers()) {
            out.insert(std::move(e));
        }
    }
    std::set<node_id_type> nodes;
    for (const auto& r : data().all_routes()) {
        nodes.insert(r.voters().begin(), r.voters().end());
        nodes.insert(r.learners().begin(), r.learners().end());
    }
    for (const auto& n : nodes) {
        if (n == data().self()) {
            continue;
        }
        if (auto e = forward_endpoint(n)) {
            out.insert(std::move(*e));
        }
    }
    if (auto self = block_endpoint()) {
        out.erase(*self);
    }
    if (_self_address) {
        out.erase(_self_address());
    }
    return {out.begin(), out.end()};
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::start_pubsub() -> void {
    if (!_config._pubsub || _pubsub_thread.joinable()) {
        return;
    }
    _pubsub_outbox = std::make_unique<redis_pubsub::outbox>(_config._pubsub_outbox_bytes);
    {
        std::random_device rd;
        std::ostringstream o;
        o << std::hex << ((std::uint64_t{rd()} << 32U) | rd());
        _pubsub_origin = o.str();
    }
    _pubsub_acl_seen = _acl.snapshot();
    refresh_notify_flags(true);
    refresh_client_pause(true);
    _pubsub_thread = std::thread([this] { pubsub_loop(); });
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::stop_pubsub() -> void {
    if (_pubsub_outbox) {
        _pubsub_outbox->close();
    }
    if (_pubsub_thread.joinable()) {
        _pubsub_thread.join();
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::pubsub_loop() -> void {
    // A batch goes out as one KYTHIRA.PUBLISH per peer, bounded so the
    // command stays well inside a peer's parser limits.
    constexpr std::size_t k_batch_messages = 512;
    constexpr std::size_t k_batch_bytes = 1U << 20U;
    constexpr std::chrono::milliseconds k_wait{250};
    constexpr std::chrono::milliseconds k_send_budget{500};
    // How long a batch that never left keeps being offered to its peer, and
    // the pause before the first retry, doubled up to the cap after each.
    constexpr std::chrono::milliseconds k_resend_budget{5000};
    constexpr std::chrono::milliseconds k_resend_first{50};
    constexpr std::chrono::milliseconds k_resend_cap{400};
    // Peers that used up a whole resend budget: until one of their sends
    // gets through, they get one attempt per batch, so a gateway that is
    // gone costs the thread one budget, not one per batch.
    std::set<std::string> unreachable;
    // One batch to one peer. A send that never left (the name lookup, the
    // dial, TLS or AUTH failed before the request was written) is tried
    // again: the peer cannot have it, so this delivers nothing twice, and
    // the batches after it wait, so the peer still gets them in order. A
    // cold dial is the usual cause: under rootless Podman the first lookup
    // of a peer's name can take longer than the 500 ms budget, and the
    // first SPUBLISH batch a leader sent a newly registered gateway was
    // lost to all of that gateway's shard subscribers. A send that may have
    // arrived is not repeated (at most once).
    const auto send_one = [&](const std::vector<std::string>& argv, const std::string& peer) {
        const auto give_up = std::chrono::steady_clock::now() + k_resend_budget;
        auto pause = k_resend_first;
        for (;;) {
            const auto r = exchange(argv, peer, k_send_budget);
            if (r._kind == exchange_result::kind::answered && !r._reply.starts_with('-')) {
                ++_stats._pubsub_forwarded;
                unreachable.erase(peer);
                return;
            }
            const bool retry = r._kind == exchange_result::kind::not_sent &&
                               !unreachable.contains(peer) && !_pubsub_outbox->closed();
            if (!retry || std::chrono::steady_clock::now() + pause >= give_up) {
                ++_stats._pubsub_forward_failures;
                if (r._kind == exchange_result::kind::not_sent && !unreachable.contains(peer) &&
                    !_pubsub_outbox->closed()) {
                    unreachable.insert(peer);
                    _logger.log(log_level::warning,
                                "redis pub/sub: a gateway stayed unreachable, its messages are "
                                "lost until it answers",
                                {{"endpoint", peer}, {"error", r._error}});
                }
                return;
            }
            ++_stats._pubsub_forward_retries;
            std::this_thread::sleep_for(pause);
            pause = std::min(pause * 2, k_resend_cap);
        }
    };
    // Sends `messages` to each of `peers` as `command`, in batches.
    const auto send = [&](const char* command, std::vector<redis_pubsub::outgoing>& messages,
                          const std::vector<std::string>& peers) {
        std::size_t at = 0;
        while (at < messages.size()) {
            std::vector<std::string> argv{command, _pubsub_origin};
            std::size_t bytes = 0;
            for (std::size_t n = 0;
                 at < messages.size() && n < k_batch_messages && (n == 0 || bytes < k_batch_bytes);
                 ++n, ++at) {
                bytes += messages[at]._channel.size() + messages[at]._payload.size();
                argv.push_back(std::move(messages[at]._channel));
                argv.push_back(std::move(messages[at]._payload));
            }
            for (const auto& peer : peers) {
                send_one(argv, peer);
            }
        }
    };
    while (!_pubsub_outbox->closed()) {
        auto batch = _pubsub_outbox->take(k_wait);
        pubsub_revocation_sweep();
        shard_renew();
        refresh_notify_flags(false);
        refresh_client_pause(false);
        acl_sync(false);
        if (batch.empty() || !can_call_peers()) {
            continue;
        }
        // Classic messages go to every gateway; shard messages to the one
        // gateway each names, in order per gateway.
        std::vector<redis_pubsub::outgoing> broadcast;
        std::map<std::string, std::vector<redis_pubsub::outgoing>> targeted;
        for (auto& m : batch) {
            if (m._target.empty()) {
                broadcast.push_back(std::move(m));
            } else {
                auto target = m._target;
                targeted[target].push_back(std::move(m));
            }
        }
        if (!broadcast.empty()) {
            const auto peers = pubsub_peers();
            if (!peers.empty()) {
                send("KYTHIRA.PUBLISH", broadcast, peers);
            }
        }
        for (auto& [target, messages] : targeted) {
            send("KYTHIRA.SPUBLISH", messages, {target});
        }
    }
}

/// Redis 7 disconnects a subscriber once the ACL no longer lets it reach a
/// channel it is subscribed to (31.5). Checked whenever the ACL table
/// changes, against the user's identity in the new table.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::pubsub_revocation_sweep() -> void {
    auto table = _acl.snapshot();
    if (table == _pubsub_acl_seen) {
        return;
    }
    _pubsub_acl_seen = table;
    if (_acl.empty() && _config._allow_anonymous) {
        return;
    }
    for (const auto& sub : _pubsub.subscribers()) {
        const auto id = _acl.identity_of(sub->user());
        bool keep = id.has_value();
        if (keep && !_pubsub.channels_of(sub).empty()) {
            keep = redis_acl::command_allowed(*id, "SUBSCRIBE");
            for (const auto& c : _pubsub.channels_of(sub)) {
                keep = keep && redis_acl::channel_permitted(*id, c);
            }
        }
        if (keep && !_pubsub.patterns_of(sub).empty()) {
            keep = redis_acl::command_allowed(*id, "PSUBSCRIBE");
            for (const auto& p : _pubsub.patterns_of(sub)) {
                keep = keep && redis_acl::pattern_permitted(*id, p);
            }
        }
        if (keep && !_pubsub.shard_channels_of(sub).empty()) {
            keep = redis_acl::command_allowed(*id, "SSUBSCRIBE");
            for (const auto& c : _pubsub.shard_channels_of(sub)) {
                keep = keep && redis_acl::channel_permitted(*id, c);
            }
        }
        if (!keep) {
            ++_stats._pubsub_revoked;
            _logger.log(log_level::info,
                        "redis pub/sub: disconnecting a subscriber the ACL no longer permits",
                        {{"user", sub->user()}});
            _pubsub.remove(sub);
            sub->disconnect();
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// sharded pub/sub (redis-general-data-types task 30, Requirement 31.4)
// ─────────────────────────────────────────────────────────────────────────────

/// `SSUBSCRIBE` / `SUNSUBSCRIBE`. A shard channel routes like a key, so one
/// command's channels must share a group, as Redis Cluster asks them to
/// share a slot. This gateway registers its interest with the channel's
/// group leader, which sends the channel's messages to it alone.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::shard_subscription(session& s, bool subscribing,
                                                                const resp_command& cmd)
    -> std::string {
    const auto& a = cmd._argv;
    const auto proto = s._writer.version();
    const auto& id = *s._identity;
    s._subscriber->set_protocol(proto);
    s._subscriber->set_user(id._user);
    std::string reply;
    if (subscribing) {
        if (a.size() < 2) {
            return s._writer.error("ERR wrong number of arguments for 'ssubscribe' command");
        }
        const auto group = data().group_of(redis_notify::shard_route(a[1]));
        for (std::size_t i = 1; i < a.size(); ++i) {
            if (data().group_of(redis_notify::shard_route(a[i])) != group) {
                return s._writer.error("CROSSSLOT Keys in request don't hash to the same slot");
            }
            if (!redis_acl::channel_permitted(id, a[i])) {
                audit(s, "SSUBSCRIBE", "channel denied");
                return s._writer.error(
                    "NOPERM this user has no permissions to access one of the channels used as "
                    "arguments");
            }
        }
        for (std::size_t i = 1; i < a.size(); ++i) {
            const auto n = _pubsub.ssubscribe(s._subscriber, a[i]);
            reply += redis_pubsub::confirmation(proto, "ssubscribe", a[i], n);
        }
        // Registered before the reply, so an SPUBLISH the client sends next
        // reaches it; the sender thread retries a registration that failed.
        for (std::size_t i = 1; i < a.size(); ++i) {
            (void)shard_register(a[i], _pubsub.shard_numsub(a[i]));
        }
        return reply;
    }
    std::vector<std::string> names(a.begin() + 1, a.end());
    if (names.empty()) {
        names = _pubsub.shard_channels_of(s._subscriber);
        if (names.empty()) {
            return redis_pubsub::confirmation(proto, "sunsubscribe", std::nullopt, 0);
        }
    }
    for (const auto& name : names) {
        const auto n = _pubsub.sunsubscribe(s._subscriber, name);
        reply += redis_pubsub::confirmation(proto, "sunsubscribe", name, n);
    }
    return reply;
}

/// `SPUBLISH channel message`: sent to the channel's group leader, which
/// delivers it to the gateways registered for the channel (31.4). The
/// reply counts the subscribers those gateways registered, as of their
/// last registration.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::spublish(session& s, const std::string& channel,
                                                      const std::string& payload) -> std::string {
    for (int attempt = 0; attempt < 20; ++attempt) {
        if (attempt != 0) {
            std::this_thread::sleep_for(std::chrono::milliseconds{50});
        }
        const auto leader = data().leader_of(redis_notify::shard_route(channel));
        if (!leader) {
            continue;
        }
        if (*leader == data().self() && !data().remote_for(redis_notify::shard_route(channel))) {
            redis_data_status status{};
            std::optional<node_id_type> hint;
            auto* node =
                data().local().replica_for(redis_notify::shard_route(channel), status, hint);
            if (node == nullptr || !node->is_leader()) {
                continue;
            }
            return s._writer.integer(static_cast<std::int64_t>(shard_fan_out(channel, payload)));
        }
        if (!can_call_peers()) {
            return s._writer.error("ERR SPUBLISH needs the internal link to the channel's leader");
        }
        const auto to = forward_endpoint(*leader);
        if (!to) {
            continue;
        }
        const auto r = exchange({"KYTHIRA.DATA", "SPUBLISH", channel, payload}, *to,
                                std::chrono::milliseconds{1000});
        if (r._kind == exchange_result::kind::answered &&
            (r._reply.starts_with(':') || r._reply.find("retry") == std::string::npos)) {
            return r._reply;
        }
        // A send that may have arrived is not repeated (at most once); one
        // that never left, or a node that no longer leads, is tried again.
        if (r._kind == exchange_result::kind::lost) {
            return s._writer.integer(0);
        }
    }
    return s._writer.error("TRYAGAIN the channel's group has no leader, retry");
}

/// The leader's half of SPUBLISH: this gateway's own subscribers now, the
/// other registered gateways through the sender thread.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::shard_fan_out(const std::string& channel,
                                                           const std::string& payload)
    -> std::size_t {
    std::size_t receivers = _pubsub.spublish(channel, payload);
    std::vector<std::pair<std::string, std::size_t>> targets;
    {
        std::lock_guard lock(_shard_mu);
        targets = _shard_table.targets(channel, redis_pubsub::shard_table::clock::now());
    }
    const auto self = block_endpoint();
    for (const auto& [endpoint, count] : targets) {
        if (self && endpoint == *self) {
            continue;  // counted above
        }
        if (_pubsub_outbox && _pubsub_outbox->put(channel, payload, endpoint)) {
            receivers += count;
        }
    }
    return receivers;
}

/// `KYTHIRA.DATA SSUBSCRIBE <channel> <lease-ms> <endpoint> <count>` (a
/// gateway registering with this leader; count 0 withdraws) and
/// `KYTHIRA.DATA SPUBLISH <channel> <message>` (a gateway's SPUBLISH).
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_shard_data(session& s, const resp_command& cmd)
    -> std::string {
    const auto sub = resp_to_upper(cmd._argv[1]);
    const auto& channel = cmd._argv[2];
    redis_data_status status{};
    std::optional<node_id_type> hint;
    auto* node = data().local().replica_for(redis_notify::shard_route(channel), status, hint);
    if (node == nullptr || !node->is_leader()) {
        return s._writer.error("ERR not the leader of the channel's group, retry");
    }
    if (sub == "SPUBLISH") {
        if (cmd._argv.size() != 4) {
            return s._writer.error("ERR wrong number of arguments for 'kythira.data spublish'");
        }
        return s._writer.integer(static_cast<std::int64_t>(shard_fan_out(channel, cmd._argv[3])));
    }
    if (cmd._argv.size() != 6) {
        return s._writer.error("ERR wrong number of arguments for 'kythira.data ssubscribe'");
    }
    std::uint64_t lease_ms = 0;
    std::uint64_t count = 0;
    const auto& l = cmd._argv[3];
    const auto& n = cmd._argv[5];
    if (std::from_chars(l.data(), l.data() + l.size(), lease_ms).ec != std::errc{} ||
        lease_ms == 0 || lease_ms > 3600000 ||
        std::from_chars(n.data(), n.data() + n.size(), count).ec != std::errc{}) {
        return s._writer.error("ERR malformed 'kythira.data ssubscribe'");
    }
    std::lock_guard lock(_shard_mu);
    _shard_table.put(channel, cmd._argv[4], count,
                     redis_pubsub::shard_table::clock::now() + std::chrono::milliseconds{lease_ms});
    return s._writer.simple_string("OK");
}

/// Registers this gateway's `count` subscribers of `channel` with its
/// group's leader (0 withdraws); true when the leader took it.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::shard_register(const std::string& channel,
                                                            std::size_t count) -> bool {
    const auto endpoint = block_endpoint();
    const auto leader = data().leader_of(redis_notify::shard_route(channel));
    if (!endpoint || !leader) {
        return false;
    }
    const auto lease = _config._shard_subscription_lease;
    bool ok = false;
    if (*leader == data().self() && !data().remote_for(redis_notify::shard_route(channel))) {
        redis_data_status status{};
        std::optional<node_id_type> hint;
        auto* node = data().local().replica_for(redis_notify::shard_route(channel), status, hint);
        if (node != nullptr && node->is_leader()) {
            std::lock_guard lock(_shard_mu);
            _shard_table.put(channel, *endpoint, count,
                             redis_pubsub::shard_table::clock::now() + lease);
            ok = true;
        }
    } else if (can_call_peers()) {
        if (const auto to = forward_endpoint(*leader)) {
            const auto r =
                exchange({"KYTHIRA.DATA", "SSUBSCRIBE", channel, std::to_string(lease.count()),
                          *endpoint, std::to_string(count)},
                         *to, std::chrono::milliseconds{1000});
            ok = r._kind == exchange_result::kind::answered && r._reply.starts_with("+OK");
        }
    }
    std::lock_guard lock(_shard_regs_mu);
    if (!ok || count == 0) {
        _shard_regs.erase(channel);
    } else {
        _shard_regs[channel] = {*leader, redis_pubsub::shard_table::clock::now(), count};
    }
    return ok;
}

/// One pass of the sender thread: registers what changed, re-registers
/// with a new leader, renews inside the lease, withdraws what this
/// gateway no longer has, and prunes this node's own table.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::shard_renew() -> void {
    const auto now = redis_pubsub::shard_table::clock::now();
    {
        std::lock_guard lock(_shard_mu);
        _shard_table.prune(now);
    }
    const auto interest = _pubsub.shard_interest();
    std::vector<std::pair<std::string, std::size_t>> sends;
    {
        std::lock_guard lock(_shard_regs_mu);
        for (const auto& [channel, count] : interest) {
            auto it = _shard_regs.find(channel);
            if (it == _shard_regs.end() || it->second._count != count ||
                data().leader_of(redis_notify::shard_route(channel)) !=
                    std::optional(it->second._leader) ||
                now - it->second._renewed > _config._shard_subscription_lease / 3) {
                sends.emplace_back(channel, count);
            }
        }
        for (const auto& [channel, reg] : _shard_regs) {
            if (!interest.contains(channel)) {
                sends.emplace_back(channel, 0);
            }
        }
    }
    for (const auto& [channel, count] : sends) {
        (void)shard_register(channel, count);
    }
}

// ---- keyspace notifications (task 30) ------------------------------------------

/// `CONFIG GET|SET|RESETSTAT|REWRITE|HELP` over Redis 7.4's parameter
/// table (task 45, Requirement 45.1; redis_config_params.yaml). A SET is
/// checked as Redis checks it and stored in the catalog group's `setting`
/// section under the parameter's name, in the text CONFIG GET prints, so
/// every node reports and honours the same value; the parameters Kythira
/// honours (the `emulated` class, and `maxclients` and `timeout`) take
/// effect when each node next reads the catalog. `notify-keyspace-events`
/// before the catalog holds it is the daemon's
/// `KYTHIRA_REDIS_NOTIFY_KEYSPACE_EVENTS`, as before.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_config(session& s, const resp_command& cmd)
    -> std::string {
    const auto& a = cmd._argv;
    if (a.size() < 2) {
        return s._writer.error("ERR wrong number of arguments for 'config' command");
    }
    const auto sub = resp_to_upper(a[1]);
    const auto arity = [&](std::string_view lower) {
        return s._writer.error("ERR wrong number of arguments for 'config|" + std::string(lower) +
                               "' command");
    };
    // Redis checks a subcommand's arity before ACL.
    if (sub == "GET" && a.size() < 3) {
        return arity("get");
    }
    if (sub == "SET" && a.size() < 4) {
        return arity("set");
    }
    if ((sub == "RESETSTAT" || sub == "REWRITE" || sub == "HELP") && a.size() != 2) {
        return arity(sub == "HELP" ? "help" : sub == "REWRITE" ? "rewrite" : "resetstat");
    }
    if (sub != "GET" && sub != "SET" && sub != "RESETSTAT" && sub != "REWRITE" && sub != "HELP") {
        return s._writer.error("ERR unknown subcommand '" + a[1] + "'. Try CONFIG HELP.");
    }
    if (auto e = authorize(s, "CONFIG|" + sub, {})) {
        return *e;
    }
    if (sub == "HELP") {
        std::vector<std::string> lines;
        for (const char* line : {
                 "CONFIG <subcommand> [<arg> [value] [opt] ...]. Subcommands are:",
                 "GET <pattern>",
                 "    Return parameters matching the glob-like <pattern> and their values.",
                 "SET <directive> <value>",
                 "    Set the configuration <directive> to <value>.",
                 "RESETSTAT",
                 "    Reset statistics reported by the INFO command.",
                 "REWRITE",
                 "    Rewrite the configuration file.",
                 "HELP",
                 "    Print this help.",
             }) {
            lines.push_back(s._writer.simple_string(line));
        }
        return s._writer.array(lines);
    }
    if (sub == "GET") {
        return config_get(s, std::vector<std::string>(a.begin() + 2, a.end()));
    }
    if (sub == "SET") {
        return config_set(s, cmd);
    }
    if (sub == "RESETSTAT") {
        config_resetstat();
        audit(s, "CONFIG", "RESETSTAT");
        return s._writer.simple_string("OK");
    }
    // REWRITE: Redis writes its file; Kythira's CONFIG SET is already
    // durable in the catalog, so there is nothing left to write.
    return s._writer.simple_string("OK");
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::config_value(const redis_config_param& p,
                                                          const redis_catalog::state* st) const
    -> std::string {
    if (p._name == redis_notify::k_setting) {
        return redis_notify::format_flags(_notify_text_flags.load());
    }
    if (st != nullptr) {
        if (auto v = st->get(redis_catalog::section::setting, p._name)) {
            return *v;
        }
    }
    const auto port_of = [](const std::string& listen) -> std::string {
        const auto colon = listen.rfind(':');
        return listen.empty() || colon == std::string::npos ? "0" : listen.substr(colon + 1);
    };
    const auto& n = p._name;
    if (n == "port") {
        return port_of(_config._listen);
    }
    if (n == "bind") {
        const auto colon = _config._listen.rfind(':');
        return colon == std::string::npos ? std::string{} : _config._listen.substr(0, colon);
    }
    if (n == "tls-port") {
        return port_of(_config._tls_listen);
    }
    if (n == "tls-cert-file") {
        return _config._tls_cert_path;
    }
    if (n == "tls-key-file") {
        return _config._tls_key_path;
    }
    if (n == "tls-ca-cert-file") {
        return _config._tls_ca_path;
    }
    if (n == "enable-debug-command") {
        return _config._enable_debug_command;
    }
    if (n == "tls-auth-clients") {
        return _config._require_client_cert ? "yes" : "no";
    }
    if (n == "maxclients") {
        return std::to_string(_config._max_clients);
    }
    if (n == "timeout") {
        return std::to_string(_config._idle_timeout.count() / 1000);
    }
    if (n == "proto-max-bulk-len") {
        return std::to_string(_config._max_value_bytes);
    }
    if (n == "repl-backlog-size") {
        return std::to_string(_config._repl_backlog_bytes);
    }
    if (n == "cluster-enabled") {
        return _config._cluster_compat_mode ? "yes" : "no";
    }
    if (n == "databases") {
        return std::to_string(const_cast<redis_front_end*>(this)->databases_served());
    }
    if (n == "slowlog-log-slower-than") {
        return std::to_string(_config._slowlog_slower_than_us);
    }
    if (n == "slowlog-max-len") {
        return std::to_string(_config._slowlog_max_len);
    }
    if (n == "latency-monitor-threshold") {
        return std::to_string(_config._latency_monitor_threshold_ms);
    }
    if (n == "dir") {
        std::error_code ec;
        auto cwd = std::filesystem::current_path(ec);
        return ec ? std::string{} : cwd.string();
    }
    return std::string(p._default);
}

/// CONFIG GET: an exact name (no `*`, `?` or `[`) is looked up as typed,
/// hidden parameters included, and answered under the asker's spelling; a
/// pattern matches every other name and alias, case-insensitively. Each
/// parameter answers once per spelling, in the table's order (Redis's is
/// its dictionary's, which no client relies on: the reply is a map).
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::config_get(session& s,
                                                        const std::vector<std::string>& patterns)
    -> std::string {
    refresh_notify_flags(true);
    std::optional<redis_catalog::state> st;
    if (catalog().version() != 0) {
        st = catalog().read(_config._catalog_max_age);
    }
    const auto* state = st ? &*st : nullptr;
    std::vector<std::pair<std::string, const redis_config_param*>> hits;
    const auto seen = [&](std::string_view name, const redis_config_param* p) {
        return std::any_of(hits.begin(), hits.end(), [&](const auto& h) {
            return h.second == p && redis_config::detail::iequal(h.first, name);
        });
    };
    const auto named = [&](const redis_config_param* p) {
        return std::any_of(hits.begin(), hits.end(),
                           [&](const auto& h) { return h.second == p && (h.first == p->_name); });
    };
    for (const auto& pattern : patterns) {
        if (pattern.find_first_of("*?[") == std::string::npos) {
            const auto* p = redis_config::find(k_redis_config_params, pattern);
            if (p != nullptr && !std::any_of(hits.begin(), hits.end(), [&](const auto& h) {
                    return redis_config::detail::iequal(h.first, pattern);
                })) {
                hits.emplace_back(pattern, p);
            }
            continue;
        }
        for (const auto& p : k_redis_config_params) {
            if ((p._flags & redis_config_flag::hidden) != 0 || named(&p)) {
                continue;
            }
            for (const auto name : {p._name, p._alias}) {
                if (!name.empty() && !seen(name, &p) &&
                    redis_glob_match(pattern, std::string(name), true)) {
                    hits.emplace_back(std::string(name), &p);
                }
            }
        }
    }
    std::vector<std::pair<std::string, std::string>> pairs;
    pairs.reserve(hits.size());
    for (const auto& [name, p] : hits) {
        pairs.emplace_back(name, s._writer.bulk(config_value(*p, state)));
    }
    if (s._writer.version() >= 3) {
        return s._writer.map(pairs);
    }
    std::vector<std::string> flat;
    for (auto& [name, value] : pairs) {
        flat.push_back(s._writer.bulk(name));
        flat.push_back(std::move(value));
    }
    return s._writer.array(flat);
}

/// CONFIG SET: every pair is checked before anything is stored, as Redis
/// sets nothing when one value fails, and the first failure answers, in
/// Redis's order (an unknown name, then an immutable or protected one, a
/// name given twice, then each value's own check).
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::config_set(session& s, const resp_command& cmd)
    -> std::string {
    const auto& a = cmd._argv;
    if (a.size() % 2 != 0) {
        return s._writer.error("ERR syntax error");
    }
    const auto failed = [&](std::string_view name, std::string_view why) {
        return s._writer.error("ERR CONFIG SET failed (possibly related to argument '" +
                               std::string(name) + "') - " + std::string(why));
    };
    std::vector<const redis_config_param*> params;
    std::optional<std::string> refusal;
    for (std::size_t i = 2; i < a.size(); i += 2) {
        const auto* p = redis_config::find(k_redis_config_params, a[i]);
        if (p == nullptr) {
            if (!refusal) {
                return s._writer.error(
                    "ERR Unknown option or number of arguments for CONFIG SET - '" + a[i] + "'");
            }
            continue;
        }
        if (refusal) {
            continue;
        }
        // A parameter Redis could change but a Kythira node cannot (its
        // listener, its files) answers as an immutable one, after Redis's
        // own protected refusal (enable-protected-configs is `no`).
        const bool immutable = (p->_flags & redis_config_flag::immutable) != 0;
        const bool guarded = (p->_flags & redis_config_flag::protected_) != 0;
        if (immutable || (!guarded && !p->_settable)) {
            refusal = failed(a[i], "can't set immutable config");
        } else if (guarded) {
            refusal = failed(a[i], "can't set protected config");
        } else if (std::find(params.begin(), params.end(), p) != params.end()) {
            refusal = failed(a[i], "duplicate parameter");
        }
        params.push_back(p);
    }
    if (refusal) {
        return *refusal;
    }
    refresh_notify_flags(true);
    std::optional<redis_catalog::state> st;
    if (catalog().version() != 0) {
        st = catalog().read(_config._catalog_max_age);
    }
    redis_catalog::batch b;
    std::string audit_text = "SET";
    for (std::size_t i = 0; i < params.size(); ++i) {
        const auto& p = *params[i];
        const auto current = config_value(p, st ? &*st : nullptr);
        auto c = redis_config::check(p, a[2 + 2 * i + 1], current);
        if (!c._value) {
            return failed(p._name, c._error);
        }
        audit_text += " " + std::string(p._name) + " " +
                      ((p._flags & redis_config_flag::sensitive) != 0 ? "(redacted)" : *c._value);
        b._ops.emplace_back(redis_catalog::put_op{redis_catalog::section::setting,
                                                  std::string(p._name), std::move(*c._value)});
    }
    audit(s, "CONFIG", audit_text);
    auto r = catalog().write(b);
    if (r.index() == 1) {
        return s._writer.error(std::get<1>(r));
    }
    if (!std::get<0>(r)._unconfirmed.empty()) {
        std::string names;
        for (const auto& n : std::get<0>(r)._unconfirmed) {
            names += (names.empty() ? "" : ", ") + n;
        }
        refresh_notify_flags(true);
        return s._writer.error("TRYAGAIN the setting applied but these nodes did not confirm it: " +
                               names);
    }
    refresh_notify_flags(true);
    return s._writer.simple_string("OK");
}

/// CONFIG RESETSTAT: this node's counters, as Redis's resetServerStats,
/// resetCommandTableStats and resetErrorTableStats reset them (the slow
/// log and the latency monitor have their own RESET).
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::config_resetstat() -> void {
    for (auto* c : {&_stats._hits, &_stats._misses, &_stats._expirations, &_stats._evictions,
                    &_stats._commands, &_stats._connections_accepted, &_stats._connections_rejected,
                    &_stats._bytes_in, &_stats._bytes_out}) {
        c->store(0);
    }
    for (auto& t : _command_tallies) {
        t._calls.store(0);
        t._usec.store(0);
        t._rejected.store(0);
        t._failed.store(0);
        t._histogram.clear();
    }
    std::lock_guard lock(_errorstats_mutex);
    _errorstats.clear();
}

/// Reads the flags again when the catalog moved on (or `force`): the
/// catalog's setting, else the configured default.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::refresh_notify_flags(bool force) -> void {
    auto& cat = catalog();
    const auto version = cat.version();
    std::lock_guard lock(_notify_mu);
    if (!force && version == _notify_catalog_seen) {
        return;
    }
    _notify_catalog_seen = version;
    std::optional<redis_catalog::state> st;
    if (version != 0) {
        st = cat.read(_config._catalog_max_age);
    }
    std::optional<std::string> text;
    if (st) {
        text = st->get(redis_catalog::section::setting, std::string(redis_notify::k_setting));
    }
    if (!text) {
        text = _config._notify_keyspace_events;
    }
    const auto flags = redis_notify::parse_flags(*text).value_or(0);
    // Stored only when something can be emitted, so the write path's
    // single check stays false for settings such as "K" alone.
    _notify_flags = redis_notify::active(flags) ? flags : 0;
    _notify_text_flags = flags;
    // The CONFIG SET parameters Kythira honours, from the same read.
    const auto number = [&](std::string_view name, auto fallback) {
        using T = decltype(fallback);
        if (st) {
            if (const auto v = st->get(redis_catalog::section::setting, name)) {
                T out{};
                const auto* end = v->data() + v->size();
                if (auto [p, ec] = std::from_chars(v->data(), end, out);
                    ec == std::errc{} && p == end) {
                    return out;
                }
            }
        }
        return fallback;
    };
    _live._slowlog_slower_than_us =
        number("slowlog-log-slower-than", _config._slowlog_slower_than_us);
    _live._slowlog_max_len =
        number("slowlog-max-len", static_cast<std::uint64_t>(_config._slowlog_max_len));
    _live._latency_monitor_threshold_ms =
        number("latency-monitor-threshold", _config._latency_monitor_threshold_ms);
    _live._max_clients = number("maxclients", static_cast<std::uint64_t>(_config._max_clients));
    _live._idle_timeout_ms =
        number("timeout", static_cast<std::int64_t>(_config._idle_timeout.count() / 1000)) * 1000;
    if (!st || !st->get(redis_catalog::section::setting, "timeout")) {
        _live._idle_timeout_ms = static_cast<std::int64_t>(_config._idle_timeout.count());
    }
    // Memory policies (task 47): CONFIG SET prints maxmemory in bytes.
    _live._maxmemory = number("maxmemory", std::uint64_t{0});
    auto policy = redis_memory::policy::noeviction;
    if (st) {
        if (const auto v = st->get(redis_catalog::section::setting, "maxmemory-policy")) {
            policy = redis_memory::parse(*v).value_or(redis_memory::policy::noeviction);
        }
    }
    _live._maxmemory_policy = policy;
    _live._maxmemory_samples = number("maxmemory-samples", std::int64_t{5});
    _live._lfu_log_factor = number("lfu-log-factor", std::int64_t{10});
    _live._lfu_decay_time = number("lfu-decay-time", std::int64_t{1});
}

/// Reads the pause again when the catalog moved on (or `force`).
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::refresh_client_pause(bool force) -> void {
    auto& cat = catalog();
    const auto version = cat.version();
    std::lock_guard lock(_pause_mu);
    if (!force && version == _pause_catalog_seen) {
        return;
    }
    _pause_catalog_seen = version;
    std::optional<redis_client_pause::record> pause;
    if (version != 0) {
        if (const auto st = cat.read(_config._catalog_max_age)) {
            if (const auto text = st->get(redis_catalog::section::setting,
                                          std::string(redis_client_pause::k_setting))) {
                pause = redis_client_pause::parse(*text);
            }
        }
    }
    _pause_all.store(pause && pause->_mode == redis_client_pause::mode::all);
    _pause_until_ms.store(pause ? pause->_until_ms : 0);
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::client_pause_wait(const session& s,
                                                               const resp_command& cmd)
    -> std::chrono::milliseconds {
    const auto until = _pause_until_ms.load();
    if (until == 0 || s._internal || cmd._argv.empty()) {
        return std::chrono::milliseconds{0};
    }
    const auto now = static_cast<std::int64_t>(now_ms());
    if (until <= now) {
        return std::chrono::milliseconds{0};
    }
    const redis_client_pause::record pause{
        until, _pause_all.load() ? redis_client_pause::mode::all : redis_client_pause::mode::write};
    const auto upper = resp_to_upper(cmd._argv[0]);
    bool queued_write = false;
    if (s._in_multi && upper == "EXEC") {
        queued_write = std::ranges::any_of(s._queued, [](const resp_command& q) {
            return !q._argv.empty() && redis_client_pause::may_write(resp_to_upper(q._argv[0]));
        });
    }
    if (!redis_client_pause::holds(pause, now, upper, s._in_multi, queued_write)) {
        return std::chrono::milliseconds{0};
    }
    return std::chrono::milliseconds{until - now};
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::client_pause(session& s, const resp_command& cmd,
                                                          bool pause) -> std::string {
    redis_catalog::batch b;
    std::string what = "UNPAUSE";
    if (pause) {
        auto parsed = redis_client_pause::parse_request(cmd._argv);
        if (parsed.index() == 1) {
            return s._writer.error(std::get<1>(parsed));
        }
        const auto& r = std::get<0>(parsed);
        const auto now = static_cast<std::int64_t>(now_ms());
        std::optional<redis_client_pause::record> current;
        if (const auto st = catalog().read(_config._catalog_max_age)) {
            if (const auto text = st->get(redis_catalog::section::setting,
                                          std::string(redis_client_pause::k_setting))) {
                current = redis_client_pause::parse(*text);
            }
        }
        const auto next = redis_client_pause::merge(
            current, redis_client_pause::record{now + r._timeout_ms, r._mode}, now);
        b._ops.emplace_back(redis_catalog::put_op{redis_catalog::section::setting,
                                                  std::string(redis_client_pause::k_setting),
                                                  redis_client_pause::format(next)});
        what = "PAUSE " + std::to_string(r._timeout_ms) + " " +
               std::string(redis_client_pause::mode_name(r._mode));
    } else {
        b._ops.emplace_back(redis_catalog::delete_op{redis_catalog::section::setting,
                                                     std::string(redis_client_pause::k_setting)});
    }
    audit(s, "CLIENT", what);
    auto w = catalog().write(b);
    refresh_client_pause(true);
    if (w.index() == 1) {
        return s._writer.error(std::get<1>(w));
    }
    if (!std::get<0>(w)._unconfirmed.empty()) {
        std::string names;
        for (const auto& n : std::get<0>(w)._unconfirmed) {
            names += (names.empty() ? "" : ", ") + n;
        }
        return s._writer.error("TRYAGAIN the pause applied but these nodes did not confirm it: " +
                               names);
    }
    return s._writer.simple_string("OK");
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::notify_committed(const std::vector<std::byte>& entry,
                                                              const std::vector<std::byte>& result)
    -> void {
    if (!_pubsub_outbox) {
        return;
    }
    if (is_redis_fenced_record(entry)) {
        try {
            const auto inner = redis_unfenced(entry);
            notify_committed(std::vector<std::byte>(inner.begin(), inner.end()), result);
        } catch (const std::exception&) {
        }
        return;
    }
    std::vector<redis_notify::event> events;
    std::vector<std::string> maybe;
    try {
        if (is_redis_kv_v3_record(entry)) {
            if (peek_redis_kv_opcode(entry) != redis_kv_opcode::exec) {
                return;
            }
            const auto record = decode_redis_kv_v3_command(entry);
            const auto* exec = std::get_if<redis_kv_exec_command>(&record);
            if (exec == nullptr) {
                return;
            }
            const auto reply = decode_redis_reply(result);
            const auto id = static_cast<redis_command_id>(exec->_command_id);
            events = redis_notify::events_of(id, exec->_args, exec->_now_ms, reply);
            maybe = redis_notify::may_empty(id, exec->_args, reply);
        } else {
            const auto decoded = decode_redis_kv_command(entry);
            if (const auto* set = std::get_if<redis_kv_set_command>(&decoded)) {
                events.push_back({redis_notify::string, "set", set->_key});
                if (set->_expire_at_ms != 0) {
                    events.push_back({redis_notify::generic, "expire", set->_key});
                }
            } else if (const auto* del = std::get_if<redis_kv_del_command>(&decoded)) {
                if (!result.empty() && result[0] == std::byte{1}) {
                    events.push_back({redis_notify::generic, "del", del->_key});
                }
            }
        }
    } catch (const std::exception&) {
        return;  // a record that names no key, or a reply of another shape
    }
    for (const auto& key : maybe) {
        redis_data_status status{};
        std::optional<node_id_type> hint;
        auto* node = data().local().replica_for(key, status, hint);
        if (node == nullptr) {
            continue;
        }
        const bool present = node->with_state_machine([&key](auto& sm) {
            return static_cast<bool>(redis_gateway_detail::kv_of(sm).lookup(key));
        });
        if (!present) {
            events.push_back({redis_notify::generic, "del", key});
        }
    }
    notify_publish(events);
}

template<typename Host, typename Logger, typename Metrics>
template<typename Desc>
auto redis_front_end<Host, Logger, Metrics>::propose_oom_budget(const group_id_type& group,
                                                                const Desc& desc,
                                                                std::uint64_t budget,
                                                                std::uint64_t bytes,
                                                                std::uint64_t now) -> std::size_t {
    auto* node = data().local_replica(group);
    if (node == nullptr) {
        return 0;
    }
    const auto current = node->with_state_machine([](auto& sm) -> std::optional<std::uint64_t> {
        const auto& kv = redis_gateway_detail::kv_of(sm);
        if constexpr (requires { kv.oom_budget(); }) {
            if (kv.format_level() >= k_redis_memory_level) {
                return kv.oom_budget();
            }
        }
        return std::nullopt;  // the group has not passed level 14
    });
    if (!current || !redis_memory::budget_moved(*current, budget, bytes)) {
        return 0;
    }
    // The record names the group's first key, so it routes to the group.
    auto record = make_redis_exec_record(
        data().key_in(desc), static_cast<std::uint16_t>(redis_command_id::kythira_maxmemory),
        {std::to_string(budget)}, now, false, false);
    try {
        auto f = data().propose_to(group, desc.epoch(), encode_redis_kv_command(record),
                                   _config._command_timeout);
        if (f.wait(_config._command_timeout)) {
            (void)std::move(f).get();
            return 1;
        }
    } catch (const std::exception& e) {
        _logger.log(log_level::debug, "redis gateway: maxmemory budget proposal failed",
                    {{"error", e.what()}});
    }
    return 0;
}

template<typename Host, typename Logger, typename Metrics>
template<typename Desc>
auto redis_front_end<Host, Logger, Metrics>::sweep_expired_fields(const group_id_type& group,
                                                                  const Desc& desc,
                                                                  std::uint64_t now)
    -> std::size_t {
    auto* node = data().local_replica(group);
    if (node == nullptr) {
        return 0;
    }
    auto fields = node->with_state_machine([&](auto& sm) {
        const auto& kv = redis_gateway_detail::kv_of(sm);
        std::vector<redis_expired_field> out;
        if constexpr (requires { kv.collect_expired_fields(now, std::size_t{0}); }) {
            if (kv.format_level() < k_redis_hash_ttl_level) {
                return out;
            }
            out = kv.collect_expired_fields(now, _config._sweep_batch);
            if constexpr (k_transactional) {
                // A key a transaction holds is the transaction's to finish.
                std::erase_if(out,
                              [&sm](const auto& e) { return sm.intent_on(e._key).has_value(); });
            }
        }
        return out;
    });
    std::size_t proposals = 0;
    std::vector<redis_notify::event> events;
    std::vector<std::string> emptied;
    for (std::size_t i = 0; i < fields.size();) {
        const auto& key = fields[i]._key;
        std::vector<std::string> args{key};
        for (; i < fields.size() && fields[i]._key == key; ++i) {
            args.push_back(std::to_string(fields[i]._deadline));
            args.push_back(fields[i]._field);
        }
        auto record = make_redis_exec_record(
            key, static_cast<std::uint16_t>(redis_command_id::kythira_hexpired), std::move(args),
            now, false, false);
        try {
            auto f = data().propose_to(group, desc.epoch(), encode_redis_kv_command(record),
                                       _config._command_timeout);
            if (!f.wait(_config._command_timeout)) {
                continue;
            }
            const auto result = std::move(f).get();
            ++proposals;
            if (result.size() == 1) {
                continue;  // an apply status (refused before the gate), no reply
            }
            const auto reply = decode_redis_reply(result);
            if (reply._kind == redis_reply_kind::integer && reply._integer > 0) {
                _stats._expirations += static_cast<std::uint64_t>(reply._integer);
                emit("redis.expirations", "field_sweep", reply._integer);
                if (_track_registrations.load(std::memory_order_relaxed) != 0) {
                    const std::vector<std::string> changed{key};
                    note_tracked(&changed, 0);
                }
                events.push_back({redis_notify::hash, "hexpired", key});
                emptied.push_back(key);
            }
        } catch (const std::exception& e) {
            _logger.log(log_level::debug, "redis gateway: field sweep proposal failed",
                        {{"error", e.what()}});
        }
    }
    if (_notify_flags.load(std::memory_order_relaxed) != 0 && !events.empty()) {
        notify_publish(events);
        // The last field gone takes the key, as Redis's `del` after it.
        notify_gone(group, emptied, redis_notify::generic, "del");
    }
    return proposals;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::notify_gone(const group_id_type& group,
                                                         const std::vector<std::string>& keys,
                                                         std::uint32_t cls, std::string_view name)
    -> void {
    auto* node = data().local_replica(group);
    if (node == nullptr || !_pubsub_outbox) {
        return;
    }
    std::vector<redis_notify::event> events;
    node->with_state_machine([&](auto& sm) {
        auto& kv = redis_gateway_detail::kv_of(sm);
        for (const auto& key : keys) {
            if (!kv.lookup(key)) {
                events.push_back({cls, std::string(name), key});
            }
        }
    });
    notify_publish(events);
}

/// Publishes events as Redis does: `__keyspace@0__:<key>` with the event's
/// name and `__keyevent@0__:<event>` with the key, as classic messages to
/// every gateway, and the keyspace channel also to the gateways registered
/// with this leader for it as a shard channel.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::notify_publish(
    const std::vector<redis_notify::event>& events) -> void {
    const auto flags = _notify_flags.load(std::memory_order_relaxed);
    const auto db = current_database();
    for (const auto& e : events) {
        if ((flags & e._class) == 0) {
            continue;
        }
        if ((flags & redis_notify::keyspace) != 0) {
            const auto channel = redis_notify::keyspace_channel(e._key, db);
            (void)_pubsub.publish(channel, e._name);
            (void)_pubsub_outbox->put(channel, e._name);
            (void)shard_fan_out(channel, e._name);
        }
        if ((flags & redis_notify::keyevent) != 0) {
            const auto channel = redis_notify::keyevent_channel(e._name, db);
            (void)_pubsub.publish(channel, e._key);
            (void)_pubsub_outbox->put(channel, e._key);
        }
        ++_stats._notify_events;
    }
}

// ---- replicated ACL (task 31) ----------------------------------------------------

namespace redis_acl_wire {

/// The catalog setting that records the first start's import, so a
/// cluster whose users were all deleted later does not import the file
/// again on a restart (Requirement 33.3).
inline constexpr std::string_view k_imported = "kythira-acl-imported";

}  // namespace redis_acl_wire

/// Installs the catalog's users when its version moved (or `force`); on
/// the first start of a cluster whose catalog never imported an ACL,
/// imports the ACL file first. Before the cluster has a catalog the file's
/// table stays in force.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::acl_sync(bool force, bool may_import) -> void {
    if (!_config._replicated_acl) {
        return;
    }
    auto& cat = catalog();
    const auto version = cat.version();
    std::unique_lock lock(_acl_sync_mu);
    if (version == 0 || (!force && version == _acl_catalog_seen)) {
        return;
    }
    auto st = cat.read(_config._catalog_max_age);
    if (!st) {
        return;
    }
    if (!st->get(redis_catalog::section::setting, std::string(redis_acl_wire::k_imported))) {
        if (!may_import) {
            return;  // the file's table stays until the import has run
        }
        // First start: the file's users, the internal user left out (each
        // node adds its own from the secret).
        redis_catalog::batch b;
        b._expect = st->_version;
        std::size_t imported = 0;
        if (!_config._acl_file.empty() && st->list(redis_catalog::section::user).empty()) {
            try {
                std::ifstream in(_config._acl_file, std::ios::binary);
                std::ostringstream text;
                text << in.rdbuf();
                for (const auto& u : redis_acl::parse(text.str())) {
                    if (u._name != _config._internal_user) {
                        b._ops.emplace_back(redis_catalog::put_op{
                            redis_catalog::section::user, u._name, redis_acl_admin::user_line(u)});
                        ++imported;
                    }
                }
            } catch (const std::exception& e) {
                _logger.log(log_level::error,
                            "redis acl: the ACL file cannot be imported into the catalog",
                            {{"file", _config._acl_file}, {"error", e.what()}});
                return;
            }
        }
        b._ops.emplace_back(redis_catalog::put_op{redis_catalog::section::setting,
                                                  std::string(redis_acl_wire::k_imported), "1"});
        lock.unlock();  // the write waits for every node, this one included
        auto r = cat.write(b);
        if (r.index() == 0 &&
            std::get<0>(r)._result._status == redis_catalog::apply_status::changed) {
            _logger.log(log_level::info, "redis acl: imported the ACL file into the catalog",
                        {{"file", _config._acl_file}, {"users", std::to_string(imported)}});
        }
        lock.lock();
        st = cat.read(std::chrono::milliseconds{0});
        if (!st) {
            return;
        }
    }
    std::string text;
    for (const auto& [name, line] : st->list(redis_catalog::section::user)) {
        if (name != _config._internal_user) {
            text += line + "\n";
        }
    }
    // The internal user is each node's own, made from the secret.
    if (const auto* internal = _acl.snapshot()->find(_config._internal_user)) {
        text += redis_acl_admin::user_line(*internal) + "\n";
    }
    try {
        const auto users = _acl.reload(text);
        _acl_catalog_seen = st->_version;
        _acl_generation.fetch_add(1, std::memory_order_release);
        if (!_acl_announced) {
            _acl_announced = true;
            _logger.log(log_level::info,
                        "redis acl: users come from the catalog; the ACL file is not read "
                        "again (ACL LOAD imports it)",
                        {{"users", std::to_string(users)}, {"file", _config._acl_file}});
        }
    } catch (const std::exception& e) {
        _logger.log(log_level::error, "redis acl: the catalog's users do not parse; kept the table",
                    {{"error", e.what()}, {"version", std::to_string(st->_version)}});
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::acl_watch_file() -> void {
    if (!_config._replicated_acl || _config._acl_file.empty()) {
        return;
    }
    std::error_code ec;
    const auto when = std::filesystem::last_write_time(_config._acl_file, ec);
    const std::int64_t ticks = ec ? 0 : static_cast<std::int64_t>(when.time_since_epoch().count());
    std::lock_guard lock(_acl_sync_mu);
    const bool changed = _acl_file_mtime >= 0 && ticks != _acl_file_mtime;
    _acl_file_mtime = ticks;
    // Once the catalog holds the users the file is only ACL LOAD's input;
    // before the import it is still the table, so a change then is no news.
    if (changed && _acl_announced) {
        _logger.log(log_level::warning,
                    "redis acl: the ACL file changed; the users come from the catalog, so "
                    "nothing changes until ACL LOAD imports it",
                    {{"file", _config._acl_file}});
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::acl_write(
    const std::function<std::string(std::map<std::string, std::string>&, redis_catalog::batch&)>&
        edit) -> std::string {
    auto& cat = catalog();
    for (int attempt = 0; attempt < 5; ++attempt) {
        const auto st = cat.read(std::chrono::milliseconds{0});
        if (!st) {
            return "ERR this cluster has no catalog yet (KYTHIRA.FORMAT UPGRADE " +
                   std::to_string(redis_catalog::k_redis_catalog_level) + ")";
        }
        // A change before the first start's import would leave the
        // import nothing to do (the user section is no longer empty) and
        // the file's users would be lost: import first.
        if (!st->get(redis_catalog::section::setting, std::string(redis_acl_wire::k_imported))) {
            if (attempt > 0) {
                return "ERR the ACL file has not been imported into the catalog yet; see the log";
            }
            acl_sync(true);
            continue;
        }
        std::map<std::string, std::string> users;
        for (auto& [name, line] : st->list(redis_catalog::section::user)) {
            users.emplace(name, line);
        }
        redis_catalog::batch b;
        b._expect = st->_version;
        if (auto why = edit(users, b); !why.empty()) {
            return why;
        }
        if (b._ops.empty()) {
            return {};
        }
        // The whole table must parse, as every node will parse it.
        std::string text;
        for (const auto& [name, line] : users) {
            text += line + "\n";
        }
        try {
            (void)redis_acl::parse(text);
        } catch (const std::exception& e) {
            return std::string("ERR ") + e.what();
        }
        auto r = cat.write(b);
        if (r.index() == 1) {
            return std::get<1>(r);
        }
        const auto& out = std::get<0>(r);
        if (out._result._status == redis_catalog::apply_status::conflict) {
            continue;
        }
        acl_sync(true);
        if (!out._unconfirmed.empty()) {
            std::string names;
            for (const auto& n : out._unconfirmed) {
                names += (names.empty() ? "" : ", ") + n;
            }
            return "TRYAGAIN the change applied but these nodes did not confirm it: " + names;
        }
        return {};
    }
    return "ERR the catalog kept changing under the ACL write, retry";
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::acl_log_reply(session& s, std::size_t count)
    -> std::string {
    const auto now =
        static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                       std::chrono::system_clock::now().time_since_epoch())
                                       .count());
    std::vector<std::string> rows;
    for (const auto& e : _acl_log.entries(count)) {
        char age[32];
        (void)std::snprintf(age, sizeof age, "%.3f",
                            static_cast<double>(now - e._created_ms) / 1000.0);
        std::vector<std::pair<std::string, std::string>> f{
            {"count", s._writer.integer(static_cast<std::int64_t>(e._count))},
            {"reason", s._writer.bulk(e._reason)},
            {"context", s._writer.bulk(e._context)},
            {"object", s._writer.bulk(e._object)},
            {"username", s._writer.bulk(e._username)},
            {"age-seconds", s._writer.bulk(age)},
            {"client-info", s._writer.bulk(e._client_info)},
            {"entry-id", s._writer.integer(static_cast<std::int64_t>(e._entry_id))},
            {"timestamp-created", s._writer.integer(static_cast<std::int64_t>(e._created_ms))},
            {"timestamp-last-updated",
             s._writer.integer(static_cast<std::int64_t>(e._updated_ms))}};
        // map() writes the keys and flattens for RESP2.
        rows.push_back(s._writer.map(f));
    }
    return s._writer.array(rows);
}

/// `ACL`: Redis's subcommands. Reads answer from this node's table in
/// either mode; changes need the replicated ACL, where they are catalog
/// writes that every node applies before the reply.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_acl(session& s, const resp_command& cmd)
    -> std::string {
    const auto& a = cmd._argv;
    if (a.size() < 2) {
        return s._writer.error("ERR wrong number of arguments for 'acl' command");
    }
    if (!s._identity) {
        return s._writer.error("NOAUTH Authentication required.");
    }
    const auto sub = resp_to_upper(a[1]);
    const auto wrong = [&] {
        return s._writer.error("ERR wrong number of arguments for 'acl|" +
                               redis_acl_admin::lower(a[1]) + "' command");
    };
    // Redis lets any user ask these.
    if (sub == "WHOAMI") {
        return a.size() == 2 ? s._writer.bulk(s._identity->_user) : wrong();
    }
    if (sub == "GENPASS") {
        if (a.size() > 3) {
            return wrong();
        }
        std::size_t bits = 256;
        if (a.size() == 3) {
            const auto& b = a[2];
            if (std::from_chars(b.data(), b.data() + b.size(), bits).ec != std::errc{} ||
                bits == 0 || bits > 4096) {
                return s._writer.error(
                    "ERR ACL GENPASS argument must be the number of bits for the output "
                    "password, a positive number up to 4096");
            }
        }
        return s._writer.bulk(redis_acl_admin::genpass(bits));
    }
    if (sub == "CAT") {
        if (a.size() > 3) {
            return wrong();
        }
        std::vector<std::string> out;
        if (a.size() == 2) {
            for (const auto& n : redis_acl_admin::category_names()) {
                out.push_back(s._writer.bulk(n));
            }
            return s._writer.array(out);
        }
        const auto bits = parse_redis_acl_category(redis_acl_admin::lower(a[2]));
        if (!bits) {
            return s._writer.error("ERR Unknown category '" + a[2] + "'");
        }
        for (const auto& c : k_redis_commands) {
            if (c.status == redis_command_status::shipped && (c.acl_categories & *bits) != 0) {
                out.push_back(s._writer.bulk(redis_acl_admin::lower(std::string(c.name))));
            }
        }
        return s._writer.array(out);
    }
    if (sub == "HELP" && a.size() == 2) {
        std::vector<std::string> lines;
        for (const char* line :
             {"ACL <subcommand> [<arg> [value] [opt] ...]. Subcommands are:", "CAT [<category>]",
              "DELUSER <username> [<username> ...]", "DRYRUN <username> <command> [<arg> ...]",
              "GETUSER <username>", "LIST", "USERS", "SAVE", "LOAD", "LOG [<count> | RESET]",
              "SETUSER <username> <attribute> [<attribute> ...]", "WHOAMI", "GENPASS [<bits>]",
              "HELP"}) {
            lines.push_back(s._writer.simple_string(line));
        }
        return s._writer.array(lines);
    }
    if (auto e = authorize(s, "ACL", {})) {
        return *e;
    }
    const auto table = _acl.snapshot();
    const auto visible = [&](const redis_acl_user& u) { return u._name != _config._internal_user; };
    if (sub == "USERS" || sub == "LIST") {
        if (a.size() != 2) {
            return wrong();
        }
        std::vector<const redis_acl_user*> users;
        for (const auto& u : table->users()) {
            if (visible(u)) {
                users.push_back(&u);
            }
        }
        std::ranges::sort(users, {}, &redis_acl_user::_name);
        std::vector<std::string> out;
        for (const auto* u : users) {
            out.push_back(
                s._writer.bulk(sub == "USERS" ? u->_name : redis_acl_admin::user_line(*u)));
        }
        return s._writer.array(out);
    }
    if (sub == "GETUSER") {
        if (a.size() != 3) {
            return wrong();
        }
        const auto* u = table->find(a[2]);
        if (u == nullptr || !visible(*u)) {
            return s._writer.null();
        }
        std::vector<std::string> flags{s._writer.bulk(u->_enabled ? "on" : "off")};
        if (u->_secret.empty()) {
            flags.push_back(s._writer.bulk("nopass"));
        }
        std::vector<std::string> passwords;
        if (!u->_secret.empty()) {
            passwords.push_back(s._writer.bulk(u->_secret));
        }
        std::vector<std::pair<std::string, std::string>> f{
            {"flags", s._writer.array(flags)},
            {"passwords", s._writer.array(passwords)},
            {"commands", s._writer.bulk(redis_acl_admin::commands_text(*u))},
            {"keys", s._writer.bulk(redis_acl_admin::keys_text(*u))},
            {"channels", s._writer.bulk(redis_acl_admin::channels_text(*u))},
            {"selectors", s._writer.array({})}};
        return s._writer.map(f);  // flattened for RESP2
    }
    if (sub == "DRYRUN") {
        if (a.size() < 4) {
            return wrong();
        }
        const auto* u = table->find(a[2]);
        if (u == nullptr || !visible(*u)) {
            return s._writer.error("ERR User '" + a[2] + "' not found");
        }
        const auto name = resp_to_upper(a[3]);
        const auto* info = find_redis_command(name);
        if (info == nullptr || info->status != redis_command_status::shipped) {
            return s._writer.error("ERR Command '" + a[3] + "' not found");
        }
        const auto id = redis_identity_of(*u);
        if (!redis_acl::command_allowed(id, name)) {
            return s._writer.bulk("User " + u->_name + " has no permissions to run the '" +
                                  redis_acl_admin::lower(a[3]) + "' command");
        }
        // The registry's key positions, counted from the command name.
        if (info->first_key > 0) {
            const auto args = static_cast<std::int64_t>(a.size() - 3);
            const std::int64_t first_key{info->first_key};
            const std::int64_t last_key{info->last_key};
            const std::int64_t key_step{info->step};
            const std::int64_t last = last_key < 0 ? args + last_key : last_key;
            const std::int64_t step = key_step > 0 ? key_step : 1;
            for (std::int64_t i = first_key; i <= last && i < args; i += step) {
                const auto& key = a[static_cast<std::size_t>(3 + i)];
                if (!redis_acl::key_permits(id, key, redis_command_key_access(name))) {
                    return s._writer.bulk("User " + u->_name +
                                          " has no permissions to access the '" + key + "' key");
                }
            }
        }
        return s._writer.simple_string("OK");
    }
    if (sub == "LOG") {
        if (a.size() > 3) {
            return wrong();
        }
        if (a.size() == 3 && resp_to_upper(a[2]) == "RESET") {
            _acl_log.reset();
            return s._writer.simple_string("OK");
        }
        std::size_t count = 10;
        if (a.size() == 3 &&
            std::from_chars(a[2].data(), a[2].data() + a[2].size(), count).ec != std::errc{}) {
            return s._writer.error("ERR value is out of range, must be positive");
        }
        return acl_log_reply(s, count);
    }
    const bool change = sub == "SETUSER" || sub == "DELUSER" || sub == "LOAD" || sub == "SAVE";
    if (!change) {
        return s._writer.error("ERR unknown subcommand '" + a[1] + "'. Try ACL HELP.");
    }
    if (!_config._replicated_acl) {
        if (sub == "LOAD" && a.size() == 2) {
            // The file is the table: read it again, as Redis does.
            if (_config._acl_file.empty()) {
                return s._writer.error(
                    "ERR This Redis instance is not configured to use an ACL file. You may "
                    "want to specify users via the ACL SETUSER command and then issue a "
                    "CONFIG REWRITE (assuming you have a Redis configuration file set) in "
                    "order to store users in the Redis configuration.");
            }
            try {
                std::ifstream in(_config._acl_file, std::ios::binary);
                std::ostringstream text;
                text << in.rdbuf();
                auto all = text.str();
                if (const auto* internal = table->find(_config._internal_user)) {
                    all += "\n" + redis_acl_admin::user_line(*internal) + "\n";
                }
                (void)_acl.reload(all);
            } catch (const std::exception& e) {
                return s._writer.error(std::string("ERR ") + e.what());
            }
            audit(s, "ACL", "LOAD (file)");
            return s._writer.simple_string("OK");
        }
        return s._writer.error("ERR ACL " + sub +
                               " needs the replicated ACL (KYTHIRA_REDIS_ACL_MODE=catalog); "
                               "this node reads the ACL file");
    }
    if (sub == "SETUSER") {
        if (a.size() < 3) {
            return wrong();
        }
        const auto& name = a[2];
        if (name == _config._internal_user || name.empty() || name == "nopass") {
            return s._writer.error("ERR the user '" + name + "' cannot be changed with ACL");
        }
        const std::vector<std::string> rules(a.begin() + 3, a.end());
        const redis_acl_admin::setuser_options opt{._allow_sha256 = _config._acl_allow_sha256,
                                                   ._iterations = _config._acl_hash_iterations};
        // Hash a new password once, outside the retry loop.
        std::optional<redis_acl_user> edited;
        auto why = acl_write([&](auto& users, redis_catalog::batch& b) -> std::string {
            redis_acl_user u = redis_acl_admin::new_user(name);
            if (auto it = users.find(name); it != users.end()) {
                auto parsed = redis_acl::parse(it->second);
                u = parsed.at(0);
            }
            if (!edited || edited->_name != name) {
                if (auto e = redis_acl_admin::setuser(u, rules, opt); !e.empty()) {
                    return e;
                }
                edited = u;
            } else {
                // A retry: apply the rules again to the newer user, reusing
                // the hashed secret when a > rule set one.
                const auto secret = edited->_secret;
                if (auto e = redis_acl_admin::setuser(u, rules, opt); !e.empty()) {
                    return e;
                }
                if (std::ranges::any_of(rules, [](const auto& r) { return r.starts_with('>'); })) {
                    u._secret = secret;
                }
            }
            const auto line = redis_acl_admin::user_line(u);
            users[name] = line;
            b._ops.emplace_back(redis_catalog::put_op{redis_catalog::section::user, name, line});
            return {};
        });
        if (!why.empty()) {
            return s._writer.error(why);
        }
        audit(s, "ACL", "SETUSER " + name);
        return s._writer.simple_string("OK");
    }
    if (sub == "DELUSER") {
        if (a.size() < 3) {
            return wrong();
        }
        std::int64_t removed = 0;
        auto why = acl_write([&](auto& users, redis_catalog::batch& b) -> std::string {
            removed = 0;
            for (std::size_t i = 2; i < a.size(); ++i) {
                if (a[i] == _config._internal_user) {
                    return "ERR the user '" + a[i] + "' cannot be changed with ACL";
                }
                if (users.erase(a[i]) != 0) {
                    ++removed;
                    b._ops.emplace_back(
                        redis_catalog::delete_op{redis_catalog::section::user, a[i]});
                }
            }
            return {};
        });
        if (!why.empty()) {
            return s._writer.error(why);
        }
        audit(s, "ACL", "DELUSER " + std::to_string(removed));
        return s._writer.integer(removed);
    }
    if (a.size() != 2) {
        return wrong();
    }
    if (_config._acl_file.empty()) {
        return s._writer.error("ERR There is no ACL file configured (KYTHIRA_REDIS_ACL_FILE)");
    }
    if (sub == "SAVE") {
        // The catalog's users as an ACL file, written whole then renamed,
        // so a reader never sees half of it.
        std::string text = "# Kythira ACL, saved by ACL SAVE from the catalog\n";
        std::vector<const redis_acl_user*> users;
        for (const auto& u : table->users()) {
            if (visible(u)) {
                users.push_back(&u);
            }
        }
        std::ranges::sort(users, {}, &redis_acl_user::_name);
        for (const auto* u : users) {
            text += redis_acl_admin::user_line(*u) + "\n";
        }
        const auto tmp = _config._acl_file + ".tmp";
        {
            std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
            out << text;
            if (!out.flush()) {
                return s._writer.error(
                    "ERR There was an error trying to save the ACLs. Please "
                    "check the server logs for more information");
            }
        }
        if (std::rename(tmp.c_str(), _config._acl_file.c_str()) != 0) {
            return s._writer.error(
                "ERR There was an error trying to save the ACLs. Please check "
                "the server logs for more information");
        }
        {
            // This node's own write is not the change the watch reports.
            std::error_code ec;
            const auto when = std::filesystem::last_write_time(_config._acl_file, ec);
            std::lock_guard lock(_acl_sync_mu);
            if (!ec) {
                _acl_file_mtime = static_cast<std::int64_t>(when.time_since_epoch().count());
            }
        }
        audit(s, "ACL", "SAVE " + std::to_string(users.size()));
        return s._writer.simple_string("OK");
    }
    // LOAD: the file replaces the catalog's users.
    std::vector<redis_acl_user> loaded;
    try {
        std::ifstream in(_config._acl_file, std::ios::binary);
        if (!in) {
            return s._writer.error("ERR cannot open the ACL file " + _config._acl_file);
        }
        std::ostringstream text;
        text << in.rdbuf();
        loaded = redis_acl::parse(text.str());
    } catch (const std::exception& e) {
        return s._writer.error(std::string("ERR ") + e.what());
    }
    auto why = acl_write([&](auto& users, redis_catalog::batch& b) -> std::string {
        users.clear();
        b._ops.emplace_back(redis_catalog::clear_op{redis_catalog::section::user});
        for (const auto& u : loaded) {
            if (u._name == _config._internal_user) {
                continue;
            }
            const auto line = redis_acl_admin::user_line(u);
            users[u._name] = line;
            b._ops.emplace_back(redis_catalog::put_op{redis_catalog::section::user, u._name, line});
        }
        b._ops.emplace_back(redis_catalog::put_op{redis_catalog::section::setting,
                                                  std::string(redis_acl_wire::k_imported), "1"});
        return {};
    });
    if (!why.empty()) {
        return s._writer.error(why);
    }
    audit(s, "ACL", "LOAD " + std::to_string(loaded.size()));
    return s._writer.simple_string("OK");
}

// ── migration jobs (redis-migration-tooling task 2) ─────────────────────────

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::job_load_library(session& op, const std::string& code)
    -> std::optional<std::string> {
    resp_command c;
    c._argv = {"FUNCTION", "LOAD", "REPLACE", code};
    std::string reply;
    for (int attempt = 0; attempt < 5; ++attempt) {
        if (attempt > 0) {
            std::this_thread::sleep_for(std::chrono::milliseconds{100 << attempt});
        }
        reply = execute_command(op, "FUNCTION", c);
        if (!reply.starts_with("-TRYAGAIN")) {
            break;
        }
    }
    if (!reply.starts_with('-')) {
        return std::nullopt;
    }
    const auto end = reply.find("\r\n");
    return reply.substr(1, end == std::string::npos ? std::string::npos : end - 1);
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::catalog_libraries() -> std::vector<std::string> {
    std::vector<std::string> out;
    try {
        if (auto st = catalog().read(std::chrono::milliseconds{0})) {
            for (const auto& [name, code] : st->list(redis_catalog::section::library)) {
                out.push_back(code);
            }
        }
    } catch (const std::exception&) {
        // No catalog reachable: a file without libraries, as before them.
    }
    return out;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::wait_for_migration_job(session& s,
                                                                    redis_migration_store& store,
                                                                    const std::string& id)
    -> std::string {
    constexpr std::chrono::milliseconds k_first_poll{20};
    constexpr std::chrono::milliseconds k_longest_poll{1000};
    auto poll = k_first_poll;
    for (;;) {
        auto read = store.get(id);
        if (!read) {
            return s._writer.error("ERR migration job '" + id + "' disappeared");
        }
        const auto state = read->_job._state;
        if (redis_migration_finished(state) || state == redis_migration_state::paused ||
            !_running.load()) {
            return migration_job_reply(s, read->_job);
        }
        std::this_thread::sleep_for(poll);
        poll = std::min(poll * 2, k_longest_poll);
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::migration_job_reply(session& s,
                                                                 const redis_migration_job& j)
    -> std::string {
    auto& w = s._writer;
    std::vector<std::pair<std::string, std::string>> m;
    auto text = [&](std::string_view k, std::string_view v) {
        m.emplace_back(std::string(k), w.bulk(v));
    };
    auto number = [&](std::string_view k, std::int64_t v) {
        m.emplace_back(std::string(k), w.integer(v));
    };
    text("id", j._id);
    text("kind", redis_migration_kind_name(j._kind));
    text("state", redis_migration_state_name(j._state));
    text("source", j._source);
    text("destination", j._destination);
    text("operator", j._operator);
    number("created-ms", static_cast<std::int64_t>(j._created_ms));
    number("updated-ms", static_cast<std::int64_t>(j._updated_ms));
    number("pause-requested", j._pause_requested ? 1 : 0);
    number("cancel-requested", j._cancel_requested ? 1 : 0);
    text("error", j._error);
    number("position", static_cast<std::int64_t>(j._position));
    number("db", j._db);
    text("last-key", j._last_key);
    text("lease-owner", j._lease._owner);
    number("lease-epoch", static_cast<std::int64_t>(j._lease._epoch));
    std::vector<std::pair<std::string, std::string>> counts;
    for (const auto& [k, v] : j._counts) {
        counts.emplace_back(k, w.integer(static_cast<std::int64_t>(v)));
    }
    m.emplace_back("counts", w.map(counts));
    std::vector<std::string> refusals;
    for (const auto& r : j._refusals) {
        refusals.push_back(w.bulk(r));
    }
    m.emplace_back("refusals", w.array(refusals));
    std::vector<std::pair<std::string, std::string>> options;
    for (const auto& [k, v] : j._options) {
        options.emplace_back(k, w.bulk(v));
    }
    m.emplace_back("options", w.map(options));
    return w.map(m);
}

/// `KYTHIRA.MIGRATE STATUS [job]`, `PAUSE job`, `RESUME job`, `CANCEL job`
/// (Requirements 11.3, 12.2, 12.3). Admin only. Every change is logged and
/// audited with the job, its endpoints (never credentials: a job holds a
/// reference to them) and the operator.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_migration_job(session& s,
                                                                  const resp_command& cmd)
    -> std::string {
    const auto& a = cmd._argv;
    if (a.size() < 2) {
        return s._writer.error("ERR wrong number of arguments for 'kythira.migrate' command");
    }
    if (auto e = authorize(s, "KYTHIRA.MIGRATE", {})) {
        return *e;
    }
    const auto sub = resp_to_upper(a[1]);
    if (sub == "FROM" || sub == "TO") {
        return copy_from_command(s, cmd);
    }
    if (sub == "VERIFY") {
        return verify_command(s, cmd);
    }
    if (sub == "SECRET") {
        return migration_secret_command(s, cmd);
    }
    auto store = migration_store();
    try {
        if (sub == "STATUS" && a.size() <= 3) {
            if (a.size() == 3) {
                auto read = store->get(a[2]);
                if (!read) {
                    return s._writer.error("ERR no such migration job '" + a[2] + "'");
                }
                return migration_job_reply(s, read->_job);
            }
            std::vector<std::string> jobs;
            for (const auto& r : store->list()) {
                jobs.push_back(migration_job_reply(s, r._job));
            }
            return s._writer.array(jobs);
        }
        std::optional<redis_migration_control> op;
        if (sub == "PAUSE") {
            op = redis_migration_control::pause;
        } else if (sub == "RESUME") {
            op = redis_migration_control::resume;
        } else if (sub == "CANCEL") {
            op = redis_migration_control::cancel;
        }
        if (!op || a.size() != 3) {
            return s._writer.error(
                "ERR unknown subcommand or wrong number of arguments for '" + a[1] +
                "'. Try KYTHIRA.MIGRATE FROM|TO|VERIFY|STATUS|PAUSE|RESUME|CANCEL|SECRET.");
        }
        auto result = redis_migration_apply_control(*store, a[2], *op, now_ms());
        if (!result._error.empty()) {
            return s._writer.error(result._error);
        }
        const auto& j = *result._job;
        const std::string what = resp_to_upper(sub) + " " + j._id + " -> " +
                                 std::string(redis_migration_state_name(j._state)) +
                                 (result._moved ? "" : " (requested of its worker)");
        audit(s, "KYTHIRA.MIGRATE", what);
        _logger.log(log_level::info, "redis migration: job state change",
                    {{"job", j._id},
                     {"kind", redis_migration_kind_name(j._kind)},
                     {"source", j._source},
                     {"destination", j._destination},
                     {"operator", s._identity ? std::string_view(s._identity->_user) : "unknown"},
                     {"change", what}});
        return s._writer.simple_string("OK");
    } catch (const std::exception& e) {
        return s._writer.error(std::string("ERR migration job store: ") + e.what());
    }
}

// ── RDB import (redis-migration-tooling task 3) ─────────────────────────────

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::migration_owner() const -> std::string {
    std::ostringstream o;
    o << (redis_migration_node(_config._layer_roles) ? "migration-" : "gateway-") << _data.self();
    return o.str();
}

/// Requirement 2.4 names object-store URLs too; those need credentials by
/// reference (task 8), so until then a file is copied into the migration
/// directory first. A path may not leave the directory, through `..` or a
/// symbolic link.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::migration_path(const std::string& source) const
    -> std::variant<std::filesystem::path, std::string> {
    namespace fs = std::filesystem;
    if (_config._migration_dir.empty()) {
        return std::string(
            "ERR KYTHIRA.RDB needs a migration directory (KYTHIRA_REDIS_MIGRATION_DIR)");
    }
    std::string rel = source;
    if (rel.starts_with("file://")) {
        rel = rel.substr(7);
    } else if (rel.find("://") != std::string::npos) {
        return std::string(
            "ERR object-store sources are not supported yet; copy the file into the migration "
            "directory");
    }
    std::error_code ec;
    const auto root = fs::weakly_canonical(fs::path(_config._migration_dir), ec);
    if (ec) {
        return std::string("ERR migration directory: ") + ec.message();
    }
    fs::path p(rel);
    if (p.is_absolute()) {
        p = p.lexically_relative(root);
        if (p.empty()) {
            return std::string("ERR the path must be inside the migration directory");
        }
    }
    auto full = fs::weakly_canonical(root / p, ec);
    if (ec) {
        return std::string("ERR ") + ec.message();
    }
    const auto inside = full.lexically_relative(root);
    if (inside.empty() || inside == "." || *inside.begin() == "..") {
        return std::string("ERR the path must be inside the migration directory");
    }
    return full;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::prepare_migration_endpoint(
    redis_replicaof_options& e) const -> std::optional<std::string> {
    // Certificate and password files come from the migration directory,
    // like dump files.
    for (auto* file : {&e._ca_file, &e._cert_file, &e._key_file, &e._password_file}) {
        if (file->empty()) {
            continue;
        }
        auto path = migration_path(*file);
        if (const auto* err = std::get_if<std::string>(&path)) {
            return *err;
        }
        *file = std::get<std::filesystem::path>(path).string();
    }
    if (e._tls) {
        try {
            (void)redis_gateway_detail::replica_tls_context(e);
        } catch (const std::exception& ex) {
            return std::string("ERR TLS: ") + ex.what();
        }
    }
    auto probe = e;
    if (auto err = resolve_migration_password(probe)) {
        return "ERR " + *err;
    }
    return std::nullopt;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::migration_endpoint(const redis_migration_job& job,
                                                                std::string& error) const
    -> std::optional<redis_replicaof_options> {
    std::optional<redis_replicaof_options> e;
    {
        std::lock_guard lock(_replica_mutex);
        if (auto it = _migration_credentials.find(job._id); it != _migration_credentials.end()) {
            e = it->second;
        }
    }
    if (!e && !job._credentials_ref.empty()) {
        e = redis_endpoint_ref_decode(job._credentials_ref);
        if (!e) {
            error = "the job's credentials reference is unreadable";
            return std::nullopt;
        }
    }
    if (!e) {
        return std::nullopt;
    }
    if (auto err = resolve_migration_password(*e)) {
        error = *err;
        return std::nullopt;
    }
    return e;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::resolve_migration_password(
    redis_replicaof_options& e) const -> std::optional<std::string> {
    if (!e._password_secret.empty() && !e._password) {
        const auto& name = e._password_secret;
        if (!_config._migration_kms) {
            return "this gateway has no KMS provider to open secret '" + name +
                   "' (KYTHIRA_REDIS_MIGRATION_KMS)";
        }
        // The catalog is shared state; reading it changes nothing here.
        auto& cat = const_cast<redis_front_end*>(this)->catalog();
        const auto st = cat.read(_config._catalog_max_age);
        std::optional<std::string> text;
        if (st) {
            text = st->get(redis_catalog::section::migration,
                           redis_migration_secrets::catalog_name(name));
        }
        if (!text) {
            return "secret '" + name + "' is not in the catalog (deleted, or never set)";
        }
        const auto sealed = redis_migration_secrets::decode(*text);
        if (!sealed) {
            return "secret '" + name + "' is not a record this build reads";
        }
        auto opened = redis_migration_secrets::open(_config._migration_kms, name, *sealed);
        if (opened.index() == 1) {
            return std::get<1>(opened);
        }
        e._password = std::move(std::get<0>(opened));
    }
    return redis_resolve_password(e, redis_gateway_detail::process_env);
}

/// `KYTHIRA.MIGRATE SECRET SET <name> <value>`, `DEL <name>`, `LIST`,
/// `ROTATE` (redis-migration-tooling task 11e, Requirement 10.2). The
/// value is sealed before it leaves this function and is never logged or
/// audited; `ROTATE` re-seals every secret under the configured key, for
/// a new key id or after the KMS key rotated.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::migration_secret_command(session& s,
                                                                      const resp_command& cmd)
    -> std::string {
    const auto& a = cmd._argv;
    const auto op = a.size() >= 3 ? resp_to_upper(a[2]) : std::string();
    const auto usage = [&] {
        return s._writer.error(
            "ERR Try KYTHIRA.MIGRATE SECRET SET <name> <value> | DEL <name> | LIST | ROTATE");
    };
    const bool shape_ok = (op == "SET" && a.size() == 5) || (op == "DEL" && a.size() == 4) ||
                          ((op == "LIST" || op == "ROTATE") && a.size() == 3);
    if (!shape_ok) {
        return usage();
    }
    if ((op == "SET" || op == "DEL") && !redis_migration_secrets::valid_name(a[3])) {
        return s._writer.error("ERR a secret's name is 1-64 of A-Z a-z 0-9 _ - .");
    }
    if ((op == "SET" || op == "ROTATE") && !_config._migration_kms) {
        return s._writer.error(
            "ERR this gateway has no KMS provider to seal secrets with "
            "(KYTHIRA_REDIS_MIGRATION_KMS or KYTHIRA_RAFT_LOG_KMS)");
    }
    auto& cat = catalog();
    const auto st = cat.read(_config._catalog_max_age);
    if (!st) {
        return s._writer.error("ERR no catalog yet: run KYTHIRA.FORMAT UPGRADE 4 first");
    }
    std::vector<std::pair<std::string, redis_migration_secrets::sealed>> secrets;
    for (const auto& [id, value] : st->list(redis_catalog::section::migration)) {
        if (!id.starts_with(redis_migration_secrets::k_prefix)) {
            continue;
        }
        if (auto sealed = redis_migration_secrets::decode(value)) {
            secrets.emplace_back(id.substr(redis_migration_secrets::k_prefix.size()),
                                 std::move(*sealed));
        }
    }
    if (op == "LIST") {
        std::vector<std::string> rows;
        for (const auto& [name, sealed] : secrets) {
            rows.push_back(s._writer.array(std::vector<std::string>{
                s._writer.bulk(name), s._writer.bulk(sealed._key_id),
                s._writer.integer(static_cast<std::int64_t>(sealed._sealed_ms))}));
        }
        return s._writer.array(rows);
    }
    redis_catalog::batch b;
    b._expect = st->_version;
    std::int64_t count = 0;
    try {
        if (op == "SET") {
            auto sealed = redis_migration_secrets::seal(
                _config._migration_kms, _config._migration_kms_key_id, a[3], a[4], now_ms());
            b._ops.emplace_back(redis_catalog::put_op{redis_catalog::section::migration,
                                                      redis_migration_secrets::catalog_name(a[3]),
                                                      redis_migration_secrets::encode(sealed)});
            audit(s, "KYTHIRA.MIGRATE",
                  "SECRET SET " + a[3] + " (sealed under " + sealed._key_id + ")");
        } else if (op == "DEL") {
            const bool held = std::ranges::any_of(
                secrets, [&](const auto& entry) { return entry.first == a[3]; });
            if (!held) {
                return s._writer.integer(0);
            }
            b._ops.emplace_back(redis_catalog::delete_op{
                redis_catalog::section::migration, redis_migration_secrets::catalog_name(a[3])});
            audit(s, "KYTHIRA.MIGRATE", "SECRET DEL " + a[3]);
            count = 1;
        } else {
            for (const auto& [name, sealed] : secrets) {
                auto opened = redis_migration_secrets::open(_config._migration_kms, name, sealed);
                if (opened.index() == 1) {
                    return s._writer.error("ERR " + std::get<1>(opened) + "; nothing re-sealed");
                }
                auto& plain = std::get<0>(opened);
                auto again = redis_migration_secrets::seal(
                    _config._migration_kms, _config._migration_kms_key_id, name, plain, now_ms());
                OPENSSL_cleanse(plain.data(), plain.size());
                b._ops.emplace_back(redis_catalog::put_op{
                    redis_catalog::section::migration, redis_migration_secrets::catalog_name(name),
                    redis_migration_secrets::encode(again)});
                ++count;
            }
            audit(s, "KYTHIRA.MIGRATE",
                  "SECRET ROTATE " + std::to_string(count) + " under " +
                      _config._migration_kms_key_id);
            if (count == 0) {
                return s._writer.integer(0);
            }
        }
    } catch (const kms_provider::kms_error& e) {
        return s._writer.error(std::string("ERR KMS: ") + e.what());
    }
    auto w = cat.write(b);
    if (w.index() == 1) {
        return s._writer.error(std::get<1>(w));
    }
    if (std::get<0>(w)._result._status == redis_catalog::apply_status::conflict) {
        return s._writer.error("TRYAGAIN the catalog changed meanwhile, retry");
    }
    return op == "SET" ? s._writer.simple_string("OK") : s._writer.integer(count);
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::note_insecure(const std::string& job,
                                                           const redis_replicaof_options& e) const
    -> void {
    if (e._insecure) {
        _logger.log(log_level::warning,
                    "redis migration: TLS without verifying the server's certificate (INSECURE)",
                    {{"job", job}, {"endpoint", e._host + ":" + std::to_string(e._port)}});
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_rdb(session& s, const resp_command& cmd)
    -> std::string {
    const auto& a = cmd._argv;
    if (a.size() < 2) {
        return s._writer.error("ERR wrong number of arguments for 'kythira.rdb' command");
    }
    if (auto e = authorize(s, "KYTHIRA.RDB", {})) {
        return *e;
    }
    const auto sub = resp_to_upper(a[1]);
    if (sub == "EXPORT") {
        return rdb_export_command(s, cmd);
    }
    if (sub != "IMPORT") {
        return s._writer.error("ERR unknown subcommand '" + a[1] +
                               "'. Try KYTHIRA.RDB IMPORT|EXPORT.");
    }
    auto parsed = parse_redis_rdb_import(a);
    if (const auto* err = std::get_if<std::string>(&parsed)) {
        return s._writer.error(*err);
    }
    const auto& opt = std::get<redis_rdb_import_options>(parsed);
    auto path = migration_path(opt._source);
    if (const auto* err = std::get_if<std::string>(&path)) {
        return s._writer.error(*err);
    }
    try {
        rdb_file_source probe(std::get<std::filesystem::path>(path).string());
        rdb_reader header(probe);
    } catch (const rdb_error& e) {
        return s._writer.error(std::string("ERR ") + e.what());
    }
    redis_migration_job job;
    const auto now = now_ms();
    {
        static std::atomic<std::uint64_t> serial{0};
        std::ostringstream id;
        id << "rdb-import-" << now << "-" << std::hex << (std::random_device{}() & 0xffffU) << "-"
           << serial.fetch_add(1);
        job._id = id.str();
    }
    job._kind = redis_migration_kind::rdb_import;
    job._source = opt._source;
    job._destination = opt._db ? "db " + std::to_string(*opt._db) : "all databases";
    job._operator = s._identity ? s._identity->_user : std::string{};
    job._options["db"] = opt._db ? std::to_string(*opt._db) : "all";
    job._options["on-conflict"] = std::string(redis_on_conflict_name(opt._on_conflict));
    // The file is on this node: only this front end runs the job.
    job._options["node"] = migration_owner();
    if (opt._prefix) {
        job._options["prefix-old"] = opt._prefix->first;
        job._options["prefix-new"] = opt._prefix->second;
    }
    if (opt._dry_run) {
        job._options["dryrun"] = "1";
    }
    if (opt._strict) {
        job._options["strict"] = "1";
    }
    auto store = migration_store();
    try {
        if (!redis_migration_create(*store, job, now)) {
            return s._writer.error("ERR migration job id taken, retry");
        }
        auto claimed =
            redis_migration_claim(*store, job._id, migration_owner(), now, k_migration_lease_ms);
        if (!claimed) {
            return s._writer.error("ERR could not claim the new migration job");
        }
        audit(s, "KYTHIRA.RDB", "IMPORT " + job._source + " as job " + job._id);
        _logger.log(log_level::info, "redis migration: job created",
                    {{"job", job._id},
                     {"kind", redis_migration_kind_name(job._kind)},
                     {"source", job._source},
                     {"destination", job._destination},
                     {"operator", job._operator}});
        start_migration_worker(std::move(*claimed));
    } catch (const std::exception& e) {
        return s._writer.error(std::string("ERR migration job store: ") + e.what());
    }
    if (!opt._wait) {
        return s._writer.bulk(job._id);
    }
    return wait_for_migration_job(s, *store, job._id);
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::start_migration_worker(redis_migration_job job)
    -> void {
    std::lock_guard lock(_migration_workers_mutex);
    if (_migration_stopping.load()) {
        auto store = migration_store();
        redis_migration_release(*store, job._id, job._lease._epoch, now_ms());
        return;
    }
    auto done = std::make_shared<std::atomic<bool>>(false);
    const auto id = job._id;
    std::thread t([this, done, job = std::move(job)]() mutable {
        try {
            if (job._kind == redis_migration_kind::rdb_import) {
                run_rdb_import_job(std::move(job));
            } else if (job._kind == redis_migration_kind::rdb_export) {
                run_rdb_export_job(std::move(job));
            } else if (job._kind == redis_migration_kind::replicate_in) {
                run_replicate_in_job(std::move(job));
            } else if (job._kind == redis_migration_kind::copy_in) {
                run_copy_in_job(std::move(job));
            } else if (job._kind == redis_migration_kind::copy_out) {
                run_copy_out_job(std::move(job));
            } else if (job._kind == redis_migration_kind::verify) {
                run_verify_job(std::move(job));
            } else if (job._kind == redis_migration_kind::cluster_member) {
                run_cluster_member_job(std::move(job));
            }
        } catch (const std::exception& e) {
            _logger.log(log_level::error, "redis migration: worker failed",
                        {{"job", job._id}, {"error", e.what()}});
        }
        done->store(true);
    });
    auto& slot = _migration_workers[id];
    if (slot._thread.joinable()) {
        slot._thread.join();
    }
    slot = migration_worker{std::move(t), std::move(done)};
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::set_migration_workers(bool on) -> void {
    if (on) {
        if (_running.load() && _migration_stopping.exchange(false)) {
            _logger.log(log_level::info, "redis migration: workers claim jobs again");
        }
        return;
    }
    if (!_migration_stopping.load()) {
        _logger.log(log_level::info,
                    "redis migration: handing this node's jobs back for another worker");
    }
    stop_migration_workers();
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::stop_migration_workers() -> void {
    _migration_stopping.store(true);
    std::map<std::string, migration_worker> workers;
    {
        std::lock_guard lock(_migration_workers_mutex);
        workers.swap(_migration_workers);
    }
    for (auto& [id, w] : workers) {
        if (w._thread.joinable()) {
            w._thread.join();
        }
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::run_migration_jobs() -> void {
    const auto now = now_ms();
    if (_migration_stopping.load() || now < _migration_scan_ms.load() + 2000) {
        return;
    }
    _migration_scan_ms.store(now);
    std::set<std::string> busy;
    {
        std::lock_guard lock(_migration_workers_mutex);
        for (auto it = _migration_workers.begin(); it != _migration_workers.end();) {
            if (it->second._done->load()) {
                it->second._thread.join();
                it = _migration_workers.erase(it);
            } else {
                busy.insert(it->first);
                ++it;
            }
        }
    }
    auto store = migration_store();
    try {
        for (const auto& r : store->list()) {
            const auto& j = r._job;
            // A build without the tooling claims no migration job
            // (Requirement 16.1); cluster members (CONFIG_REDIS_CLUSTER_MEMBER)
            // share this worker pool and run either way.
            if (!_config._migration && j._kind != redis_migration_kind::cluster_member) {
                continue;
            }
            if (busy.contains(j._id) || (j._kind != redis_migration_kind::rdb_import &&
                                         j._kind != redis_migration_kind::rdb_export &&
                                         j._kind != redis_migration_kind::replicate_in &&
                                         j._kind != redis_migration_kind::copy_in &&
                                         j._kind != redis_migration_kind::copy_out &&
                                         j._kind != redis_migration_kind::verify &&
                                         j._kind != redis_migration_kind::cluster_member)) {
                continue;
            }
            const bool orphaned = j._state == redis_migration_state::running &&
                                  (j._lease._owner.empty() || j._lease._expires_ms <= now);
            if (j._state != redis_migration_state::pending && !orphaned) {
                continue;
            }
            if (j._kind == redis_migration_kind::cluster_member) {
                // A member runs on any gateway with a bus port free.
                if (!member_bus_port_free()) {
                    continue;
                }
            } else if (j._kind == redis_migration_kind::replicate_in) {
                // Replication runs where it was started.
                std::lock_guard lock(_replica_mutex);
                if (!_migration_credentials.contains(j._id) || _replica_stops.contains(j._id)) {
                    continue;
                }
            } else if (j._kind == redis_migration_kind::copy_in ||
                       j._kind == redis_migration_kind::copy_out ||
                       j._kind == redis_migration_kind::verify) {
                // Copies and verifications run where their credentials are:
                // anywhere for a reference, here for an inline password.
                std::lock_guard lock(_replica_mutex);
                if (j._credentials_ref.empty() && !_migration_credentials.contains(j._id)) {
                    continue;
                }
            } else {
                // A file job runs where its file is: the front end that
                // started it (any front end shares the catalog's jobs).
                if (auto node = j._options.find("node");
                    node != j._options.end() && node->second != migration_owner()) {
                    continue;
                }
                const auto& file =
                    j._kind == redis_migration_kind::rdb_export ? j._destination : j._source;
                if (!std::holds_alternative<std::filesystem::path>(migration_path(file))) {
                    continue;
                }
            }
            const auto ttl = j._kind == redis_migration_kind::cluster_member ? member_lease_ms(j)
                                                                             : k_migration_lease_ms;
            if (auto claimed = redis_migration_claim(*store, j._id, migration_owner(), now, ttl)) {
                _logger.log(log_level::info, "redis migration: job claimed",
                            {{"job", j._id},
                             {"epoch", std::to_string(claimed->_lease._epoch)},
                             {"position", std::to_string(claimed->_position)}});
                start_migration_worker(std::move(*claimed));
            }
        }
    } catch (const std::exception& e) {
        _logger.log(log_level::warning, "redis migration: job scan failed", {{"error", e.what()}});
    }
}

/// One import job, start to end or until it is paused, cancelled, its lease
/// is lost, or the front end stops (which hands the job back). Progress is
/// recorded under the job's lease after each acknowledged batch, with the
/// counts of earlier runs added in, so a resumed job reports the whole
/// import.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::run_rdb_import_job(redis_migration_job job) -> void {
    auto store = migration_store();
    const auto epoch = job._lease._epoch;
    const auto finish = [&](std::optional<std::string> error) {
        try {
            redis_migration_finish(*store, job._id, epoch, now_ms(), std::move(error));
        } catch (const redis_migration_lease_lost&) {
        }
    };
    auto identity = _acl.identity_of(job._operator);
    if (!identity) {
        finish("the operator '" + job._operator + "' no longer exists");
        return;
    }
    auto path = migration_path(job._source);
    if (const auto* err = std::get_if<std::string>(&path)) {
        finish(*err);
        return;
    }
    redis_rdb_import_options opt;
    opt._source = job._source;
    if (auto it = job._options.find("db"); it != job._options.end() && it->second != "all") {
        opt._db = std::stoll(it->second);
    }
    if (auto it = job._options.find("on-conflict"); it != job._options.end()) {
        opt._on_conflict = parse_redis_on_conflict(it->second).value_or(redis_on_conflict::replace);
    }
    if (job._options.contains("prefix-old")) {
        opt._prefix = std::make_pair(job._options["prefix-old"], job._options["prefix-new"]);
    }
    opt._dry_run = job._options.contains("dryrun");
    opt._strict = job._options.contains("strict");

    session op;
    op._identity = identity;
    op._source = "migration:" + job._id;
    opt._load_library = [this, &op](const std::string& code) { return job_load_library(op, code); };
    migration_sink sink(*this, op);
    redis_key_writer_options w;
    w._max_value_bytes = _config._max_value_bytes;
    w._max_collection_elements = _config._max_collection_elements;
    w._max_collection_bytes = _config._max_collection_bytes;
    if constexpr (k_transactional && !k_string_only_store) {
        w._transactional = _config._transactions;
    }
    w._key_check = [identity](const std::string& key) -> std::optional<std::string> {
        if (redis_acl::authorize(*identity, "RESTORE", {key}) != acl_decision::allow) {
            return "the operator may not write this key";
        }
        return std::nullopt;
    };
    // Keys before the checkpoint were written by an earlier run.
    const std::uint64_t resume = job._position;
    const auto base_counts = job._counts;
    const auto base_refusals = job._refusals;
    constexpr std::size_t k_refusals_kept = 100;
    struct interrupted {};
    struct stopping {};
    auto last_write = now_ms();
    auto progress = [&](const redis_key_writer_checkpoint* cp, const redis_key_writer_counts& c,
                        const std::vector<redis_key_refusal>& refusals, std::uint64_t other_db,
                        std::uint64_t functions, std::uint64_t module_aux,
                        std::uint64_t functions_loaded = 0) {
        return redis_migration_record(
            *store, job._id, epoch, now_ms(), k_migration_lease_ms, [&](redis_migration_job& j) {
                if (cp != nullptr) {
                    j._position = cp->_position;
                    j._db = cp->_db;
                    j._last_key = cp->_last_key;
                }
                j._counts = base_counts;
                for (const auto& [k, v] : redis_rdb_import_counts(c, other_db, functions,
                                                                  module_aux, functions_loaded)) {
                    j._counts[k] += v;
                }
                j._refusals = base_refusals;
                for (const auto& r : refusals) {
                    if (j._refusals.size() >= k_refusals_kept) {
                        break;
                    }
                    j._refusals.push_back(redis_refusal_line(r));
                }
            });
    };
    redis_rdb_import_result result;
    try {
        rdb_file_source src(std::get<std::filesystem::path>(path).string());
        result = redis_rdb_import(
            src, sink, opt, w, resume, [this] { return now_ms(); },
            [&](const redis_key_writer_checkpoint& cp, const redis_key_writer_counts& c) {
                if (_migration_stopping.load() || !_running.load()) {
                    throw stopping{};
                }
                // Refusals are named in the record when the run ends; the
                // counts move with every checkpoint.
                static const std::vector<redis_key_refusal> none;
                if (progress(&cp, c, none, 0, 0, 0) != redis_migration_signal::carry_on) {
                    throw interrupted{};
                }
                last_write = now_ms();
            },
            [&] {
                if (_migration_stopping.load() || !_running.load()) {
                    throw stopping{};
                }
                if (now_ms() < last_write + k_migration_lease_ms / 3) {
                    return;
                }
                // Renew the lease and notice a pause or cancel, recording
                // nothing new.
                const auto signal =
                    redis_migration_record(*store, job._id, epoch, now_ms(), k_migration_lease_ms,
                                           [](redis_migration_job&) {});
                last_write = now_ms();
                if (signal != redis_migration_signal::carry_on) {
                    throw interrupted{};
                }
            });
    } catch (const interrupted&) {
        _logger.log(log_level::info, "redis migration: job paused or cancelled",
                    {{"job", job._id}});
        return;
    } catch (const stopping&) {
        redis_migration_release(*store, job._id, epoch, now_ms());
        return;
    } catch (const redis_migration_lease_lost&) {
        _logger.log(log_level::warning, "redis migration: lease lost", {{"job", job._id}});
        return;
    } catch (const rdb_error& e) {
        finish(std::string(e.what()));
        return;
    }
    if (_migration_stopping.load() || !_running.load()) {
        // A batch that failed because the front end is stopping is not the
        // job's failure: hand it back.
        redis_migration_release(*store, job._id, epoch, now_ms());
        return;
    }
    try {
        (void)progress(result._error.empty() ? &result._checkpoint : nullptr, result._counts,
                       result._refusals, result._other_db, result._functions, result._module_aux,
                       result._functions_loaded);
    } catch (const redis_migration_lease_lost&) {
        return;
    }
    emit("redis.migration_keys_written", "rdb-import",
         static_cast<std::int64_t>(result._counts._written));
    emit("redis.migration_keys_refused", "rdb-import",
         static_cast<std::int64_t>(result._counts._refused));
    _logger.log(log_level::info, "redis migration: import ended",
                {{"job", job._id},
                 {"written", std::to_string(result._counts._written)},
                 {"refused", std::to_string(result._counts._refused)},
                 {"expired", std::to_string(result._counts._expired)},
                 {"error", result._error}});
    finish(result._error.empty() ? std::nullopt : std::optional<std::string>(result._error));
}

// ── RDB export (redis-migration-tooling task 4) ─────────────────────────────

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::rdb_export_command(session& s, const resp_command& cmd)
    -> std::string {
    if constexpr (k_string_only_store) {
        return s._writer.error(std::string(k_redis_string_only_store_error));
    } else {
        auto parsed = parse_redis_rdb_export(cmd._argv);
        if (const auto* err = std::get_if<std::string>(&parsed)) {
            return s._writer.error(*err);
        }
        const auto& opt = std::get<redis_rdb_export_options>(parsed);
        auto path = migration_path(opt._destination);
        if (const auto* err = std::get_if<std::string>(&path)) {
            return s._writer.error(*err);
        }
        const auto& file = std::get<std::filesystem::path>(path);
        if (std::error_code ec; !std::filesystem::is_directory(file.parent_path(), ec)) {
            return s._writer.error("ERR the destination's directory does not exist");
        }
        if (_data.remote() != nullptr) {
            return s._writer.error(
                "ERR KYTHIRA.RDB EXPORT runs on a node with a replica of every group");
        }
        redis_migration_job job;
        const auto now = now_ms();
        {
            static std::atomic<std::uint64_t> serial{0};
            std::ostringstream id;
            id << "rdb-export-" << now << "-" << std::hex << (std::random_device{}() & 0xffffU)
               << "-" << serial.fetch_add(1);
            job._id = id.str();
        }
        job._kind = redis_migration_kind::rdb_export;
        job._source = opt._db ? "db " + std::to_string(*opt._db) : "all databases";
        job._destination = opt._destination;
        job._operator = s._identity ? s._identity->_user : std::string{};
        job._options["db"] = opt._db ? std::to_string(*opt._db) : "all";
        job._options["version"] = std::to_string(opt._format._version);
        // The file is written on this node: only this front end runs it.
        job._options["node"] = migration_owner();
        auto store = migration_store();
        try {
            if (!redis_migration_create(*store, job, now)) {
                return s._writer.error("ERR migration job id taken, retry");
            }
            auto claimed = redis_migration_claim(*store, job._id, migration_owner(), now,
                                                 k_migration_lease_ms);
            if (!claimed) {
                return s._writer.error("ERR could not claim the new migration job");
            }
            audit(s, "KYTHIRA.RDB", "EXPORT " + job._destination + " as job " + job._id);
            _logger.log(log_level::info, "redis migration: job created",
                        {{"job", job._id},
                         {"kind", redis_migration_kind_name(job._kind)},
                         {"source", job._source},
                         {"destination", job._destination},
                         {"operator", job._operator}});
            start_migration_worker(std::move(*claimed));
        } catch (const std::exception& e) {
            return s._writer.error(std::string("ERR migration job store: ") + e.what());
        }
        if (!opt._wait) {
            return s._writer.bulk(job._id);
        }
        return wait_for_migration_job(s, *store, job._id);
    }
}

/// One export job. Each group is read at its applied index in one pass
/// under its state machine (keys and their immutable entries, no values
/// copied), then written outside it; the file goes to a temporary name
/// and is renamed over the destination once synced. An interruption
/// (pause, cancel, a stopping gateway) removes the temporary file; a
/// resumed export starts over.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::run_rdb_export_job(redis_migration_job job) -> void {
    if constexpr (k_string_only_store) {
        return;
    } else {
        namespace fs = std::filesystem;
        auto store = migration_store();
        const auto epoch = job._lease._epoch;
        const auto finish = [&](std::optional<std::string> error) {
            try {
                redis_migration_finish(*store, job._id, epoch, now_ms(), std::move(error));
            } catch (const redis_migration_lease_lost&) {
            }
        };
        auto path = migration_path(job._destination);
        if (const auto* err = std::get_if<std::string>(&path)) {
            finish(*err);
            return;
        }
        const auto file = std::get<fs::path>(path);
        const auto temp = fs::path(file.string() + ".kythira-" + job._id + ".tmp");
        std::optional<std::int64_t> only_db;
        if (auto it = job._options.find("db"); it != job._options.end() && it->second != "all") {
            only_db = std::stoll(it->second);
        }
        rdb_format format{rdb_magic::redis, 11};
        if (auto it = job._options.find("version"); it != job._options.end()) {
            format = redis_rdb_export_format(it->second).value_or(format);
        }
        struct interrupted {};
        struct stopping {};
        auto last_write = now_ms();
        auto heartbeat = [&] {
            if (_migration_stopping.load() || !_running.load()) {
                throw stopping{};
            }
            if (now_ms() < last_write + k_migration_lease_ms / 3) {
                return;
            }
            const auto signal =
                redis_migration_record(*store, job._id, epoch, now_ms(), k_migration_lease_ms,
                                       [](redis_migration_job&) {});
            last_write = now_ms();
            if (signal != redis_migration_signal::carry_on) {
                throw interrupted{};
            }
        };
        std::uint64_t keys = 0;
        std::uint64_t refused = 0;
        std::uint64_t libraries = 0;
        std::uint64_t groups = 0;
        std::map<std::string, std::uint64_t> by_type;
        std::vector<std::string> refusals;
        std::string error;
        try {
            // Database 0 is the only one; `DB n` for another exports none.
            const bool db0 = !only_db || *only_db == 0;
            struct group_read {
                std::string _name;
                std::uint64_t _index = 0;
                std::vector<std::pair<std::string, entry_handle>> _entries;
                value_context _context;
            };
            std::vector<group_read> reads;
            std::string from;
            int replans = 0;
            while (db0) {
                heartbeat();
                auto route = _data.route(from);
                if (!route) {
                    throw std::runtime_error("no group owns key '" + from + "'");
                }
                const auto group = route->group_id();
                // On a group this node leads, every write committed before
                // the export began is applied first. A follower's replica is
                // read at its own applied index, which may trail the leader
                // by its replication lag; the index is in the file's AUX.
                if (auto* node = _data.local_replica(group); node != nullptr && node->is_leader()) {
                    (void)_data.read_barrier(from, _config._command_timeout).get();
                }
                const auto now = now_ms();
                group_read read;
                std::optional<std::string> next;
                auto served =
                    _data.with_local_state_machine(group, [&](auto& sm, const auto& d) -> bool {
                        if (!d._range.contains(from)) {
                            return false;
                        }
                        auto& kv = redis_gateway_detail::kv_of(sm);
                        // Tested on the types, not the locals: clang 18
                        // crashes on a requires-expression naming a local of
                        // a generic lambda that also holds a nested lambda.
                        using sm_type = std::remove_cvref_t<decltype(sm)>;
                        using kv_type = std::remove_cvref_t<decltype(kv)>;
                        if constexpr (requires(sm_type& m) { m.last_applied_index(); }) {
                            read._index = static_cast<std::uint64_t>(sm.last_applied_index());
                        } else if constexpr (requires(kv_type& k) { k.last_applied_index(); }) {
                            read._index = static_cast<std::uint64_t>(kv.last_applied_index());
                        }
                        read._context = value_access::context_of(sm);
                        kv.scan_keys(
                            from, d._range._end,
                            [&](const std::string& key, std::uint64_t expire, redis_value_type) {
                                if (expire != 0 && expire <= now) {
                                    return true;
                                }
                                if (auto e = kv.lookup(key)) {
                                    read._entries.emplace_back(key, std::move(e));
                                }
                                return true;
                            });
                        next = d._range._end;
                        return true;
                    });
                if (!served) {
                    throw std::runtime_error(
                        "no replica here of the group owning '" + from +
                        "'; run the export on a node with a replica of every group");
                }
                if (!*served) {
                    if (++replans > 16) {
                        throw std::runtime_error("the groups kept moving; retry");
                    }
                    continue;
                }
                std::ostringstream name;
                name << group;
                read._name = name.str();
                reads.push_back(std::move(read));
                ++groups;
                if (!next) {
                    break;
                }
                from = *next;
            }
            std::vector<std::pair<std::string, std::string>> aux{
                {"kythira-ver", std::to_string(k_redis_format_level)},
                {"ctime", std::to_string(now_ms() / 1000)},
                {"kythira-consistency", "per-group"},
            };
            for (const auto& r : reads) {
                aux.emplace_back("kythira-group", r._name + ":" + std::to_string(r._index));
            }
            {
                rdb_file_sink sink(temp.string());
                redis_rdb_export_writer writer(sink, format, aux);
                for (const auto& code : catalog_libraries()) {
                    writer.library(code);
                    ++libraries;
                }
                if (db0) {
                    writer.select_db(0);
                }
                for (auto& r : reads) {
                    for (auto& [key, entry] : r._entries) {
                        heartbeat();
                        std::string bytes;
                        if (redis_entry_type(*entry) == redis_value_type::string) {
                            auto value = value_access::read(r._context, *entry);
                            if (!value) {
                                continue;
                            }
                            const auto view = value->view();
                            bytes.assign(reinterpret_cast<const char*>(view.data()), view.size());
                        }
                        const auto value = redis_rdb_value_of(*entry, bytes);
                        if (auto why = writer.add(key, value, entry->_expire_at_ms)) {
                            ++refused;
                            if (refusals.size() < 100) {
                                refusals.push_back("0 " + key + " unsupported " + *why);
                            }
                            continue;
                        }
                        ++keys;
                        ++by_type[std::string("keys.0:") +
                                  std::string(redis_value_type_name(redis_entry_type(*entry)))];
                    }
                    r._entries.clear();
                }
                writer.finish();
            }
            fs::rename(temp, file);
        } catch (const interrupted&) {
            std::error_code ec;
            fs::remove(temp, ec);
            return;
        } catch (const stopping&) {
            std::error_code ec;
            fs::remove(temp, ec);
            redis_migration_release(*store, job._id, epoch, now_ms());
            return;
        } catch (const redis_migration_lease_lost&) {
            std::error_code ec;
            fs::remove(temp, ec);
            return;
        } catch (const std::exception& e) {
            std::error_code ec;
            fs::remove(temp, ec);
            error = e.what();
        }
        try {
            (void)redis_migration_record(*store, job._id, epoch, now_ms(), k_migration_lease_ms,
                                         [&](redis_migration_job& j) {
                                             j._counts = by_type;
                                             j._counts["keys-written"] = keys;
                                             j._counts["keys-refused"] = refused;
                                             j._counts["refused.unsupported"] = refused;
                                             if (libraries != 0) {
                                                 j._counts["functions-written"] = libraries;
                                             }
                                             j._counts["groups"] = groups;
                                             std::error_code ec;
                                             if (error.empty()) {
                                                 j._counts["bytes-written"] =
                                                     fs::file_size(file, ec);
                                             }
                                             j._refusals = refusals;
                                             j._options["consistency"] = "per-group";
                                         });
        } catch (const redis_migration_lease_lost&) {
            return;
        }
        _logger.log(log_level::info, "redis migration: export ended",
                    {{"job", job._id},
                     {"written", std::to_string(keys)},
                     {"refused", std::to_string(refused)},
                     {"error", error}});
        finish(error.empty() ? std::nullopt : std::optional<std::string>(error));
    }
}

// ── Inbound replication (redis-migration-tooling task 5) ────────────────────

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_role(session& s, const resp_command& cmd)
    -> std::string {
    if (cmd._argv.size() != 1) {
        return s._writer.error("ERR wrong number of arguments for 'role' command");
    }
    if (auto e = authorize(s, "ROLE", {})) {
        return *e;
    }
    std::optional<redis_replica_status> replica;
    {
        std::lock_guard lock(_replica_mutex);
        replica = _replica;
    }
    const auto& w = s._writer;
    if (!replica) {
        // A primary, with the external replicas streaming from this gateway
        // (task 6): each one's address and acknowledged offset.
        std::vector<std::string> rows;
        std::int64_t offset = 0;
        {
            std::lock_guard lock(_feed_mutex);
            for (const auto& r : _feed_replicas) {
                offset = std::max(offset, r->_offset.load());
                rows.push_back(
                    w.array({w.bulk(r->_ip), w.bulk(std::to_string(r->_listening_port)),
                             w.bulk(std::to_string(std::max<std::int64_t>(r->_acked.load(), 0)))}));
            }
        }
        return w.array({w.bulk("master"), w.integer(offset), w.array(rows)});
    }
    return w.array({w.bulk("slave"), w.bulk(replica->_host), w.integer(replica->_port),
                    w.bulk(replica->_state), w.integer(replica->_offset)});
}

// ── Outbound replication (redis-migration-tooling task 6) ───────────────────

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_psync(session& s, const resp_command& cmd)
    -> std::string {
    const auto name = resp_to_upper(cmd._argv[0]);
    if (auto e = authorize(s, name, {})) {
        return *e;
    }
    if constexpr (k_string_only_store) {
        return s._writer.error(std::string(k_redis_string_only_store_error));
    } else {
        auto parsed = parse_redis_psync_request(cmd._argv);
        if (const auto* err = std::get_if<std::string>(&parsed)) {
            return s._writer.error(*err);
        }
        if (!s._link) {
            return s._writer.error("ERR " + name + " needs a client connection");
        }
        if (s._feed_replica) {
            return s._writer.error("ERR this connection is already a replica's stream");
        }
        auto replica = std::make_shared<redis_feed_replica>();
        replica->_id = ++_feed_next_id;
        replica->_ip = s._source.substr(0, s._source.rfind(':'));
        replica->_listening_port = s._repl_listening_port;
        std::vector<std::thread> finished;
        {
            std::lock_guard lock(_feed_mutex);
            if (_feed_stopping.load()) {
                return s._writer.error("ERR the gateway is stopping");
            }
            for (auto it = _feed_threads.begin(); it != _feed_threads.end();) {
                if (it->second.second->_done.load()) {
                    finished.push_back(std::move(it->second.first));
                    it = _feed_threads.erase(it);
                } else {
                    ++it;
                }
            }
            _feed_replicas.push_back(replica);
            _feed_threads.emplace(
                replica->_id,
                std::pair{std::thread([this, replica, link = s._link,
                                       request = std::get<redis_psync_request>(parsed),
                                       eof = s._repl_capa_eof] {
                              run_feed_stream(replica, link, request, eof);
                          }),
                          replica});
        }
        for (auto& t : finished) {
            if (t.joinable()) {
                t.join();
            }
        }
        s._feed_replica = std::move(replica);
        audit(s, name, "external replica stream started");
        // The stream answers: +FULLRESYNC or +CONTINUE, then the data.
        return {};
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_replconf(session& s, const resp_command& cmd)
    -> std::string {
    const auto& a = cmd._argv;
    if (auto e = authorize(s, "REPLCONF", {})) {
        return *e;
    }
    if (a.size() % 2 == 0) {
        return s._writer.error("ERR syntax error");
    }
    for (std::size_t i = 1; i + 1 < a.size(); i += 2) {
        const auto opt = resp_to_upper(a[i]);
        const auto& v = a[i + 1];
        if (opt == "LISTENING-PORT") {
            unsigned port = 0;
            if (std::from_chars(v.data(), v.data() + v.size(), port).ptr != v.data() + v.size() ||
                port > 65535) {
                return s._writer.error("ERR value is not an integer or out of range");
            }
            s._repl_listening_port = static_cast<std::uint16_t>(port);
        } else if (opt == "CAPA") {
            if (resp_iequals(v, "eof")) {
                s._repl_capa_eof = true;
            }
        } else if (opt == "ACK") {
            // A replica's acknowledgement gets no answer, as in Redis.
            std::int64_t offset = 0;
            if (s._feed_replica &&
                std::from_chars(v.data(), v.data() + v.size(), offset).ptr == v.data() + v.size()) {
                auto& r = *s._feed_replica;
                auto seen = r._acked.load();
                while (offset > seen && !r._acked.compare_exchange_weak(seen, offset)) {
                }
                r._acked_ms.store(now_ms());
            }
            return {};
        } else if (opt == "GETACK") {
            return {};  // only a primary asks for one
        }
        // ip-address, rdb-only, version and the rest change nothing here.
    }
    return s._writer.simple_string("OK");
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_wait(session& s, const resp_command& cmd)
    -> std::string {
    const auto& a = cmd._argv;
    if (a.size() != 3) {
        return s._writer.error("ERR wrong number of arguments for 'wait' command");
    }
    if (auto e = authorize(s, "WAIT", {})) {
        return *e;
    }
    std::int64_t wanted = 0;
    std::int64_t timeout_ms = 0;
    if (std::from_chars(a[1].data(), a[1].data() + a[1].size(), wanted).ptr !=
            a[1].data() + a[1].size() ||
        std::from_chars(a[2].data(), a[2].data() + a[2].size(), timeout_ms).ptr !=
            a[2].data() + a[2].size()) {
        return s._writer.error("ERR value is not an integer or out of range");
    }
    if (timeout_ms < 0) {
        return s._writer.error("ERR timeout is negative");
    }
    // Every write applied so far: the index each fed group has reached.
    // A replica counts once it acknowledged the offset the stream had when
    // it carried all of them.
    std::map<std::string, std::uint64_t> targets;
    std::vector<std::shared_ptr<redis_feed_replica>> replicas;
    {
        std::lock_guard lock(_feed_mutex);
        for (const auto& [group, slot] : _feed_slots) {
            std::ostringstream n;
            n << group;
            targets[n.str()] = slot._tap->feed()->applied();
        }
        replicas = _feed_replicas;
    }
    const auto count = [&] {
        std::int64_t n = 0;
        for (const auto& r : replicas) {
            if (r->_state.load() != redis_feed_replica::state::online) {
                continue;
            }
            const auto at = r->offset_covering(targets);
            if (at && r->_acked.load() >= *at) {
                ++n;
            } else {
                r->_getack.store(true);
            }
        }
        return n;
    };
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds{timeout_ms};
    auto n = count();
    while (n < wanted && !replicas.empty() && _running.load() && !_feed_stopping.load() &&
           (timeout_ms == 0 || std::chrono::steady_clock::now() < deadline)) {
        std::this_thread::sleep_for(std::chrono::milliseconds{10});
        n = count();
    }
    return s._writer.integer(n);
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::feed_take_locked(const group_id_type& group,
                                                              kv_store_type& kv,
                                                              std::uint64_t applied)
    -> std::shared_ptr<redis_feed_tap> {
    std::lock_guard lock(_feed_mutex);
    auto& slot = _feed_slots[group];
    if (!slot._tap || kv.apply_tap().get() != slot._tap.get()) {
        // None yet, or the store was replaced since: a feed that starts at
        // the store's applied index. A stream on the old one sees its tap
        // gone and drops its replica.
        slot._tap = std::make_shared<redis_feed_tap>(std::make_shared<redis_change_feed>(
            _config._repl_backlog_bytes, applied, _feed_signal));
        kv.set_apply_tap(slot._tap);
    }
    ++slot._users;
    return slot._tap;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::feed_release(const std::vector<feed_group>& groups)
    -> void {
    for (const auto& g : groups) {
        const auto drop = [&](kv_store_type* kv) {
            std::lock_guard lock(_feed_mutex);
            auto it = _feed_slots.find(g._group);
            if (it == _feed_slots.end() || it->second._tap != g._tap) {
                return;
            }
            if (--it->second._users == 0) {
                if (kv != nullptr && kv->apply_tap().get() == g._tap.get()) {
                    kv->set_apply_tap(nullptr);
                }
                _feed_slots.erase(it);
            }
        };
        auto done = _data.with_local_state_machine(g._group, [&](auto& sm, const auto&) {
            drop(&redis_gateway_detail::kv_of(sm));
            return true;
        });
        if (!done) {
            drop(nullptr);
        }
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::feed_groups_intact(
    const std::vector<feed_group>& groups) -> bool {
    std::string from;
    std::size_t i = 0;
    for (;;) {
        auto route = _data.route(from);
        if (!route || i >= groups.size() || route->group_id() != groups[i]._group) {
            return false;
        }
        std::optional<std::string> next;
        auto ok = _data.with_local_state_machine(groups[i]._group, [&](auto& sm, const auto& d) {
            next = d._range._end;
            return redis_gateway_detail::kv_of(sm).apply_tap().get() == groups[i]._tap.get();
        });
        if (!ok || !*ok) {
            return false;
        }
        ++i;
        if (!next) {
            return i == groups.size();
        }
        from = *next;
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::feed_replica_views()
    -> std::vector<redis_feed_replica_view> {
    std::vector<redis_feed_replica_view> out;
    std::lock_guard lock(_feed_mutex);
    const auto now = now_ms();
    for (const auto& r : _feed_replicas) {
        out.push_back(redis_feed_view(*r, now));
    }
    return out;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::stop_feed_streams() -> void {
    std::map<std::uint64_t, std::pair<std::thread, std::shared_ptr<redis_feed_replica>>> threads;
    {
        std::lock_guard lock(_feed_mutex);
        _feed_stopping.store(true);
        for (auto& r : _feed_replicas) {
            r->_stop.store(true);
        }
        threads.swap(_feed_threads);
    }
    _feed_signal->notify();
    for (auto& [id, t] : threads) {
        if (t.first.joinable()) {
            t.first.join();
        }
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::run_feed_stream(
    std::shared_ptr<redis_feed_replica> replica, std::shared_ptr<redis_session_link> link,
    redis_psync_request request, bool capa_eof) -> void {
    struct link_closed {};
    const auto format = redis_rdb_export_format(std::to_string(_config._repl_rdb_version))
                            .value_or(rdb_format{rdb_magic::redis, 11});
    // Bytes waiting in the connection stay under a quarter of its output
    // limit, so the connection never cuts the replica off for it.
    const std::size_t chunk =
        std::max<std::size_t>(_config._max_output_buffer_bytes / 4, 64U * 1024U);
    const auto stopping = [&] {
        return replica->_stop.load() || _feed_stopping.load() || !_running.load();
    };
    const auto send = [&](std::string bytes) {
        while (link->_queued() > chunk) {
            if (stopping()) {
                throw link_closed{};
            }
            std::this_thread::sleep_for(std::chrono::milliseconds{2});
        }
        if (!link->_push(std::move(bytes))) {
            throw link_closed{};
        }
    };
    std::vector<feed_group> groups;
    std::map<std::string, std::uint64_t> cursors;
    std::string replid;
    std::int64_t offset = 0;
    std::string why = "stopped";
    try {
        // Take every group's tap and, for a full sync, its keys at the
        // index the feed starts from (one pass under each group's lock).
        struct group_read {
            std::uint64_t _index = 0;
            std::vector<std::pair<std::string, entry_handle>> _entries;
            value_context _context;
        };
        std::vector<group_read> reads;
        const auto take_groups = [&](bool with_entries) {
            std::string from;
            int replans = 0;
            for (;;) {
                if (stopping()) {
                    throw link_closed{};
                }
                auto route = _data.route(from);
                if (!route) {
                    throw std::runtime_error("no group owns key '" + from + "'");
                }
                const auto group = route->group_id();
                // As the export does: on a group this node leads, the full
                // sync holds every write committed before it began. A
                // follower's replica is read at its own applied index; what
                // it lacks then comes in the stream.
                if (auto* node = _data.local_replica(group);
                    with_entries && node != nullptr && node->is_leader()) {
                    (void)_data.read_barrier(from, _config._command_timeout).get();
                }
                const auto now = now_ms();
                group_read read;
                std::optional<std::string> next;
                std::shared_ptr<redis_feed_tap> tap;
                auto served =
                    _data.with_local_state_machine(group, [&](auto& sm, const auto& d) -> bool {
                        if (!d._range.contains(from)) {
                            return false;
                        }
                        auto& kv = redis_gateway_detail::kv_of(sm);
                        // On the types, not the locals (clang 18; see the
                        // export job).
                        using sm_type = std::remove_cvref_t<decltype(sm)>;
                        using kv_type = std::remove_cvref_t<decltype(kv)>;
                        if constexpr (requires(sm_type& m) { m.last_applied_index(); }) {
                            read._index = static_cast<std::uint64_t>(sm.last_applied_index());
                        } else if constexpr (requires(kv_type& k) { k.last_applied_index(); }) {
                            read._index = static_cast<std::uint64_t>(kv.last_applied_index());
                        } else if constexpr (requires(kv_type& k) { k.applied_index(); }) {
                            read._index = static_cast<std::uint64_t>(kv.applied_index());
                        }
                        tap = feed_take_locked(group, kv, read._index);
                        read._context = value_access::context_of(sm);
                        if (with_entries) {
                            kv.scan_keys(from, d._range._end,
                                         [&](const std::string& key, std::uint64_t expire,
                                             redis_value_type) {
                                             if (expire != 0 && expire <= now) {
                                                 return true;
                                             }
                                             if (auto e = kv.lookup(key)) {
                                                 read._entries.emplace_back(key, std::move(e));
                                             }
                                             return true;
                                         });
                        }
                        next = d._range._end;
                        return true;
                    });
                if (!served) {
                    throw std::runtime_error(
                        "no replica here of the group owning '" + from +
                        "'; replicate from a gateway with a replica of every group");
                }
                if (!*served) {
                    if (++replans > 16) {
                        throw std::runtime_error("the groups kept moving; retry");
                    }
                    continue;
                }
                std::ostringstream n;
                n << group;
                groups.push_back({n.str(), group, std::move(tap)});
                reads.push_back(std::move(read));
                if (!next) {
                    return;
                }
                from = *next;
            }
        };

        // A resume (Requirement 6.4): the replica's offset is the last byte
        // it has; the newest checkpoint at or before it, if every group is
        // the same and its feed still holds the checkpoint's index.
        bool resumed = false;
        if (request._replid != "?" && request._offset > 0) {
            if (auto cp = _feed_checkpoints.at_or_before(request._replid, request._offset - 1)) {
                take_groups(false);
                bool ok = cp->second.size() == groups.size();
                for (const auto& g : groups) {
                    auto it = cp->second.find(g._name);
                    ok = ok && it != cp->second.end() &&
                         !g._tap->feed()->read_after(it->second, 0)._lost;
                }
                if (ok) {
                    replid = request._replid;
                    offset = request._offset - 1;
                    cursors = cp->second;
                    _feed_checkpoints.truncate_after(replid, offset);
                    send("+CONTINUE " + replid + "\r\n");
                    replica->_partial_syncs.fetch_add(1);
                    resumed = true;
                } else {
                    feed_release(groups);
                    groups.clear();
                    reads.clear();
                }
            }
        }
        if (!resumed) {
            // A full sync (Requirement 6.1).
            take_groups(true);
            replid = redis_new_replid();
            replica->_state.store(redis_feed_replica::state::send_bulk);
            send("+FULLRESYNC " + replid + " 0\r\n");
            std::vector<std::pair<std::string, std::string>> aux{
                {"redis-ver", "7.2.0"},
                {"kythira-ver", std::to_string(k_redis_format_level)},
                {"ctime", std::to_string(now_ms() / 1000)},
                {"kythira-consistency", "per-group"},
            };
            for (std::size_t i = 0; i < groups.size(); ++i) {
                aux.emplace_back("kythira-group",
                                 groups[i]._name + ":" + std::to_string(reads[i]._index));
            }
            // Disk-less (`$EOF:<mark>`) when the replica takes it: the file
            // goes out as it is written. Otherwise its length comes first.
            class link_sink final : public rdb_byte_sink {
            public:
                link_sink(std::function<void(std::string)> out, std::size_t at)
                    : _out(std::move(out)), _at(at) {}
                void write(std::span<const std::uint8_t> bytes) override {
                    _buf.append(reinterpret_cast<const char*>(bytes.data()), bytes.size());
                    if (_buf.size() >= _at) {
                        _out(std::exchange(_buf, {}));
                    }
                }
                void finish() override {
                    if (!_buf.empty()) {
                        _out(std::exchange(_buf, {}));
                    }
                }

            private:
                std::function<void(std::string)> _out;
                std::size_t _at;
                std::string _buf;
            };
            std::string whole;
            const auto mark = redis_new_replid();
            const auto acks_before = replica->_acked_ms.load();
            link_sink sink(
                [&](std::string bytes) {
                    if (capa_eof) {
                        send(std::move(bytes));
                    } else {
                        whole += bytes;
                    }
                },
                chunk);
            if (capa_eof) {
                send("$EOF:" + mark + "\r\n");
            }
            std::uint64_t refused = 0;
            {
                redis_rdb_export_writer writer(sink, format, aux);
                for (const auto& code : catalog_libraries()) {
                    writer.library(code);
                }
                writer.select_db(0);
                for (auto& r : reads) {
                    for (auto& [key, entry] : r._entries) {
                        std::string bytes;
                        if (redis_entry_type(*entry) == redis_value_type::string) {
                            auto value = value_access::read(r._context, *entry);
                            if (!value) {
                                continue;
                            }
                            const auto view = value->view();
                            bytes.assign(reinterpret_cast<const char*>(view.data()), view.size());
                        }
                        if (writer.add(key, redis_rdb_value_of(*entry, bytes),
                                       entry->_expire_at_ms)) {
                            ++refused;
                        }
                    }
                    r._entries.clear();
                }
                writer.finish();
            }
            if (capa_eof) {
                send(mark);
                // The replica finds the end by the mark being the last
                // bytes it has read, so nothing may follow it until the
                // replica loaded the file and said so with its first ACK
                // (as Redis puts a disk-less replica online).
                const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{60};
                while (replica->_acked_ms.load() == acks_before) {
                    if (stopping()) {
                        throw link_closed{};
                    }
                    if (std::chrono::steady_clock::now() >= deadline || !link->_push({})) {
                        why = "the replica did not acknowledge the sync within 60 s";
                        throw link_closed{};
                    }
                    std::this_thread::sleep_for(std::chrono::milliseconds{5});
                }
            } else {
                send("$" + std::to_string(whole.size()) + "\r\n");
                for (std::size_t at = 0; at < whole.size(); at += chunk) {
                    send(whole.substr(at, chunk));
                }
            }
            if (refused != 0) {
                _logger.log(log_level::warning,
                            "redis replication out: values the RDB version cannot hold were left "
                            "out",
                            {{"refused", std::to_string(refused)},
                             {"version", std::to_string(format._version)}});
            }
            for (std::size_t i = 0; i < groups.size(); ++i) {
                cursors[groups[i]._name] = reads[i]._index;
            }
            offset = 0;
            _feed_checkpoints.record(replid, 0, cursors);
            replica->_full_syncs.fetch_add(1);
        }
        reads.clear();
        {
            std::lock_guard lock(_feed_mutex);
            replica->_replid = replid;
        }
        replica->_offset.store(offset);
        replica->_state.store(redis_feed_replica::state::online);
        _logger.log(log_level::info, "redis replication out: replica online",
                    {{"replica", replica->_ip + ":" + std::to_string(replica->_listening_port)},
                     {"replid", replid},
                     {"sync", resumed ? "partial" : "full"},
                     {"groups", std::to_string(groups.size())}});

        // The stream (Requirements 6.2-6.3).
        std::int64_t last_checkpoint = offset;
        auto last_check = std::chrono::steady_clock::now();
        auto last_sent = last_check;
        const auto stream = [&](std::string bytes) {
            offset += static_cast<std::int64_t>(bytes.size());
            send(std::move(bytes));
            replica->_offset.store(offset);
            replica->mark(offset, cursors);
            if (offset - last_checkpoint >= 64 * 1024) {
                _feed_checkpoints.record(replid, offset, cursors);
                last_checkpoint = offset;
            }
            last_sent = std::chrono::steady_clock::now();
        };
        stream("*2\r\n$6\r\nSELECT\r\n$1\r\n0\r\n");
        while (!stopping()) {
            const auto seen = _feed_signal->generation();
            std::string out;
            for (const auto& g : groups) {
                auto& cursor = cursors[g._name];
                auto read = g._tap->feed()->read_after(cursor, chunk);
                if (read._lost) {
                    why = "group " + g._name + "'s feed no longer holds index " +
                          std::to_string(cursor);
                    throw link_closed{};
                }
                for (const auto& b : read._blocks) {
                    redis_feed_render(b, format, out);
                }
                cursor = std::max(cursor, read._applied);
                if (out.size() >= chunk) {
                    break;
                }
            }
            if (replica->_getack.exchange(false)) {
                out += "*3\r\n$8\r\nREPLCONF\r\n$6\r\nGETACK\r\n$1\r\n*\r\n";
            }
            const auto now = std::chrono::steady_clock::now();
            if (out.empty() && now - last_sent >= std::chrono::seconds{10}) {
                out = "*1\r\n$4\r\nPING\r\n";
            }
            if (!out.empty()) {
                stream(std::move(out));
                continue;
            }
            if (now - last_check >= std::chrono::seconds{1}) {
                last_check = now;
                if (!feed_groups_intact(groups)) {
                    why = "the groups changed (a split, merge or snapshot install)";
                    throw link_closed{};
                }
                if (!link->_push({})) {
                    why = "the replica disconnected";
                    throw link_closed{};
                }
            }
            (void)_feed_signal->wait(seen, std::chrono::milliseconds{100});
        }
    } catch (const link_closed&) {
    } catch (const std::exception& e) {
        why = e.what();
        // Redis answers a refused sync with an error line the replica logs.
        (void)link->_push("-ERR " + why + "\r\n");
    }
    _logger.log(log_level::info, "redis replication out: replica stream ended",
                {{"replica", replica->_ip + ":" + std::to_string(replica->_listening_port)},
                 {"offset", std::to_string(offset)},
                 {"reason", why}});
    feed_release(groups);
    {
        std::lock_guard lock(_feed_mutex);
        std::erase(_feed_replicas, replica);
    }
    link->_close();
    replica->_done.store(true);
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::stop_replication(session& s, const std::string& why)
    -> void {
    std::string id;
    {
        std::lock_guard lock(_replica_mutex);
        if (!_replica) {
            _read_only_replica.store(false);
            return;
        }
        id = _replica->_job;
        _replica_stops.insert(id);
    }
    // The worker stops after the command it is applying (it looks between
    // commands, and every second while it waits for one).
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{90};
    for (;;) {
        bool running = false;
        {
            std::lock_guard lock(_migration_workers_mutex);
            auto it = _migration_workers.find(id);
            running = it != _migration_workers.end() && !it->second._done->load();
        }
        if (!running || std::chrono::steady_clock::now() >= deadline) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{20});
    }
    // A job no worker runs (pending, paused) ends here.
    auto store = migration_store();
    try {
        if (auto read = store->get(id); read && !redis_migration_finished(read->_job._state)) {
            (void)redis_migration_apply_control(*store, id, redis_migration_control::cancel,
                                                now_ms());
        }
    } catch (const std::exception& e) {
        _logger.log(log_level::warning, "redis replication: could not end the job",
                    {{"job", id}, {"error", e.what()}});
    }
    {
        std::lock_guard lock(_replica_mutex);
        if (_replica && _replica->_job == id) {
            _replica.reset();
        }
        _migration_credentials.erase(id);
        _replica_stops.erase(id);
    }
    _read_only_replica.store(false);
    audit(s, "REPLICAOF", why + ": replication job " + id + " stopped");
    _logger.log(log_level::info, "redis replication: stopped", {{"job", id}, {"why", why}});
}

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::handle_replicaof(session& s, const resp_command& cmd)
    -> std::string {
    const auto name = resp_to_upper(cmd._argv[0]);
    if (auto e = authorize(s, name, {})) {
        return *e;
    }
    if constexpr (k_string_only_store) {
        return s._writer.error(std::string(k_redis_string_only_store_error));
    } else {
        auto parsed = parse_redis_replicaof(cmd._argv);
        if (const auto* err = std::get_if<std::string>(&parsed)) {
            return s._writer.error(*err);
        }
        auto& c = std::get<redis_replicaof_command>(parsed);
        if (c._no_one) {
            stop_replication(s, name + " NO ONE");
            return s._writer.simple_string("OK");
        }
        auto& o = c._options;
        if (is_own_endpoint(o._host, o._port)) {
            return s._writer.error(
                "ERR " + name +
                " a gateway of this Kythira cluster is pointless: the keyspace is shared");
        }
        auto store = migration_store();
        {
            std::lock_guard lock(_replica_mutex);
            if (_replica && _replica->_host == o._host && _replica->_port == o._port &&
                !_replica_stops.contains(_replica->_job)) {
                auto read = store->get(_replica->_job);
                if (read && !redis_migration_finished(read->_job._state)) {
                    return s._writer.simple_string("OK Already connected to specified master");
                }
            }
        }
        if (auto err = prepare_migration_endpoint(o)) {
            return s._writer.error(*err);
        }
        // One primary at a time: replicating from another ends the first.
        stop_replication(s, name + " " + o._host + ":" + std::to_string(o._port));

        redis_migration_job job;
        const auto now = now_ms();
        {
            static std::atomic<std::uint64_t> serial{0};
            std::ostringstream id;
            id << "replicate-in-" << now << "-" << std::hex << (std::random_device{}() & 0xffffU)
               << "-" << serial.fetch_add(1);
            job._id = id.str();
        }
        job._kind = redis_migration_kind::replicate_in;
        job._source = o._host + ":" + std::to_string(o._port);
        job._destination = "this cluster";
        job._operator = s._identity ? s._identity->_user : std::string{};
        if (o._user) {
            job._options["user"] = *o._user;
        }
        if (o._tls) {
            job._options["tls"] = "1";
        }
        if (redis_endpoint_portable(o)) {
            job._credentials_ref = redis_endpoint_ref_encode(o);
        }
        {
            std::lock_guard lock(_replica_mutex);
            // Replication keeps the endpoint here too: the cluster's
            // replica state belongs to this front end.
            _migration_credentials[job._id] = o;
            redis_replica_status r;
            r._host = o._host;
            r._port = o._port;
            r._job = job._id;
            r._down_since_ms = now;
            _replica = std::move(r);
        }
        _read_only_replica.store(true);
        try {
            if (!redis_migration_create(*store, job, now)) {
                stop_replication(s, "job id taken");
                return s._writer.error("ERR migration job id taken, retry");
            }
            auto claimed = redis_migration_claim(*store, job._id, migration_owner(), now,
                                                 k_migration_lease_ms);
            if (!claimed) {
                stop_replication(s, "job not claimed");
                return s._writer.error("ERR could not claim the new migration job");
            }
            audit(s, name, job._source + " as job " + job._id);
            _logger.log(log_level::info, "redis migration: job created",
                        {{"job", job._id},
                         {"kind", redis_migration_kind_name(job._kind)},
                         {"source", job._source},
                         {"destination", job._destination},
                         {"operator", job._operator}});
            start_migration_worker(std::move(*claimed));
        } catch (const std::exception& e) {
            stop_replication(s, "job store failed");
            return s._writer.error(std::string("ERR migration job store: ") + e.what());
        }
        return s._writer.simple_string("OK");
    }
}

/// One inbound replication job. It connects, authenticates and asks for the
/// stream after its recorded offset (a full sync the first time, or when
/// the primary no longer holds that offset), loads a snapshot through the
/// key writer, then applies the stream command by command as the job's
/// operator, acknowledging the offset every second. A lost link is retried
/// with backoff, resuming with PSYNC; the offset and replication id are
/// recorded under the job's lease every second.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::run_replicate_in_job(redis_migration_job job) -> void {
    if constexpr (k_string_only_store) {
        return;
    } else {
        auto store = migration_store();
        const auto epoch = job._lease._epoch;
        const auto finish = [&](std::optional<std::string> error) {
            try {
                redis_migration_finish(*store, job._id, epoch, now_ms(), std::move(error));
            } catch (const redis_migration_lease_lost&) {
            }
        };
        const auto status = [&](auto&& change) {
            std::lock_guard lock(_replica_mutex);
            if (_replica && _replica->_job == job._id) {
                change(*_replica);
            }
        };
        // The cluster stays read-only after a failure, until REPLICAOF NO
        // ONE: writes there would fork it from its primary.
        const auto epilogue = [&] {
            std::optional<redis_migration_state> state;
            try {
                if (auto read = store->get(job._id)) {
                    state = read->_job._state;
                }
            } catch (const std::exception&) {
            }
            std::lock_guard lock(_replica_mutex);
            if (!state || !redis_migration_finished(*state)) {
                return;
            }
            _migration_credentials.erase(job._id);
            if (*state == redis_migration_state::failed) {
                if (_replica && _replica->_job == job._id) {
                    _replica->_link_up = false;
                    _replica->_state = "connect";
                }
                return;
            }
            if (_replica && _replica->_job == job._id) {
                _replica.reset();
                _read_only_replica.store(false);
            }
        };
        auto identity = _acl.identity_of(job._operator);
        std::string credentials_error;
        auto found_endpoint = migration_endpoint(job, credentials_error);
        const bool have_credentials = found_endpoint.has_value();
        redis_replicaof_options opt = found_endpoint.value_or(redis_replicaof_options{});
        if (!identity || !have_credentials) {
            finish(!identity ? "the operator '" + job._operator + "' no longer exists"
                   : !credentials_error.empty()
                       ? credentials_error
                       : std::string("the primary's credentials are gone; REPLICAOF again"));
            epilogue();
            return;
        }
        std::shared_ptr<boost::asio::ssl::context> tls;
        if (opt._tls) {
            try {
                tls = redis_gateway_detail::replica_tls_context(opt);
            } catch (const std::exception& e) {
                finish(std::string("TLS: ") + e.what());
                epilogue();
                return;
            }
        }
        std::uint16_t listening_port = 0;
        try {
            if (!_config._listen.empty()) {
                listening_port = redis_gateway_detail::parse_listen(_config._listen).second;
            }
        } catch (const std::exception&) {
        }

        session rs;
        rs._identity = identity;
        rs._source = "replication:" + job._id;
        rs._replication = true;

        std::string replid;
        if (auto it = job._options.find("master-replid"); it != job._options.end()) {
            replid = it->second;
        }
        std::int64_t applied = replid.empty() ? -1 : static_cast<std::int64_t>(job._position);
        auto counts = job._counts;
        auto refusals = job._refusals;
        constexpr std::size_t k_refusals_kept = 100;
        status([&](redis_replica_status& r) {
            r._replid = replid;
            r._offset = applied;
            r._commands = counts["commands-applied"];
            r._full_syncs = counts["full-syncs"];
            r._partial_syncs = counts["partial-syncs"];
        });

        enum class stop_reason : std::uint8_t {
            signalled,
            stopping,
            no_one
        };
        struct stop_now {
            stop_reason _why;
        };
        struct job_failure {
            std::string _what;
        };
        std::uint64_t last_record = 0;
        std::string peer_text;
        if (auto it = job._options.find("peer"); it != job._options.end()) {
            peer_text = it->second;
        }
        const auto record = [&](bool force) {
            const auto now = now_ms();
            if (!force && now < last_record + 1000) {
                return;
            }
            last_record = now;
            const auto signal = redis_migration_record(
                *store, job._id, epoch, now, k_migration_lease_ms, [&](redis_migration_job& j) {
                    j._position = applied < 0 ? 0 : static_cast<std::uint64_t>(applied);
                    if (!peer_text.empty()) {
                        j._options["peer"] = peer_text;
                    }
                    if (replid.empty()) {
                        j._options.erase("master-replid");
                    } else {
                        j._options["master-replid"] = replid;
                    }
                    j._counts = counts;
                    j._refusals = refusals;
                });
            if (signal != redis_migration_signal::carry_on) {
                throw stop_now{stop_reason::signalled};
            }
        };
        const auto check_stop = [&] {
            if (_migration_stopping.load() || !_running.load()) {
                throw stop_now{stop_reason::stopping};
            }
            std::lock_guard lock(_replica_mutex);
            if (_replica_stops.contains(job._id)) {
                throw stop_now{stop_reason::no_one};
            }
        };
        const auto refuse = [&](const std::vector<std::string>& argv, std::string_view why) {
            ++counts["commands-failed"];
            if (refusals.size() < k_refusals_kept) {
                refusals.push_back("0 " + (argv.size() > 1 ? argv[1] : std::string("-")) +
                                   " error " + argv[0] + ": " + std::string(why));
            }
        };
        const auto error_text = [](const std::string& reply) {
            return reply.size() >= 3 ? reply.substr(1, reply.size() - 3) : reply;
        };
        const auto retryable = [](const std::string& reply) {
            return reply.starts_with('-') &&
                   (reply.find("retry") != std::string::npos || reply.starts_with("-TRYAGAIN") ||
                    reply.starts_with("-LOADING") || reply.starts_with("-CLUSTERDOWN"));
        };
        // One command as the operator, retried while the cluster says so
        // (a leader moving, a group splitting).
        //
        // A proposal that timed out may still commit, so a retry can apply
        // the command twice. Each attempt therefore proposes under the same
        // stream fence (redis_stream_fence.hpp): the job and replication id
        // name the stream, and `position`, the command's offset in it,
        // places it. Every group at level 6 applies the command once.
        const auto run_one = [&](const std::vector<std::string>& argv, std::int64_t position) {
            resp_command c;
            c._argv = argv;
            const auto upper = resp_to_upper(argv[0]);
            std::string reply;
            for (int attempt = 0; attempt < 8; ++attempt) {
                if (attempt > 0) {
                    std::this_thread::sleep_for(
                        std::chrono::milliseconds{50 << std::min(attempt, 5)});
                }
                if (position >= 0 && !replid.empty()) {
                    rs._stream_fence = redis_stream_fence{job._id + ":" + replid,
                                                          static_cast<std::uint64_t>(position)};
                }
                rs._stream_fence_part = 0;
                reply = execute_command(rs, upper, c);
                rs._stream_fence.reset();
                if (!retryable(reply)) {
                    break;
                }
            }
            return reply;
        };
        // A command the cluster still answers "retry" after run_one's
        // attempts is not refused: refusing it would move the offset past
        // a write Kythira never made, and the primary would not send it
        // again. The link is dropped instead, so the stream resumes with
        // the command (PSYNC after the last applied byte) once the cluster
        // takes writes again.
        const auto still_retrying = [&](const std::vector<std::string>& argv,
                                        const std::string& reply) {
            ++counts["commands-deferred"];
            throw redis_psync_error("the cluster did not take " + argv[0] + " at offset " +
                                        std::to_string(applied) + ": " + error_text(reply),
                                    true);
        };
        const auto apply = [&](const std::vector<std::string>& argv, std::int64_t position) {
            const auto reply = run_one(argv, position);
            if (retryable(reply)) {
                still_retrying(argv, reply);
            }
            if (reply.starts_with('-')) {
                refuse(argv, error_text(reply));
            } else {
                ++counts["commands-applied"];
            }
        };
        // The keys a command names, from the registry's key positions.
        const auto keys_of = [](const std::vector<std::string>& argv) {
            std::vector<std::string> keys;
            const auto* info = find_redis_command(resp_to_upper(argv[0]));
            if (info == nullptr) {
                return keys;
            }
            for (const auto k : redis_cluster::command_keys(*info, argv)) {
                keys.emplace_back(k);
            }
            return keys;
        };
        // A MULTI block: one transaction when transactions are on;
        // otherwise its commands one by one, which keeps the block whole
        // only when one group holds every key (Requirement 5.2).
        const auto apply_block = [&](const std::vector<std::vector<std::string>>& block) {
            if (block.empty()) {
                return;
            }
            if (!_config._transactions) {
                std::set<group_id_type> groups;
                for (const auto& argv : block) {
                    for (const auto& key : keys_of(argv)) {
                        if (auto desc = _data.route(key)) {
                            groups.insert(desc->group_id());
                        }
                    }
                }
                if (groups.size() > 1) {
                    throw job_failure{"CROSSSLOT the primary's MULTI block at offset " +
                                      std::to_string(applied) +
                                      " spans several Kythira groups and transactions are off"};
                }
                // The commands of a block share its start offset; each
                // takes the next position after it, all below the offset
                // of the command after the block.
                std::int64_t position = applied;
                for (const auto& argv : block) {
                    apply(argv, position++);
                }
                return;
            }
            // A transaction goes unfenced: its writes commit through the
            // transaction layer, not as one group's log entry.
            std::string reply;
            for (int attempt = 0; attempt < 8; ++attempt) {
                if (attempt > 0) {
                    std::this_thread::sleep_for(
                        std::chrono::milliseconds{50 << std::min(attempt, 5)});
                }
                resp_command multi;
                multi._argv = {"MULTI"};
                (void)execute_command(rs, "MULTI", multi);
                for (const auto& argv : block) {
                    resp_command c;
                    c._argv = argv;
                    (void)execute_command(rs, resp_to_upper(argv[0]), c);
                }
                resp_command exec;
                exec._argv = {"EXEC"};
                reply = execute_command(rs, "EXEC", exec);
                if (!retryable(reply)) {
                    break;
                }
            }
            if (retryable(reply)) {
                still_retrying(block.front(), reply);
            }
            auto tree = parse_resp2_reply(reply);
            if (!tree || tree->_kind != redis_reply_kind::array) {
                const auto why = tree ? tree->_text : std::string("unreadable EXEC reply");
                for (const auto& argv : block) {
                    refuse(argv, why);
                }
                return;
            }
            for (std::size_t i = 0; i < block.size(); ++i) {
                if (i < tree->_elements.size() && tree->_elements[i].is_error()) {
                    refuse(block[i], tree->_elements[i]._text);
                } else {
                    ++counts["commands-applied"];
                }
            }
        };

        std::uint64_t backoff_ms = 0;
        int failed_syncs = 0;
        try {
            for (;;) {
                check_stop();
                record(false);
                std::string link_error;
                try {
                    status([&](redis_replica_status& r) { r._state = "connecting"; });
                    redis_forward_link link(tls);
                    link.set_deadline(std::chrono::steady_clock::now() + std::chrono::seconds{10});
                    link.connect(opt._host, opt._port);
                    note_insecure(job._id, opt);
                    redis_gateway_detail::forward_psync_link stream(link);
                    redis_psync_client client(stream);
                    if (!opt._iam_service.empty()) {
                        if (auto err = resolve_migration_password(opt)) {
                            throw std::runtime_error(*err);
                        }
                    }
                    // Name ourselves to the primary and learn what it is
                    // (Requirement 1.5), as copies and verifications do.
                    redis_psync_hello hello;
                    hello._introduction = redis_peer_introduction(_config._kythira_version);
                    hello._ask_info = true;
                    const auto start =
                        client.handshake(opt, listening_port, replid, applied, hello);
                    if (!start._info.empty()) {
                        auto text =
                            redis_peer_describe(redis_detect_peer(start._info, opt._host, false));
                        if (text != peer_text) {
                            peer_text = std::move(text);
                            _logger.log(log_level::info, "redis migration: the primary",
                                        {{"job", job._id}, {"peer", peer_text}});
                        }
                    }
                    if (start._full) {
                        status([&](redis_replica_status& r) { r._state = "sync"; });
                        // A crash while the snapshot loads must sync again.
                        replid.clear();
                        applied = -1;
                        ++counts["full-syncs"];
                        record(true);
                        redis_rdb_import_options iopt;
                        iopt._source = job._source;
                        iopt._load_library = [this, &rs](const std::string& code) {
                            return job_load_library(rs, code);
                        };
                        migration_sink sink(*this, rs);
                        redis_key_writer_options w;
                        w._max_value_bytes = _config._max_value_bytes;
                        w._max_collection_elements = _config._max_collection_elements;
                        w._max_collection_bytes = _config._max_collection_bytes;
                        if constexpr (k_transactional) {
                            w._transactional = _config._transactions;
                        }
                        const auto base = counts;
                        const auto merge = [&](const redis_key_writer_counts& c,
                                               std::uint64_t functions = 0,
                                               std::uint64_t functions_loaded = 0) {
                            counts = base;
                            for (const auto& [k, v] :
                                 redis_rdb_import_counts(c, 0, functions, 0, functions_loaded)) {
                                counts["sync." + k] = v;
                            }
                        };
                        auto result = redis_rdb_import(
                            client.rdb(), sink, iopt, w, 0, [this] { return now_ms(); },
                            [&](const redis_key_writer_checkpoint&,
                                const redis_key_writer_counts& c) {
                                check_stop();
                                merge(c);
                                record(false);
                            },
                            [&] {
                                check_stop();
                                record(false);
                            });
                        merge(result._counts, result._functions, result._functions_loaded);
                        for (const auto& r : result._refusals) {
                            if (refusals.size() >= k_refusals_kept) {
                                break;
                            }
                            refusals.push_back(redis_refusal_line(r));
                        }
                        if (!result._error.empty()) {
                            if (++failed_syncs >= 5) {
                                throw job_failure{"full sync: " + result._error};
                            }
                            throw redis_psync_error("full sync: " + result._error, true);
                        }
                        client.finish_rdb();
                        failed_syncs = 0;
                        replid = start._replid;
                        applied = start._offset;
                        record(true);
                    } else {
                        ++counts["partial-syncs"];
                        replid = start._replid;
                    }
                    backoff_ms = 0;
                    status([&](redis_replica_status& r) {
                        r._state = "connected";
                        r._link_up = true;
                        r._replid = replid;
                        r._offset = applied;
                        r._last_io_ms = now_ms();
                        r._last_error.clear();
                        r._full_syncs = counts["full-syncs"];
                        r._partial_syncs = counts["partial-syncs"];
                    });
                    _logger.log(log_level::info, "redis replication: streaming",
                                {{"job", job._id},
                                 {"primary", job._source},
                                 {"full", start._full ? "yes" : "no"},
                                 {"offset", std::to_string(applied)}});
                    // The stream. Offsets move once a command is applied; a
                    // MULTI block's move at its EXEC, so a link lost inside
                    // a block resumes before it.
                    std::int64_t db = 0;
                    bool in_multi = false;
                    std::vector<std::vector<std::string>> block;
                    std::int64_t block_bytes = 0;
                    auto last_ack = std::chrono::steady_clock::now();
                    client.ack(applied);
                    for (;;) {
                        check_stop();
                        const auto since = std::chrono::steady_clock::now() - last_ack;
                        const auto wait = since >= std::chrono::seconds{1}
                                              ? std::chrono::milliseconds{0}
                                              : std::chrono::ceil<std::chrono::milliseconds>(
                                                    std::chrono::seconds{1} - since);
                        auto cmd = client.next(wait);
                        if (std::chrono::steady_clock::now() - last_ack >=
                            std::chrono::seconds{1}) {
                            client.ack(applied);
                            last_ack = std::chrono::steady_clock::now();
                            record(false);
                            status([&](redis_replica_status& r) {
                                r._offset = applied;
                                r._commands = counts["commands-applied"];
                            });
                        }
                        if (!cmd) {
                            continue;
                        }
                        const auto bytes = static_cast<std::int64_t>(cmd->_bytes);
                        auto& argv = cmd->_argv;
                        switch (redis_psync_classify(argv)) {
                            case redis_psync_action::skip:
                                (in_multi ? block_bytes : applied) += bytes;
                                break;
                            case redis_psync_action::getack:
                                client.ack(applied);
                                last_ack = std::chrono::steady_clock::now();
                                (in_multi ? block_bytes : applied) += bytes;
                                break;
                            case redis_psync_action::select:
                                db = 0;
                                if (argv.size() == 2) {
                                    (void)std::from_chars(argv[1].data(),
                                                          argv[1].data() + argv[1].size(), db);
                                }
                                (in_multi ? block_bytes : applied) += bytes;
                                break;
                            case redis_psync_action::multi:
                                in_multi = true;
                                block.clear();
                                block_bytes = bytes;
                                break;
                            case redis_psync_action::exec:
                                if (in_multi) {
                                    if (db == 0) {
                                        apply_block(block);
                                    } else {
                                        counts["commands-other-db"] += block.size();
                                    }
                                    ++counts["transactions"];
                                    applied += block_bytes;
                                    in_multi = false;
                                    block.clear();
                                    block_bytes = 0;
                                }
                                applied += bytes;
                                break;
                            case redis_psync_action::apply:
                                if (in_multi) {
                                    block.push_back(std::move(argv));
                                    block_bytes += bytes;
                                    break;
                                }
                                if (db == 0) {
                                    apply(argv, applied);
                                } else {
                                    ++counts["commands-other-db"];
                                }
                                applied += bytes;
                                break;
                        }
                        status([&](redis_replica_status& r) {
                            r._last_io_ms = now_ms();
                            r._offset = applied;
                        });
                    }
                } catch (const redis_psync_error& e) {
                    if (!e.retry()) {
                        throw job_failure{e.what()};
                    }
                    link_error = e.what();
                } catch (const stop_now&) {
                    throw;
                } catch (const job_failure&) {
                    throw;
                } catch (const redis_migration_lease_lost&) {
                    throw;
                } catch (const std::exception& e) {
                    link_error = e.what();
                }
                const auto now = now_ms();
                status([&](redis_replica_status& r) {
                    if (r._link_up || r._down_since_ms == 0) {
                        r._down_since_ms = now;
                    }
                    r._link_up = false;
                    r._state = "connect";
                    r._last_error = link_error;
                    r._offset = applied;
                });
                _logger.log(log_level::warning, "redis replication: link down",
                            {{"job", job._id},
                             {"primary", job._source},
                             {"error", link_error},
                             {"offset", std::to_string(applied)}});
                // Back off, half a second doubling to half a minute, still
                // renewing the lease and answering a stop.
                backoff_ms = std::clamp<std::uint64_t>(backoff_ms * 2, 500, 30000);
                const auto until =
                    std::chrono::steady_clock::now() + std::chrono::milliseconds{backoff_ms};
                while (std::chrono::steady_clock::now() < until) {
                    check_stop();
                    record(false);
                    std::this_thread::sleep_for(std::chrono::milliseconds{50});
                }
            }
        } catch (const stop_now& stop) {
            if (stop._why == stop_reason::stopping) {
                redis_migration_release(*store, job._id, epoch, now_ms());
                return;
            }
            if (stop._why == stop_reason::no_one) {
                try {
                    record(true);
                } catch (const stop_now&) {
                } catch (const redis_migration_lease_lost&) {
                }
                finish(std::nullopt);
            }
            _logger.log(log_level::info, "redis replication: ended",
                        {{"job", job._id}, {"offset", std::to_string(applied)}});
        } catch (const job_failure& f) {
            try {
                record(true);
            } catch (const stop_now&) {
            } catch (const redis_migration_lease_lost&) {
            }
            status([&](redis_replica_status& r) { r._last_error = f._what; });
            _logger.log(log_level::error, "redis replication: failed",
                        {{"job", job._id}, {"error", f._what}});
            finish(f._what);
        } catch (const redis_migration_lease_lost&) {
            _logger.log(log_level::warning, "redis migration: lease lost", {{"job", job._id}});
            return;
        }
        epilogue();
    }
}

// ── Bulk copy into the cluster (redis-migration-tooling task 7) ─────────────

template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::copy_from_command(session& s, const resp_command& cmd)
    -> std::string {
    if constexpr (k_string_only_store) {
        return s._writer.error(std::string(k_redis_string_only_store_error));
    } else {
        auto parsed = parse_redis_copy_from(cmd._argv);
        if (const auto* err = std::get_if<std::string>(&parsed)) {
            return s._writer.error(*err);
        }
        auto o = std::get<redis_copy_options>(std::move(parsed));
        auto& e = o._endpoint;
        if (is_own_endpoint(e._host, e._port)) {
            return s._writer.error(std::string("ERR KYTHIRA.MIGRATE ") + (o._out ? "TO" : "FROM") +
                                   " a gateway of this Kythira cluster is pointless: the "
                                   "keyspace is shared");
        }
        if (auto err = prepare_migration_endpoint(e)) {
            return s._writer.error(*err);
        }
        redis_migration_job job;
        const auto now = now_ms();
        {
            static std::atomic<std::uint64_t> serial{0};
            std::ostringstream id;
            id << (o._out ? "copy-out-" : "copy-in-") << now << "-" << std::hex
               << (std::random_device{}() & 0xffffU) << "-" << serial.fetch_add(1);
            job._id = id.str();
        }
        const auto endpoint = e._host + ":" + std::to_string(e._port);
        job._kind = o._out ? redis_migration_kind::copy_out : redis_migration_kind::copy_in;
        job._db = o._db;
        job._source = o._out ? "this cluster" : endpoint;
        job._destination = o._out ? endpoint : "this cluster";
        job._operator = s._identity ? s._identity->_user : std::string{};
        job._options["db"] = std::to_string(o._db);
        job._options["count"] = std::to_string(o._count);
        job._options["on-conflict"] = std::string(redis_on_conflict_name(o._on_conflict));
        if (!o._out) {
            job._options["notify"] = std::string(redis_copy_notify_name(o._notify));
            job._options["threshold"] = std::to_string(o._threshold);
        }
        if (!o._match.empty()) {
            job._options["match"] = o._match;
        }
        if (o._keys_per_second != 0) {
            job._options["rate"] = std::to_string(o._keys_per_second);
        }
        if (o._bytes_per_second != 0) {
            job._options["bytes"] = std::to_string(o._bytes_per_second);
        }
        if (o._prefix) {
            job._options["prefix-old"] = o._prefix->first;
            job._options["prefix-new"] = o._prefix->second;
        }
        if (o._verify) {
            job._options["verify"] = "1";
        }
        if (e._user) {
            job._options["user"] = *e._user;
        }
        if (e._tls) {
            job._options["tls"] = "1";
        }
        auto store = migration_store();
        // Credentials by reference go into the job, so any worker can run
        // it; an inline password stays in this front end's memory only.
        if (redis_endpoint_portable(e)) {
            job._credentials_ref = redis_endpoint_ref_encode(e);
        } else {
            std::lock_guard lock(_replica_mutex);
            _migration_credentials[job._id] = e;
        }
        const auto forget = [&] {
            std::lock_guard lock(_replica_mutex);
            _migration_credentials.erase(job._id);
        };
        try {
            if (!redis_migration_create(*store, job, now)) {
                forget();
                return s._writer.error("ERR migration job id taken, retry");
            }
            auto claimed = redis_migration_claim(*store, job._id, migration_owner(), now,
                                                 k_migration_lease_ms);
            if (!claimed) {
                forget();
                return s._writer.error("ERR could not claim the new migration job");
            }
            audit(
                s, "KYTHIRA.MIGRATE",
                (o._out ? "TO " + job._destination : "FROM " + job._source) + " as job " + job._id);
            _logger.log(log_level::info, "redis migration: job created",
                        {{"job", job._id},
                         {"kind", redis_migration_kind_name(job._kind)},
                         {"source", job._source},
                         {"destination", job._destination},
                         {"operator", job._operator}});
            start_migration_worker(std::move(*claimed));
        } catch (const std::exception& ex) {
            forget();
            return s._writer.error(std::string("ERR migration job store: ") + ex.what());
        }
        if (!o._wait) {
            return s._writer.bulk(job._id);
        }
        return wait_for_migration_job(s, *store, job._id);
    }
}

/// One bulk copy job. Each source primary is walked with SCAN; every page's
/// keys are read with one pipeline of PTTL + DUMP (or TYPE + PTTL and a
/// type-specific read where DUMP is refused or its payload unreadable),
/// written through the key writer, and the SCAN cursor recorded under the
/// lease once the page is acknowledged, so a resumed job continues from
/// the page after (SCAN guarantees every key present for the whole walk is
/// returned; a page's keys may come again, and are rewritten). Then the
/// final pass: keys the source's keyspace notifications named are copied
/// again (or deleted) until few enough remain, or, without notifications,
/// a second full walk.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::run_copy_in_job(redis_migration_job job) -> void {
    if constexpr (k_string_only_store) {
        return;
    } else {
        auto store = migration_store();
        const auto epoch = job._lease._epoch;
        const auto forget_credentials = [&] {
            std::lock_guard lock(_replica_mutex);
            _migration_credentials.erase(job._id);
        };
        const auto finish = [&](std::optional<std::string> error) {
            try {
                redis_migration_finish(*store, job._id, epoch, now_ms(), std::move(error));
            } catch (const redis_migration_lease_lost&) {
            }
            forget_credentials();
        };
        auto identity = _acl.identity_of(job._operator);
        std::string credentials_error;
        auto found_endpoint = migration_endpoint(job, credentials_error);
        const bool have_credentials = found_endpoint.has_value();
        redis_replicaof_options endpoint = found_endpoint.value_or(redis_replicaof_options{});
        if (!identity || !have_credentials) {
            finish(!identity ? "the operator '" + job._operator + "' no longer exists"
                   : !credentials_error.empty()
                       ? credentials_error
                       : std::string("the source's credentials are gone; copy again"));
            return;
        }
        const auto option = [&](const std::string& k, const std::string& dflt) {
            auto it = job._options.find(k);
            return it == job._options.end() ? dflt : it->second;
        };
        const auto number = [&](const std::string& k) -> std::uint64_t {
            const auto v = option(k, "0");
            std::uint64_t n = 0;
            (void)std::from_chars(v.data(), v.data() + v.size(), n);
            return n;
        };
        const auto db = static_cast<std::int64_t>(number("db"));
        const auto count = std::max<std::uint64_t>(number("count"), 1);
        const auto match = option("match", "");
        const auto notify_mode = parse_redis_copy_notify(option("notify", "auto"))
                                     .value_or(redis_copy_notify::automatic);
        const auto threshold = number("threshold");
        std::shared_ptr<boost::asio::ssl::context> tls;
        if (endpoint._tls) {
            try {
                tls = redis_gateway_detail::replica_tls_context(endpoint);
            } catch (const std::exception& e) {
                finish(std::string("TLS: ") + e.what());
                return;
            }
        }

        session rs;
        rs._identity = identity;
        rs._source = "migration:" + job._id;
        migration_sink sink(*this, rs);
        redis_key_writer_options w;
        w._max_value_bytes = _config._max_value_bytes;
        w._max_collection_elements = _config._max_collection_elements;
        w._max_collection_bytes = _config._max_collection_bytes;
        w._on_conflict = parse_redis_on_conflict(option("on-conflict", "replace"))
                             .value_or(redis_on_conflict::replace);
        if (job._options.contains("prefix-old")) {
            w._prefix = std::make_pair(job._options["prefix-old"], job._options["prefix-new"]);
        }
        if constexpr (k_transactional) {
            w._transactional = _config._transactions;
        }
        w._key_check = [identity](const std::string& key) -> std::optional<std::string> {
            if (redis_acl::authorize(*identity, "RESTORE", {key}) != acl_decision::allow) {
                return "the operator may not write this key";
            }
            return std::nullopt;
        };
        redis_key_writer<migration_sink> writer(sink, w);

        struct remote {
            std::unique_ptr<redis_forward_link> _link;
            std::unique_ptr<redis_gateway_detail::forward_psync_link> _io;
            std::unique_ptr<redis_remote_client> _client;
        };
        struct stop_now {
            bool _release = false;  ///< the front end is stopping: hand back
            bool _cancelled = false;
        };
        struct job_failure {
            std::string _what;
        };
        bool cluster = false;
        bool discovered = false;  // SELECT waits until the source is known standalone
        redis_peer peer;
        std::string peer_text;
        std::function<void()> on_peer = [] {};
        const auto select_db = [&](redis_remote_client& c) {
            if (auto reply = c.call({"SELECT", std::to_string(db)}); reply.is_error()) {
                throw job_failure{"the source refused SELECT " + std::to_string(db) + ": " +
                                  reply._text};
            }
        };
        const auto connect = [&](const std::string& host, std::uint16_t port) {
            remote r;
            r._link = std::make_unique<redis_forward_link>(tls);
            r._link->set_deadline(std::chrono::steady_clock::now() + std::chrono::seconds{10});
            r._link->connect(host, port);
            note_insecure(job._id, endpoint);
            r._io = std::make_unique<redis_gateway_detail::forward_psync_link>(*r._link);
            r._client = std::make_unique<redis_remote_client>(*r._io);
            if (!endpoint._iam_service.empty()) {
                // An IAM token lasts 15 minutes: a new one per connection.
                if (auto err = resolve_migration_password(endpoint)) {
                    throw job_failure{*err};
                }
            }
            if (endpoint._password) {
                auto reply = endpoint._user
                                 ? r._client->call({"AUTH", *endpoint._user, *endpoint._password})
                                 : r._client->call({"AUTH", *endpoint._password});
                if (reply.is_error()) {
                    throw job_failure{"the source refused AUTH: " + reply._text};
                }
            }
            // Name ourselves to the other side (Requirement 1.5); a server
            // before Redis 7.2 refuses CLIENT SETINFO, which is fine.
            (void)r._client->pipeline(redis_peer_introduction(_config._kythira_version));
            if (db != 0 && discovered && !cluster) {
                select_db(*r._client);
            }
            return r;
        };
        std::map<std::pair<std::string, std::uint16_t>, remote> pool;
        const auto conn = [&](const std::string& host, std::uint16_t port) -> redis_remote_client& {
            auto it = pool.find({host, port});
            if (it == pool.end()) {
                it = pool.emplace(std::make_pair(host, port), connect(host, port)).first;
            }
            return *it->second._client;
        };

        // Progress: where the walk is, and the counts.
        std::string phase = option("phase", "scan");
        bool functions_done = false;
        std::size_t shard_at = number("shard");
        std::uint64_t cursor = job._position;
        const bool resumed = phase != "scan" || shard_at != 0 || cursor != 0;
        auto counts = job._counts;
        auto refusals = job._refusals;
        const auto base = counts;
        std::string final_pass = option("final-pass", "");
        std::uint64_t bytes_read = counts["bytes-read"];
        std::uint64_t keys_read = counts["keys-read"];
        std::uint64_t last_record = 0;
        const auto merge = [&] {
            counts = base;
            for (const auto& [k, v] : redis_rdb_import_counts(writer.counts(), 0, 0, 0)) {
                counts[k] += v;
            }
            counts["bytes-read"] = bytes_read;
            counts["keys-read"] = keys_read;
            for (const auto& r : writer.refusals()) {
                if (refusals.size() >= 100) {
                    break;
                }
                const auto line = redis_refusal_line(r);
                if (std::ranges::find(refusals, line) == refusals.end()) {
                    refusals.push_back(line);
                }
            }
        };
        // The copier's own counts, carried over when a job resumes.
        std::map<std::string, std::uint64_t> extra;
        for (const char* k :
             {"pages", "second-pass-pages", "keys-deleted", "keys-gone-kept", "keys-fallback",
              "keys-recopied", "catch-up-rounds", "keys-changed-left", "walks-restarted",
              "functions-loaded", "functions-refused"}) {
            if (auto it = job._counts.find(k); it != job._counts.end()) {
                extra[k] = it->second;
            }
        }
        const auto record = [&](bool force) {
            const auto now = now_ms();
            if (_migration_stopping.load() || !_running.load()) {
                throw stop_now{true};
            }
            if (!force && now < last_record + 1000) {
                return;
            }
            last_record = now;
            merge();
            const auto signal = redis_migration_record(
                *store, job._id, epoch, now, k_migration_lease_ms, [&](redis_migration_job& j) {
                    j._position = cursor;
                    j._options["phase"] = phase;
                    if (functions_done) {
                        j._options["functions"] = "done";
                    }
                    if (!peer_text.empty()) {
                        j._options["peer"] = peer_text;
                    }
                    j._options["shard"] = std::to_string(shard_at);
                    if (!final_pass.empty()) {
                        j._options["final-pass"] = final_pass;
                    }
                    j._counts = counts;
                    for (const auto& [k, v] : extra) {
                        j._counts[k] = v;
                    }
                    j._refusals = refusals;
                });
            if (signal != redis_migration_signal::carry_on) {
                throw stop_now{false, signal == redis_migration_signal::cancel};
            }
        };
        const auto pause_for = [&](std::uint64_t ms) {
            const auto until = now_ms() + ms;
            while (now_ms() < until) {
                record(false);
                std::this_thread::sleep_for(
                    std::chrono::milliseconds{std::min<std::uint64_t>(50, until - now_ms())});
            }
        };
        // A command the source may answer -BUSY or -LOADING to: wait and
        // ask again.
        const auto call = [&](redis_remote_client& c, const std::vector<std::string>& argv) {
            for (int attempt = 0;; ++attempt) {
                auto reply = c.call(argv);
                const bool busy = reply.is_error() && (reply._text.starts_with("BUSY") ||
                                                       reply._text.starts_with("LOADING"));
                if (!busy || attempt >= 20) {
                    return reply;
                }
                pause_for(std::min<std::uint64_t>(100U << std::min(attempt, 5), 2000));
            }
        };
        const redis_copy_pacer key_pacer(number("rate"), now_ms());
        const redis_copy_pacer byte_pacer(number("bytes"), now_ms());
        const auto key_base = keys_read;
        const auto byte_base = bytes_read;

        // Discover the source: a cluster's primaries, or the one server.
        std::vector<redis_cluster_shard> shards;
        std::uint64_t seq = 0;
        bool dump_refused = false;
        // A key the source deleted after the walk copied it goes here too,
        // under its renamed name. Only under ON-CONFLICT replace: with skip
        // or fail the key here may be one the copy never wrote.
        const bool deletes_allowed = w._on_conflict == redis_on_conflict::replace;
        const auto remove_here = [&](const std::string& key) {
            if (!deletes_allowed) {
                ++extra["keys-gone-kept"];
                return;
            }
            std::string local = key;
            if (w._prefix && local.starts_with(w._prefix->first)) {
                local = w._prefix->second + local.substr(w._prefix->first.size());
            }
            resp_command del;
            del._argv = {"DEL", local};
            const auto reply = execute_command(rs, "DEL", del);
            if (reply.starts_with("-")) {
                writer.reject(
                    0, local, redis_refusal::error,
                    "deleting a key gone from the source: " + reply.substr(1, reply.find('\r') - 1),
                    seq++);
                return;
            }
            ++extra["keys-deleted"];
        };
        std::function<void(redis_remote_client&, const std::vector<std::string>&, bool, int)>
            copy_keys;
        const auto add = [&](const std::string& key, rdb_value value, std::int64_t pttl) {
            const auto now = now_ms();
            const std::uint64_t expire =
                pttl >= 0 ? now + static_cast<std::uint64_t>(std::max<std::int64_t>(pttl, 1)) : 0;
            writer.add(0, key, std::move(value), expire, now, seq, seq + 1);
            ++seq;
        };
        // Type by type: TYPE and PTTL, then the read for the type.
        const auto fallback = [&](redis_remote_client& c, const std::string& key, bool deletes,
                                  int depth) {
            auto meta = c.pipeline({{"TYPE", key}, {"PTTL", key}});
            if (auto to = redis_parse_redirect(meta[0]); to && depth < 3) {
                copy_keys(conn(to->_host, to->_port), {key}, deletes, depth + 1);
                return;
            }
            const auto type = meta[0]._text;
            if (type == "none" || meta[1]._integer == -2) {
                if (deletes) {
                    remove_here(key);
                }
                return;
            }
            auto read = redis_copy_fallback_read(type, key);
            if (!read) {
                writer.reject(0, key, redis_refusal::unsupported,
                              "type " + type + " is not one Kythira holds yet", seq++);
                return;
            }
            auto reply = call(c, *read);
            if (reply.is_error()) {
                writer.reject(0, key, redis_refusal::error, reply._text, seq++);
                return;
            }
            auto value = redis_copy_fallback_value(type, reply);
            if (!value) {
                if (deletes) {
                    remove_here(key);
                }
                return;
            }
            ++extra["keys-fallback"];
            for (const auto& el : reply._elements) {
                bytes_read += el._text.size();
            }
            bytes_read += reply._text.size();
            add(key, std::move(*value), meta[1]._integer);
        };
        copy_keys = [&](redis_remote_client& c, const std::vector<std::string>& keys, bool deletes,
                        int depth) {
            if (dump_refused) {
                for (const auto& key : keys) {
                    fallback(c, key, deletes, depth);
                }
                return;
            }
            std::vector<std::vector<std::string>> cmds;
            cmds.reserve(2 * keys.size());
            for (const auto& key : keys) {
                cmds.push_back({"PTTL", key});
                cmds.push_back({"DUMP", key});
            }
            const auto replies = c.pipeline(cmds);
            for (std::size_t i = 0; i < keys.size(); ++i) {
                const auto& key = keys[i];
                const auto& pttl = replies[2 * i];
                const auto& dump = replies[2 * i + 1];
                ++keys_read;
                auto to = redis_parse_redirect(pttl);
                if (!to) {
                    to = redis_parse_redirect(dump);
                }
                if (to && depth < 3) {
                    auto& there = conn(to->_host, to->_port);
                    if (to->_ask) {
                        (void)there.call({"ASKING"});
                    }
                    --keys_read;
                    copy_keys(there, {key}, deletes, depth + 1);
                    continue;
                }
                if (dump.is_error()) {
                    if (dump._text.starts_with("BUSY") || dump._text.starts_with("LOADING")) {
                        pause_for(500);
                        --keys_read;
                        copy_keys(c, {key}, deletes, depth);
                        continue;
                    }
                    // A source that refuses DUMP (a proxy, a renamed
                    // command, ACLs) is read type by type from here on.
                    if (!dump_refused) {
                        dump_refused = true;
                        _logger.log(log_level::warning,
                                    "redis migration: the source refuses DUMP; reading type by "
                                    "type",
                                    {{"job", job._id}, {"error", dump._text}});
                    }
                    fallback(c, key, deletes, depth);
                    continue;
                }
                if (pttl._integer == -2 || dump._kind == redis_reply_kind::null) {
                    if (deletes) {
                        remove_here(key);
                    }
                    continue;
                }
                bytes_read += dump._text.size();
                rdb_value value;
                try {
                    value = rdb_restore_value(dump._text);
                } catch (const rdb_error& e) {
                    if (e.kind() == rdb_error_kind::unsupported_type) {
                        std::string why = e.what();
                        if (const auto colon = why.find(": "); colon != std::string::npos) {
                            why = why.substr(colon + 2);
                        }
                        writer.reject(0, key, redis_refusal::unsupported, why, seq++);
                        continue;
                    }
                    // A payload version Kythira does not read: by type.
                    fallback(c, key, deletes, depth);
                    continue;
                }
                add(key, std::move(value), pttl._integer);
            }
        };
        const auto pace = [&] {
            const auto now = now_ms();
            const auto wait = std::max(key_pacer.wait_ms(keys_read - key_base, now),
                                       byte_pacer.wait_ms(bytes_read - byte_base, now));
            if (wait > 0) {
                pause_for(wait);
            }
        };

        // Keyspace notifications, one subscriber per primary.
        std::vector<remote> subscribers;
        std::map<std::pair<std::string, std::uint16_t>, std::string> restore_flags;
        // Leave the source's notification setting as it was, however the
        // job ends (a resumed job turns them on again).
        const auto restore_notify = [&] {
            subscribers.clear();
            for (const auto& [node, flags] : restore_flags) {
                try {
                    (void)conn(node.first, node.second)
                        .call({"CONFIG", "SET", "notify-keyspace-events", flags});
                } catch (const std::exception&) {
                } catch (const job_failure&) {
                }
            }
            restore_flags.clear();
        };
        std::set<std::string> changed;
        bool notified = false;
        bool gap = resumed;  // changes while no worker ran were not seen
        constexpr std::size_t k_max_changed = 1U << 20U;
        const auto drain = [&] {
            if (!notified) {
                return;
            }
            try {
                for (auto& sub : subscribers) {
                    while (auto m = sub._client->poll(std::chrono::milliseconds{0})) {
                        if (auto key = redis_keyspace_key(*m)) {
                            changed.insert(std::move(*key));
                        }
                    }
                }
            } catch (const std::exception& e) {
                notified = false;
                gap = true;
                final_pass = std::string("second full pass: the notification link failed (") +
                             e.what() + ")";
            }
            if (changed.size() > k_max_changed) {
                changed.clear();
                notified = false;
                gap = true;
                final_pass = "second full pass: more keys changed than the final pass tracks";
            }
        };
        const auto walk = [&](bool second) {
            for (; shard_at < shards.size(); ++shard_at) {
                auto& c = conn(shards[shard_at]._host, shards[shard_at]._port);
                for (;;) {
                    std::vector<std::string> scan{"SCAN", std::to_string(cursor)};
                    if (!match.empty()) {
                        scan.insert(scan.end(), {"MATCH", match});
                    }
                    scan.insert(scan.end(), {"COUNT", std::to_string(count)});
                    auto page = call(c, scan);
                    if (page.is_error() && cursor != 0 &&
                        page._text.find("invalid cursor") != std::string::npos) {
                        // A source that forgets cursors (Kythira, after a
                        // restart or idling) starts the shard again.
                        cursor = 0;
                        ++extra["walks-restarted"];
                        continue;
                    }
                    if (page.is_error() || page._kind != redis_reply_kind::array ||
                        page._elements.size() != 2) {
                        throw job_failure{
                            "the source answered SCAN with " +
                            (page.is_error() ? page._text : std::string("a non-page"))};
                    }
                    std::vector<std::string> keys;
                    for (auto& k : page._elements[1]._elements) {
                        keys.push_back(std::move(k._text));
                    }
                    copy_keys(c, keys, false, 0);
                    writer.finish();
                    const auto& next = page._elements[0]._text;
                    std::uint64_t n = 0;
                    (void)std::from_chars(next.data(), next.data() + next.size(), n);
                    cursor = n;
                    extra[second ? "second-pass-pages" : "pages"] =
                        extra[second ? "second-pass-pages" : "pages"] + 1;
                    record(true);
                    drain();
                    pace();
                    if (cursor == 0) {
                        break;
                    }
                }
            }
        };

        int failures = 0;
        try {
            for (;;) {
                try {
                    pool.clear();
                    subscribers.clear();
                    notified = false;
                    discovered = false;
                    {
                        auto& seed = conn(endpoint._host, endpoint._port);
                        auto slots = seed.call({"CLUSTER", "SLOTS"});
                        shards.clear();
                        if (!slots.is_error()) {
                            shards = redis_cluster_shards(slots, endpoint._host);
                        }
                        cluster = !shards.empty();
                        discovered = true;
                        if (peer_text.empty()) {
                            auto info = seed.call({"INFO", "server"});
                            auto cfg = seed.call({"CONFIG", "GET", "databases"});
                            const bool refused =
                                cfg.is_error() &&
                                cfg._text.find("unknown command") != std::string::npos;
                            peer = redis_detect_peer(info.is_error() ? std::string() : info._text,
                                                     endpoint._host, refused);
                            peer_text = redis_peer_describe(peer);
                            _logger.log(log_level::info, "redis migration: the other side",
                                        {{"job", job._id}, {"peer", peer_text}});
                            on_peer();
                        }
                        // Function libraries first, as an RDB carries them
                        // (task 11b), once per job: LIST WITHCODE, not
                        // FUNCTION DUMP, whose payload is per server.
                        if (option("functions", "") != "done") {
                            auto listed = seed.call({"FUNCTION", "LIST", "WITHCODE"});
                            for (const auto& code : redis_library_codes(listed)) {
                                if (auto why = job_load_library(rs, code)) {
                                    ++extra["functions-refused"];
                                    if (refusals.size() < 100) {
                                        refusals.push_back("0 (function library) " +
                                                           redis_library_name(code) + " error " +
                                                           *why);
                                    }
                                } else {
                                    ++extra["functions-loaded"];
                                }
                            }
                            job._options["functions"] = "done";
                            functions_done = true;
                            record(true);
                        }
                        if (!cluster) {
                            shards.push_back({endpoint._host, endpoint._port, {}});
                            if (db != 0) {
                                select_db(seed);
                            }
                        } else if (db != 0) {
                            throw job_failure{"a cluster-mode source has only database 0"};
                        }
                    }
                    if (shard_at >= shards.size()) {
                        shard_at = 0;
                        cursor = 0;
                    }
                    // Notifications first, so no change after the walk
                    // begins goes unseen.
                    if (phase != "second-pass" && notify_mode != redis_copy_notify::off) {
                        std::string why;
                        for (const auto& sh : shards) {
                            auto& c = conn(sh._host, sh._port);
                            auto flags = c.call({"CONFIG", "GET", "notify-keyspace-events"});
                            if (flags.is_error() || flags._elements.size() != 2) {
                                why =
                                    "the source refuses CONFIG GET; on ElastiCache or MemoryDB "
                                    "set notify-keyspace-events to KEA in the parameter group";
                                break;
                            }
                            const auto current = flags._elements[1]._text;
                            if (!redis_notify_covers_writes(current)) {
                                if (notify_mode != redis_copy_notify::enable) {
                                    why = "notify-keyspace-events is '" + current +
                                          "'; NOTIFY enable turns it on (KEA)";
                                    break;
                                }
                                auto set = c.call(
                                    {"CONFIG", "SET", "notify-keyspace-events", current + "KA"});
                                if (set.is_error()) {
                                    why = "the source refused CONFIG SET notify-keyspace-events: " +
                                          set._text;
                                    break;
                                }
                                restore_flags.try_emplace({sh._host, sh._port}, current);
                            }
                            auto sub = connect(sh._host, sh._port);
                            auto ok = sub._client->call(
                                {"PSUBSCRIBE", "__keyspace@" + std::to_string(db) + "__:*"});
                            if (ok.is_error()) {
                                why = "the source refused PSUBSCRIBE: " + ok._text;
                                break;
                            }
                            subscribers.push_back(std::move(sub));
                        }
                        notified = why.empty();
                        if (!notified) {
                            subscribers.clear();
                            final_pass = "second full pass: " + why;
                        } else if (gap) {
                            final_pass =
                                "second full pass: the job was interrupted, so changes "
                                "while no worker ran were not seen";
                        } else {
                            final_pass = "keyspace notifications";
                        }
                    } else if (final_pass.empty()) {
                        final_pass = "second full pass: NOTIFY off";
                    }
                    record(true);
                    if (phase == "scan") {
                        walk(false);
                        phase = (notified && !gap) ? "catch-up" : "second-pass";
                        shard_at = 0;
                        cursor = 0;
                        record(true);
                    }
                    if (phase == "catch-up") {
                        // Copy what changed again until few enough remain.
                        for (int round = 0; round < 64; ++round) {
                            drain();
                            if (!notified || changed.size() <= threshold) {
                                break;
                            }
                            std::map<std::size_t, std::vector<std::string>> by_shard;
                            for (const auto& key : changed) {
                                std::size_t at = 0;
                                if (cluster) {
                                    at = redis_shard_of(shards, redis_key_slot(key)).value_or(0);
                                }
                                by_shard[at].push_back(key);
                            }
                            extra["keys-recopied"] += changed.size();
                            changed.clear();
                            for (auto& [at, keys] : by_shard) {
                                auto& c = conn(shards[at]._host, shards[at]._port);
                                for (std::size_t i = 0; i < keys.size(); i += count) {
                                    const auto end = std::min(keys.size(), i + count);
                                    copy_keys(c,
                                              {keys.begin() + static_cast<std::ptrdiff_t>(i),
                                               keys.begin() + static_cast<std::ptrdiff_t>(end)},
                                              true, 0);
                                    writer.finish();
                                    record(false);
                                    pace();
                                }
                            }
                            ++extra["catch-up-rounds"];
                        }
                        if (!notified) {
                            // The link failed during the catch-up: walk again.
                            phase = "second-pass";
                            shard_at = 0;
                            cursor = 0;
                        } else {
                            extra["keys-changed-left"] = changed.size();
                        }
                        record(true);
                    }
                    if (phase == "second-pass") {
                        walk(true);
                        if (final_pass.find("cut-over") == std::string::npos) {
                            final_pass +=
                                "; writes during it, and keys deleted on the source "
                                "since the first, need a cut-over with writes stopped";
                        }
                        phase = "done";
                        record(true);
                    }
                    break;
                } catch (const redis_psync_error& e) {
                    if (!e.retry() || ++failures > 10) {
                        throw job_failure{e.what()};
                    }
                    _logger.log(log_level::warning, "redis migration: source link failed",
                                {{"job", job._id}, {"error", e.what()}});
                } catch (const stop_now&) {
                    throw;
                } catch (const job_failure&) {
                    throw;
                } catch (const redis_migration_lease_lost&) {
                    throw;
                } catch (const redis_key_writer_stopped&) {
                    throw;
                } catch (const std::exception& e) {
                    if (++failures > 10) {
                        throw job_failure{e.what()};
                    }
                    _logger.log(log_level::warning, "redis migration: source link failed",
                                {{"job", job._id}, {"error", e.what()}});
                }
                // A link lost mid-walk resumes at the last recorded page;
                // changes meanwhile may be missed, so the final pass walks.
                gap = true;
                pause_for(std::min<std::uint64_t>(500U << std::min(failures, 6), 30000));
            }
        } catch (const stop_now& stop) {
            restore_notify();
            if (stop._release) {
                redis_migration_release(*store, job._id, epoch, now_ms());
            }
            if (stop._cancelled) {
                forget_credentials();
            }
            return;
        } catch (const job_failure& f) {
            try {
                record(true);
            } catch (const std::exception&) {
            } catch (const stop_now&) {
            }
            restore_notify();
            finish(f._what);
            return;
        } catch (const redis_key_writer_stopped& e) {
            try {
                record(true);
            } catch (const std::exception&) {
            } catch (const stop_now&) {
            }
            restore_notify();
            finish(std::string(e.what()));
            return;
        } catch (const redis_migration_lease_lost&) {
            restore_notify();
            _logger.log(log_level::warning, "redis migration: lease lost", {{"job", job._id}});
            return;
        }
        restore_notify();
        emit("redis.migration_keys_written", "copy-in",
             static_cast<std::int64_t>(writer.counts()._written));
        _logger.log(log_level::info, "redis migration: copy ended",
                    {{"job", job._id},
                     {"written", std::to_string(writer.counts()._written)},
                     {"refused", std::to_string(writer.counts()._refused)},
                     {"final-pass", final_pass}});
        verify_after_copy(job, endpoint);
        finish(std::nullopt);
    }
}

/// One copy out of the cluster (`KYTHIRA.MIGRATE TO`). The keyspace is
/// walked with this front end's own `SCAN`, each page's keys read with
/// `DUMP` and `PTTL` as the operator, and written to the target's primary
/// for each key's slot with one pipeline of `RESTORE key ttl payload
/// [REPLACE]` per shard. The payload goes out in RDB 11 and steps down to
/// 10 and 9 when the target says the version is too new (Redis 7.0, 6.x);
/// a target that refuses `RESTORE` altogether is written type by type under
/// a temporary name in the same slot and renamed into place. This cluster
/// publishes no keyspace notifications, so the final pass is a second walk,
/// and the job says writes during it need a cut-over with writes stopped.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::run_copy_out_job(redis_migration_job job) -> void {
    if constexpr (k_string_only_store) {
        return;
    } else {
        auto store = migration_store();
        const auto epoch = job._lease._epoch;
        const auto forget_credentials = [&] {
            std::lock_guard lock(_replica_mutex);
            _migration_credentials.erase(job._id);
        };
        const auto finish = [&](std::optional<std::string> error) {
            try {
                redis_migration_finish(*store, job._id, epoch, now_ms(), std::move(error));
            } catch (const redis_migration_lease_lost&) {
            }
            forget_credentials();
        };
        auto identity = _acl.identity_of(job._operator);
        std::string credentials_error;
        auto found_endpoint = migration_endpoint(job, credentials_error);
        const bool have_credentials = found_endpoint.has_value();
        redis_replicaof_options endpoint = found_endpoint.value_or(redis_replicaof_options{});
        if (!identity || !have_credentials) {
            finish(!identity ? "the operator '" + job._operator + "' no longer exists"
                   : !credentials_error.empty()
                       ? credentials_error
                       : std::string("the target's credentials are gone; copy again"));
            return;
        }
        const auto option = [&](const std::string& k, const std::string& dflt) {
            auto it = job._options.find(k);
            return it == job._options.end() ? dflt : it->second;
        };
        const auto number = [&](const std::string& k) -> std::uint64_t {
            const auto v = option(k, "0");
            std::uint64_t n = 0;
            (void)std::from_chars(v.data(), v.data() + v.size(), n);
            return n;
        };
        const auto db = static_cast<std::int64_t>(number("db"));
        const auto count = std::max<std::uint64_t>(number("count"), 1);
        const auto match = option("match", "");
        const auto on_conflict = parse_redis_on_conflict(option("on-conflict", "replace"))
                                     .value_or(redis_on_conflict::replace);
        std::optional<std::pair<std::string, std::string>> prefix;
        if (job._options.contains("prefix-old")) {
            prefix = std::make_pair(job._options["prefix-old"], job._options["prefix-new"]);
        }
        std::shared_ptr<boost::asio::ssl::context> tls;
        if (endpoint._tls) {
            try {
                tls = redis_gateway_detail::replica_tls_context(endpoint);
            } catch (const std::exception& e) {
                finish(std::string("TLS: ") + e.what());
                return;
            }
        }
        session rs;
        rs._identity = identity;
        rs._source = "migration:" + job._id;
        // A command on this cluster as the operator, its reply parsed.
        const auto local = [&](std::vector<std::string> argv) -> redis_reply {
            resp_command cmd;
            const auto upper = resp_to_upper(argv[0]);
            cmd._argv = std::move(argv);
            auto parsed = parse_resp2_reply(execute_command(rs, upper, cmd));
            return parsed ? std::move(*parsed) : redis_reply::error("ERR unreadable reply");
        };

        struct remote {
            std::unique_ptr<redis_forward_link> _link;
            std::unique_ptr<redis_gateway_detail::forward_psync_link> _io;
            std::unique_ptr<redis_remote_client> _client;
        };
        struct stop_now {
            bool _release = false;
            bool _cancelled = false;
        };
        struct job_failure {
            std::string _what;
        };
        bool cluster = false;
        bool discovered = false;
        redis_peer peer;
        std::string peer_text;
        std::function<void()> on_peer = [] {};
        const auto connect = [&](const std::string& host, std::uint16_t port) {
            remote r;
            r._link = std::make_unique<redis_forward_link>(tls);
            r._link->set_deadline(std::chrono::steady_clock::now() + std::chrono::seconds{10});
            r._link->connect(host, port);
            note_insecure(job._id, endpoint);
            r._io = std::make_unique<redis_gateway_detail::forward_psync_link>(*r._link);
            r._client = std::make_unique<redis_remote_client>(*r._io);
            if (!endpoint._iam_service.empty()) {
                // An IAM token lasts 15 minutes: a new one per connection.
                if (auto err = resolve_migration_password(endpoint)) {
                    throw job_failure{*err};
                }
            }
            if (endpoint._password) {
                auto reply = endpoint._user
                                 ? r._client->call({"AUTH", *endpoint._user, *endpoint._password})
                                 : r._client->call({"AUTH", *endpoint._password});
                if (reply.is_error()) {
                    throw job_failure{"the target refused AUTH: " + reply._text};
                }
            }
            // Name ourselves to the other side (Requirement 1.5); a server
            // before Redis 7.2 refuses CLIENT SETINFO, which is fine.
            (void)r._client->pipeline(redis_peer_introduction(_config._kythira_version));
            if (db != 0 && discovered && !cluster) {
                if (auto reply = r._client->call({"SELECT", std::to_string(db)});
                    reply.is_error()) {
                    throw job_failure{"the target refused SELECT " + std::to_string(db) + ": " +
                                      reply._text};
                }
            }
            return r;
        };
        std::map<std::pair<std::string, std::uint16_t>, remote> pool;
        const auto conn = [&](const std::string& host, std::uint16_t port) -> redis_remote_client& {
            auto it = pool.find({host, port});
            if (it == pool.end()) {
                it = pool.emplace(std::make_pair(host, port), connect(host, port)).first;
            }
            return *it->second._client;
        };

        std::string phase = option("phase", "scan");
        bool functions_done = option("functions", "") == "done";
        std::uint64_t cursor = job._position;
        auto counts = job._counts;
        auto refusals = job._refusals;
        int version = static_cast<int>(number("payload-version"));
        if (version < 9 || version > 11) {
            version = 11;
        }
        bool by_type = option("writes", "") == "by-type";
        // A first run takes the payload version the target reads; a resumed
        // one keeps the version it had stepped down to.
        on_peer = [&] {
            if (!job._options.contains("payload-version")) {
                version = redis_peer_payload_version(peer);
            }
        };
        const std::string final_pass =
            "second full pass: this cluster publishes no keyspace notifications; writes during "
            "it, and keys deleted here since the first, need a cut-over with writes stopped";
        std::uint64_t last_record = 0;
        const auto refuse = [&](const std::string& key, std::string_view reason,
                                const std::string& detail) {
            ++counts["keys-refused"];
            ++counts["refused." + std::string(reason)];
            if (refusals.size() < 100) {
                const auto line = "0 " + key + " " + std::string(reason) + " " + detail;
                if (std::ranges::find(refusals, line) == refusals.end()) {
                    refusals.push_back(line);
                }
            }
        };
        const auto record = [&](bool force) {
            const auto now = now_ms();
            if (_migration_stopping.load() || !_running.load()) {
                throw stop_now{true};
            }
            if (!force && now < last_record + 1000) {
                return;
            }
            last_record = now;
            const auto signal = redis_migration_record(
                *store, job._id, epoch, now, k_migration_lease_ms, [&](redis_migration_job& j) {
                    j._position = cursor;
                    j._options["phase"] = phase;
                    if (functions_done) {
                        j._options["functions"] = "done";
                    }
                    if (!peer_text.empty()) {
                        j._options["peer"] = peer_text;
                    }
                    j._options["final-pass"] = final_pass;
                    j._options["payload-version"] = std::to_string(version);
                    if (by_type) {
                        j._options["writes"] = "by-type";
                    }
                    j._counts = counts;
                    j._refusals = refusals;
                });
            if (signal != redis_migration_signal::carry_on) {
                throw stop_now{false, signal == redis_migration_signal::cancel};
            }
        };
        const auto pause_for = [&](std::uint64_t ms) {
            const auto until = now_ms() + ms;
            while (now_ms() < until) {
                record(false);
                std::this_thread::sleep_for(
                    std::chrono::milliseconds{std::min<std::uint64_t>(50, until - now_ms())});
            }
        };
        const redis_copy_pacer key_pacer(number("rate"), now_ms());
        const redis_copy_pacer byte_pacer(number("bytes"), now_ms());
        const auto key_base = counts["keys-read"];
        const auto byte_base = counts["bytes-read"];
        const auto pace = [&] {
            const auto now = now_ms();
            const auto wait = std::max(key_pacer.wait_ms(counts["keys-read"] - key_base, now),
                                       byte_pacer.wait_ms(counts["bytes-read"] - byte_base, now));
            if (wait > 0) {
                pause_for(wait);
            }
        };

        std::vector<redis_cluster_shard> shards;
        // One key read here, ready to go out.
        struct item {
            std::string _key;  ///< the target's name for it
            rdb_value _value;
            std::int64_t _ttl = 0;  ///< RESTORE's relative TTL: 0 is none
        };
        // A reply to a write that tells how the key fared; true when done.
        const auto settle = [&](const item& it, const redis_reply& r) {
            if (!r.is_error()) {
                ++counts["keys-written"];
                return true;
            }
            if (r._text.starts_with("BUSYKEY")) {
                if (on_conflict == redis_on_conflict::fail) {
                    throw job_failure{"the target already holds '" + it._key +
                                      "' (ON-CONFLICT fail)"};
                }
                ++counts["keys-skipped-existing"];
                return true;
            }
            return false;
        };
        const std::string tag = job._id.substr(job._id.rfind('-') + 1);
        // Type by type under a temporary name in the key's slot, renamed
        // into place.
        const auto write_by_type = [&](redis_remote_client& c, const item& it) {
            auto temp = redis_copy_temp_key(it._key, tag, cluster);
            const auto& name = temp ? *temp : it._key;
            std::vector<std::vector<std::string>> cmds{{"DEL", name}};
            if (!temp) {
                if (on_conflict != redis_on_conflict::replace) {
                    cmds.clear();
                    auto exists = c.call({"EXISTS", it._key});
                    if (exists._integer != 0) {
                        settle(it, redis_reply::error("BUSYKEY"));
                        return;
                    }
                }
            }
            for (auto& w : redis_copy_fallback_writes(name, it._value, 1000)) {
                cmds.push_back(std::move(w));
            }
            if (it._ttl > 0) {
                cmds.push_back({"PEXPIRE", name, std::to_string(it._ttl)});
            }
            if (temp) {
                cmds.push_back({on_conflict == redis_on_conflict::replace ? "RENAME" : "RENAMENX",
                                *temp, it._key});
            }
            const auto replies = c.pipeline(cmds);
            for (std::size_t i = 0; i < replies.size(); ++i) {
                if (replies[i].is_error()) {
                    if (temp) {
                        (void)c.call({"DEL", *temp});
                    }
                    refuse(it._key, "error",
                           "the target answered " + cmds[i][0] + " with " + replies[i]._text);
                    return;
                }
            }
            ++counts["keys-fallback"];
            if (temp && on_conflict != redis_on_conflict::replace && replies.back()._integer == 0) {
                (void)c.call({"DEL", *temp});
                settle(it, redis_reply::error("BUSYKEY"));
                return;
            }
            ++counts["keys-written"];
        };
        std::function<void(redis_remote_client&, std::vector<item>&, int)> send;
        send = [&](redis_remote_client& c, std::vector<item>& items, int depth) {
            if (items.empty()) {
                return;
            }
            if (by_type) {
                for (const auto& it : items) {
                    write_by_type(c, it);
                }
                return;
            }
            std::vector<std::vector<std::string>> cmds;
            cmds.reserve(items.size());
            const int sent_version = version;
            for (const auto& it : items) {
                std::vector<std::string> cmd{
                    "RESTORE", it._key, std::to_string(it._ttl),
                    rdb_dump_value(it._value, rdb_format{rdb_magic::redis,
                                                         static_cast<std::uint16_t>(version)})};
                if (on_conflict == redis_on_conflict::replace) {
                    cmd.emplace_back("REPLACE");
                }
                counts["bytes-written"] += cmd[3].size();
                cmds.push_back(std::move(cmd));
            }
            const auto replies = c.pipeline(cmds);
            std::vector<item> again;
            for (std::size_t i = 0; i < items.size(); ++i) {
                const auto& r = replies[i];
                if (settle(items[i], r)) {
                    continue;
                }
                if (auto to = redis_parse_redirect(r); to && depth < 3) {
                    auto& there = conn(to->_host, to->_port);
                    if (to->_ask) {
                        (void)there.call({"ASKING"});
                    }
                    std::vector<item> one{items[i]};
                    send(there, one, depth + 1);
                    continue;
                }
                if (r._text.starts_with("BUSY") || r._text.starts_with("LOADING") ||
                    r._text.starts_with("TRYAGAIN")) {
                    pause_for(500);
                    std::vector<item> one{items[i]};
                    send(c, one, depth);
                    continue;
                }
                if (redis_restore_version_refused(r._text) && sent_version > 9) {
                    // An older target: a lower payload version for the rest
                    // (one step for the whole batch that was refused).
                    if (version == sent_version) {
                        --version;
                        _logger.log(log_level::info,
                                    "redis migration: the target wants an older payload",
                                    {{"job", job._id}, {"version", std::to_string(version)}});
                    }
                    again.push_back(items[i]);
                    continue;
                }
                // RESTORE refused outright (a renamed command, an ACL, a
                // proxy, no version it reads): type by type from here on.
                if (!by_type) {
                    by_type = true;
                    _logger.log(log_level::warning,
                                "redis migration: the target refuses RESTORE; writing type by type",
                                {{"job", job._id}, {"error", r._text}});
                }
                again.push_back(items[i]);
            }
            send(c, again, depth);
        };
        // A page of this cluster's keys, read and sent.
        const auto copy_page = [&](const std::vector<std::string>& keys) {
            std::map<std::size_t, std::vector<item>> by_shard;
            for (const auto& key : keys) {
                auto pttl = local({"PTTL", key});
                auto dump = local({"DUMP", key});
                ++counts["keys-read"];
                if (pttl.is_error() || dump.is_error()) {
                    refuse(key, "error",
                           "reading it here: " + (pttl.is_error() ? pttl._text : dump._text));
                    continue;
                }
                if (pttl._integer == -2 || dump._kind == redis_reply_kind::null) {
                    continue;  // gone since the SCAN
                }
                counts["bytes-read"] += dump._text.size();
                item it;
                it._key = key;
                if (prefix && it._key.starts_with(prefix->first)) {
                    it._key = prefix->second + it._key.substr(prefix->first.size());
                }
                try {
                    it._value = rdb_restore_value(dump._text);
                } catch (const rdb_error& e) {
                    refuse(key, "error", std::string("decoding its DUMP: ") + e.what());
                    continue;
                }
                it._ttl = pttl._integer > 0 ? pttl._integer : 0;
                std::size_t at = 0;
                if (cluster) {
                    at = redis_shard_of(shards, redis_key_slot(it._key)).value_or(0);
                }
                by_shard[at].push_back(std::move(it));
            }
            for (auto& [at, items] : by_shard) {
                send(conn(shards[at]._host, shards[at]._port), items, 0);
            }
        };
        const auto walk = [&](bool second) {
            for (;;) {
                std::vector<std::string> scan{"SCAN", std::to_string(cursor)};
                if (!match.empty()) {
                    scan.insert(scan.end(), {"MATCH", match});
                }
                scan.insert(scan.end(), {"COUNT", std::to_string(count)});
                auto page = local(scan);
                if (page.is_error() && cursor != 0 &&
                    page._text.find("invalid cursor") != std::string::npos) {
                    // The walk was forgotten (a restart, idling): again.
                    cursor = 0;
                    ++counts["walks-restarted"];
                    continue;
                }
                if (page.is_error() || page._elements.size() != 2) {
                    throw job_failure{"SCAN here answered " +
                                      (page.is_error() ? page._text : std::string("a non-page"))};
                }
                std::vector<std::string> keys;
                for (auto& k : page._elements[1]._elements) {
                    keys.push_back(std::move(k._text));
                }
                copy_page(keys);
                const auto& next = page._elements[0]._text;
                std::uint64_t n = 0;
                (void)std::from_chars(next.data(), next.data() + next.size(), n);
                cursor = n;
                ++counts[second ? "second-pass-pages" : "pages"];
                record(true);
                pace();
                if (cursor == 0) {
                    break;
                }
            }
        };

        int failures = 0;
        try {
            for (;;) {
                try {
                    pool.clear();
                    discovered = false;
                    {
                        auto& seed = conn(endpoint._host, endpoint._port);
                        auto slots = seed.call({"CLUSTER", "SLOTS"});
                        shards.clear();
                        if (!slots.is_error()) {
                            shards = redis_cluster_shards(slots, endpoint._host);
                        }
                        cluster = !shards.empty();
                        discovered = true;
                        if (peer_text.empty()) {
                            auto info = seed.call({"INFO", "server"});
                            auto cfg = seed.call({"CONFIG", "GET", "databases"});
                            const bool refused =
                                cfg.is_error() &&
                                cfg._text.find("unknown command") != std::string::npos;
                            peer = redis_detect_peer(info.is_error() ? std::string() : info._text,
                                                     endpoint._host, refused);
                            peer_text = redis_peer_describe(peer);
                            _logger.log(log_level::info, "redis migration: the other side",
                                        {{"job", job._id}, {"peer", peer_text}});
                            on_peer();
                        }
                        if (!cluster) {
                            shards.push_back({endpoint._host, endpoint._port, {}});
                            if (db != 0) {
                                if (auto r = seed.call({"SELECT", std::to_string(db)});
                                    r.is_error()) {
                                    throw job_failure{"the target refused SELECT " +
                                                      std::to_string(db) + ": " + r._text};
                                }
                            }
                        } else if (db != 0) {
                            throw job_failure{"a cluster-mode target has only database 0"};
                        }
                    }
                    // Function libraries first, on every primary (task
                    // 11b): a cluster's functions are per node.
                    if (!functions_done) {
                        const auto codes = catalog_libraries();
                        for (const auto& sh : shards) {
                            auto& c = conn(sh._host, sh._port);
                            for (const auto& code : codes) {
                                auto r = c.call({"FUNCTION", "LOAD", "REPLACE", code});
                                if (r.is_error()) {
                                    ++counts["functions-refused"];
                                    if (refusals.size() < 100) {
                                        refusals.push_back("0 (function library) " +
                                                           redis_library_name(code) + " error " +
                                                           r._text);
                                    }
                                } else {
                                    ++counts["functions-loaded"];
                                }
                            }
                        }
                        functions_done = true;
                    }
                    record(true);
                    if (phase == "scan") {
                        walk(false);
                        phase = "second-pass";
                        cursor = 0;
                        record(true);
                    }
                    if (phase == "second-pass") {
                        walk(true);
                        phase = "done";
                        record(true);
                    }
                    break;
                } catch (const redis_psync_error& e) {
                    if (!e.retry() || ++failures > 10) {
                        throw job_failure{e.what()};
                    }
                    _logger.log(log_level::warning, "redis migration: target link failed",
                                {{"job", job._id}, {"error", e.what()}});
                } catch (const stop_now&) {
                    throw;
                } catch (const job_failure&) {
                    throw;
                } catch (const redis_migration_lease_lost&) {
                    throw;
                } catch (const std::exception& e) {
                    if (++failures > 10) {
                        throw job_failure{e.what()};
                    }
                    _logger.log(log_level::warning, "redis migration: target link failed",
                                {{"job", job._id}, {"error", e.what()}});
                }
                // The page being sent when the link failed goes again
                // (RESTORE ... REPLACE is idempotent).
                pause_for(std::min<std::uint64_t>(500U << std::min(failures, 6), 30000));
            }
        } catch (const stop_now& stop) {
            if (stop._release) {
                redis_migration_release(*store, job._id, epoch, now_ms());
            }
            if (stop._cancelled) {
                forget_credentials();
            }
            return;
        } catch (const job_failure& f) {
            try {
                record(true);
            } catch (const std::exception&) {
            } catch (const stop_now&) {
            }
            finish(f._what);
            return;
        } catch (const redis_migration_lease_lost&) {
            _logger.log(log_level::warning, "redis migration: lease lost", {{"job", job._id}});
            return;
        }
        emit("redis.migration_keys_written", "copy-out",
             static_cast<std::int64_t>(counts["keys-written"]));
        _logger.log(log_level::info, "redis migration: copy out ended",
                    {{"job", job._id},
                     {"written", std::to_string(counts["keys-written"])},
                     {"refused", std::to_string(counts["keys-refused"])}});
        verify_after_copy(job, endpoint);
        finish(std::nullopt);
    }
}

/// `KYTHIRA.MIGRATE VERIFY host:port ...` (task 8, Requirement 9): create
/// the verification job; with `WAIT`, answer its status once it ends.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::verify_command(session& s, const resp_command& cmd)
    -> std::string {
    if constexpr (k_string_only_store) {
        return s._writer.error(std::string(k_redis_string_only_store_error));
    } else {
        auto parsed = parse_redis_verify(cmd._argv);
        if (const auto* err = std::get_if<std::string>(&parsed)) {
            return s._writer.error(*err);
        }
        auto o = std::get<redis_verify_options>(std::move(parsed));
        auto& e = o._endpoint;
        if (is_own_endpoint(e._host, e._port)) {
            return s._writer.error(
                "ERR KYTHIRA.MIGRATE VERIFY against a gateway of this Kythira cluster is "
                "pointless: the keyspace is shared");
        }
        if (auto err = prepare_migration_endpoint(e)) {
            return s._writer.error(*err);
        }
        auto started = start_verify_job(o, s._identity ? s._identity->_user : std::string{}, {});
        if (!started._error.empty()) {
            return s._writer.error(started._error);
        }
        audit(s, "KYTHIRA.MIGRATE",
              "VERIFY " + e._host + ":" + std::to_string(e._port) + " as job " + started._id);
        auto store = migration_store();
        redis_migration_job job;
        job._id = started._id;
        if (!o._wait) {
            return s._writer.bulk(job._id);
        }
        return wait_for_migration_job(s, *store, job._id);
    }
}

/// `KYTHIRA.MIGRATE FROM|TO ... VERIFY` (Requirement 9.3): when the copy
/// is done, a full verification against the same endpoint, database and
/// MATCH, with the copy's own credentials (a reference stays one). Its id
/// goes into the copy's `verify-job` option before the copy finishes, so
/// a `WAIT` answer names it.
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::verify_after_copy(
    const redis_migration_job& job, const redis_replicaof_options& endpoint) -> void {
    if (!job._options.contains("verify")) {
        return;
    }
    redis_verify_options o;
    o._endpoint = endpoint;
    o._db = job._db;
    if (auto it = job._options.find("match"); it != job._options.end()) {
        o._match = it->second;
    }
    if (auto it = job._options.find("count"); it != job._options.end()) {
        std::size_t n = 0;
        if (std::from_chars(it->second.data(), it->second.data() + it->second.size(), n).ec ==
                std::errc{} &&
            n > 0) {
            o._count = n;
        }
    }
    auto started = start_verify_job(o, job._operator, job._credentials_ref);
    _logger.log(started._error.empty() ? log_level::info : log_level::warning,
                "redis migration: verification after the copy",
                {{"job", job._id}, {"verify-job", started._id}, {"error", started._error}});
    try {
        auto store = migration_store();
        (void)redis_migration_record(*store, job._id, job._lease._epoch, now_ms(),
                                     k_migration_lease_ms, [&](redis_migration_job& j) {
                                         if (started._error.empty()) {
                                             j._options["verify-job"] = started._id;
                                         } else {
                                             j._options["verify-error"] = started._error;
                                         }
                                     });
    } catch (const std::exception&) {
        // The lease is gone: the copy's next owner finishes it.
    }
}

/// Create and start a verification job (the command's, or one a copy asked
/// for with `VERIFY`). `credentials_ref` empty: from the endpoint (a
/// reference when it has one, else this front end's memory).
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::start_verify_job(const redis_verify_options& o,
                                                              const std::string& operator_name,
                                                              const std::string& credentials_ref)
    -> started_job {
    const auto& e = o._endpoint;
    redis_migration_job job;
    const auto now = now_ms();
    {
        static std::atomic<std::uint64_t> serial{0};
        std::ostringstream id;
        id << "verify-" << now << "-" << std::hex << (std::random_device{}() & 0xffffU) << "-"
           << serial.fetch_add(1);
        job._id = id.str();
    }
    const auto endpoint = e._host + ":" + std::to_string(e._port);
    job._kind = redis_migration_kind::verify;
    job._db = o._db;
    job._source = endpoint;
    job._destination = "this cluster";
    job._operator = operator_name;
    job._options["db"] = std::to_string(o._db);
    job._options["count"] = std::to_string(o._count);
    job._options["sample"] = std::to_string(o._sample);
    job._options["tolerance-ms"] = std::to_string(o._tolerance_ms);
    job._options["limit"] = std::to_string(o._limit);
    if (!o._match.empty()) {
        job._options["match"] = o._match;
    }
    if (o._keys_per_second != 0) {
        job._options["rate"] = std::to_string(o._keys_per_second);
    }
    if (e._user) {
        job._options["user"] = *e._user;
    }
    if (e._tls) {
        job._options["tls"] = "1";
    }
    auto store = migration_store();
    // Credentials by reference go into the job, so any worker can run
    // it; an inline password stays in this front end's memory only.
    if (!credentials_ref.empty()) {
        job._credentials_ref = credentials_ref;
    } else if (redis_endpoint_portable(e)) {
        job._credentials_ref = redis_endpoint_ref_encode(e);
    } else {
        std::lock_guard lock(_replica_mutex);
        _migration_credentials[job._id] = e;
    }
    const auto forget = [&] {
        std::lock_guard lock(_replica_mutex);
        _migration_credentials.erase(job._id);
    };
    try {
        if (!redis_migration_create(*store, job, now)) {
            forget();
            return {{}, "ERR migration job id taken, retry"};
        }
        auto claimed =
            redis_migration_claim(*store, job._id, migration_owner(), now, k_migration_lease_ms);
        if (!claimed) {
            forget();
            return {{}, "ERR could not claim the new migration job"};
        }
        _logger.log(log_level::info, "redis migration: job created",
                    {{"job", job._id},
                     {"kind", redis_migration_kind_name(job._kind)},
                     {"source", job._source},
                     {"operator", job._operator}});
        start_migration_worker(std::move(*claimed));
    } catch (const std::exception& ex) {
        forget();
        return {{}, std::string("ERR migration job store: ") + ex.what()};
    }
    return {job._id, {}};
}

/// One verification job (design Component 7). Phase `here` walks this
/// cluster with SCAN and reads every page's keys on both sides (here PTTL
/// + DUMP as the operator; there one pipeline of PTTL, TYPE and DUMP per
/// primary, following redirects); phase `there` walks each primary of the
/// other side and looks for its keys here. The SCAN cursor (and, for the
/// second phase, the primary being walked) is recorded under the lease
/// after each page, so a resumed job goes on from there; differences are
/// counted (`keys-missing`, `keys-extra`, `keys-differing`, `diff.<kind>`)
/// and named in the job's refusal list up to the LIMIT, as
/// `<kind> <key> <detail>`. The job ends `done` either way; its counts
/// say whether the sides agree (`keys-differing` + `keys-missing` +
/// `keys-extra` = 0).
template<typename Host, typename Logger, typename Metrics>
auto redis_front_end<Host, Logger, Metrics>::run_verify_job(redis_migration_job job) -> void {
    if constexpr (k_string_only_store) {
        return;
    } else {
        auto store = migration_store();
        const auto epoch = job._lease._epoch;
        const auto forget_credentials = [&] {
            std::lock_guard lock(_replica_mutex);
            _migration_credentials.erase(job._id);
        };
        const auto finish = [&](std::optional<std::string> error) {
            try {
                redis_migration_finish(*store, job._id, epoch, now_ms(), std::move(error));
            } catch (const redis_migration_lease_lost&) {
            }
            forget_credentials();
        };
        auto identity = _acl.identity_of(job._operator);
        std::string credentials_error;
        auto found_endpoint = migration_endpoint(job, credentials_error);
        const bool have_credentials = found_endpoint.has_value();
        redis_replicaof_options endpoint = found_endpoint.value_or(redis_replicaof_options{});
        if (!identity || !have_credentials) {
            finish(!identity ? "the operator '" + job._operator + "' no longer exists"
                   : !credentials_error.empty()
                       ? credentials_error
                       : std::string("the other side's credentials are gone; verify again"));
            return;
        }
        const auto option = [&](const std::string& k, const std::string& dflt) {
            auto it = job._options.find(k);
            return it == job._options.end() ? dflt : it->second;
        };
        const auto number = [&](const std::string& k, std::uint64_t dflt) -> std::uint64_t {
            auto it = job._options.find(k);
            if (it == job._options.end()) {
                return dflt;
            }
            std::uint64_t n = dflt;
            (void)std::from_chars(it->second.data(), it->second.data() + it->second.size(), n);
            return n;
        };
        const auto db = static_cast<std::int64_t>(number("db", 0));
        const auto count = std::max<std::uint64_t>(number("count", 1000), 1);
        const auto sample = number("sample", 0);
        const auto tolerance = number("tolerance-ms", 1000);
        const auto limit = static_cast<std::size_t>(number("limit", 100));
        const auto match = option("match", "");
        std::shared_ptr<boost::asio::ssl::context> tls;
        if (endpoint._tls) {
            try {
                tls = redis_gateway_detail::replica_tls_context(endpoint);
            } catch (const std::exception& e) {
                finish(std::string("TLS: ") + e.what());
                return;
            }
        }
        session rs;
        rs._identity = identity;
        rs._source = "migration:" + job._id;
        const auto local = [&](std::vector<std::string> argv) -> redis_reply {
            resp_command cmd;
            const auto upper = resp_to_upper(argv[0]);
            cmd._argv = std::move(argv);
            auto parsed = parse_resp2_reply(execute_command(rs, upper, cmd));
            return parsed ? std::move(*parsed) : redis_reply::error("ERR unreadable reply");
        };

        struct remote {
            std::unique_ptr<redis_forward_link> _link;
            std::unique_ptr<redis_gateway_detail::forward_psync_link> _io;
            std::unique_ptr<redis_remote_client> _client;
        };
        struct stop_now {
            bool _release = false;
            bool _cancelled = false;
        };
        struct job_failure {
            std::string _what;
        };
        bool cluster = false;
        bool discovered = false;
        redis_peer peer;
        std::string peer_text;
        std::function<void()> on_peer = [] {};
        const auto connect = [&](const std::string& host, std::uint16_t port) {
            remote r;
            r._link = std::make_unique<redis_forward_link>(tls);
            r._link->set_deadline(std::chrono::steady_clock::now() + std::chrono::seconds{10});
            r._link->connect(host, port);
            note_insecure(job._id, endpoint);
            r._io = std::make_unique<redis_gateway_detail::forward_psync_link>(*r._link);
            r._client = std::make_unique<redis_remote_client>(*r._io);
            if (!endpoint._iam_service.empty()) {
                // An IAM token lasts 15 minutes: a new one per connection.
                if (auto err = resolve_migration_password(endpoint)) {
                    throw job_failure{*err};
                }
            }
            if (endpoint._password) {
                auto reply = endpoint._user
                                 ? r._client->call({"AUTH", *endpoint._user, *endpoint._password})
                                 : r._client->call({"AUTH", *endpoint._password});
                if (reply.is_error()) {
                    throw job_failure{"the other side refused AUTH: " + reply._text};
                }
            }
            // Name ourselves to the other side (Requirement 1.5); a server
            // before Redis 7.2 refuses CLIENT SETINFO, which is fine.
            (void)r._client->pipeline(redis_peer_introduction(_config._kythira_version));
            if (db != 0 && discovered && !cluster) {
                if (auto reply = r._client->call({"SELECT", std::to_string(db)});
                    reply.is_error()) {
                    throw job_failure{"the other side refused SELECT " + std::to_string(db) + ": " +
                                      reply._text};
                }
            }
            return r;
        };
        std::map<std::pair<std::string, std::uint16_t>, remote> pool;
        const auto conn = [&](const std::string& host, std::uint16_t port) -> redis_remote_client& {
            auto it = pool.find({host, port});
            if (it == pool.end()) {
                it = pool.emplace(std::make_pair(host, port), connect(host, port)).first;
            }
            return *it->second._client;
        };

        std::string phase = option("phase", "here");
        std::uint64_t cursor = job._position;
        std::uint64_t primary = number("primary", 0);
        auto counts = job._counts;
        auto findings = job._refusals;
        std::uint64_t last_record = 0;
        const auto found = [&](const std::string& key, const redis_verify_finding& f) {
            const auto kind = redis_verify_diff_name(f._diff);
            ++counts["diff." + std::string(kind)];
            if (f._diff == redis_verify_diff::missing) {
                ++counts["keys-missing"];
            } else if (f._diff == redis_verify_diff::extra) {
                ++counts["keys-extra"];
            } else {
                ++counts["keys-differing"];
            }
            if (findings.size() < limit) {
                auto line = std::string(kind) + " " + key + " " + f._detail;
                if (std::ranges::find(findings, line) == findings.end()) {
                    findings.push_back(std::move(line));
                }
            }
        };
        const auto record = [&](bool force) {
            const auto now = now_ms();
            if (_migration_stopping.load() || !_running.load()) {
                throw stop_now{true};
            }
            if (!force && now < last_record + 1000) {
                return;
            }
            last_record = now;
            const auto signal = redis_migration_record(
                *store, job._id, epoch, now, k_migration_lease_ms, [&](redis_migration_job& j) {
                    j._position = cursor;
                    j._options["phase"] = phase;
                    if (!peer_text.empty()) {
                        j._options["peer"] = peer_text;
                    }
                    j._options["primary"] = std::to_string(primary);
                    j._counts = counts;
                    j._refusals = findings;
                });
            if (signal != redis_migration_signal::carry_on) {
                throw stop_now{false, signal == redis_migration_signal::cancel};
            }
        };
        const auto pause_for = [&](std::uint64_t ms) {
            const auto until = now_ms() + ms;
            while (now_ms() < until) {
                record(false);
                std::this_thread::sleep_for(
                    std::chrono::milliseconds{std::min<std::uint64_t>(50, until - now_ms())});
            }
        };
        const redis_copy_pacer key_pacer(number("rate", 0), now_ms());
        const auto key_base = counts["keys-checked"];
        const auto pace = [&] {
            const auto wait = key_pacer.wait_ms(counts["keys-checked"] - key_base, now_ms());
            if (wait > 0) {
                pause_for(wait);
            }
        };
        // SAMPLE n: each walked key is checked with probability n / DBSIZE
        // of the side being walked, until n are checked on that side.
        std::mt19937_64 rng{std::random_device{}()};
        double chance = 1.0;
        const auto set_chance = [&](const redis_reply& dbsize) {
            chance = 1.0;
            if (sample != 0 && !dbsize.is_error() && dbsize._integer > 0) {
                chance = std::min(
                    1.0, static_cast<double>(sample) / static_cast<double>(dbsize._integer));
            }
        };
        const auto picked = [&](const char* side_count) {
            if (sample == 0) {
                return true;
            }
            if (counts[side_count] >= sample) {
                return false;
            }
            return std::uniform_real_distribution<double>{0.0, 1.0}(rng) < chance;
        };

        std::vector<redis_cluster_shard> shards;
        const auto shard_for = [&](const std::string& key) -> const redis_cluster_shard& {
            std::size_t at = 0;
            if (cluster) {
                at = redis_shard_of(shards, redis_key_slot(key)).value_or(0);
            }
            return shards[at];
        };
        // This cluster's side of a key.
        const auto read_here = [&](const std::string& key) -> redis_verify_side {
            auto pttl = local({"PTTL", key});
            const auto read_ms = now_ms();
            auto dump = local({"DUMP", key});
            if (pttl.is_error() || dump.is_error()) {
                throw job_failure{"reading '" + key +
                                  "' here: " + (pttl.is_error() ? pttl._text : dump._text)};
            }
            if (pttl._integer == -2 || dump._kind == redis_reply_kind::null) {
                return {};
            }
            try {
                auto side =
                    redis_verify_present(rdb_restore_value(dump._text), pttl._integer, true);
                side._read_ms = read_ms;
                return side;
            } catch (const rdb_error& e) {
                throw job_failure{"decoding the DUMP of '" + key + "' here: " + e.what()};
            }
        };
        // The other side's answers for keys, one pipeline per primary,
        // redirects followed one key at a time.
        std::function<redis_verify_side(redis_remote_client&, const std::string&, int)> read_one;
        const auto settle_there = [&](redis_remote_client& c, const std::string& key,
                                      const std::array<redis_reply, 3>& r, int depth,
                                      std::uint64_t read_ms) -> redis_verify_side {
            for (const auto& reply : r) {
                if (auto to = redis_parse_redirect(reply); to && depth < 3) {
                    auto& there = conn(to->_host, to->_port);
                    if (to->_ask) {
                        (void)there.call({"ASKING"});
                    }
                    return read_one(there, key, depth + 1);
                }
                if (reply.is_error() &&
                    (reply._text.starts_with("BUSY") || reply._text.starts_with("LOADING") ||
                     reply._text.starts_with("TRYAGAIN"))) {
                    pause_for(500);
                    return read_one(c, key, depth);
                }
            }
            if (r[0].is_error() || r[1].is_error()) {
                throw job_failure{"reading '" + key +
                                  "' there: " + (r[0].is_error() ? r[0]._text : r[1]._text)};
            }
            std::optional<std::vector<std::string>> fallback;
            auto side = redis_verify_remote_side(r[0], r[1], r[2], key, fallback);
            side._read_ms = read_ms;
            if (fallback) {
                auto reply = c.call(*fallback);
                if (reply.is_error()) {
                    throw job_failure{"reading '" + key + "' there with " + (*fallback)[0] + ": " +
                                      reply._text};
                }
                auto value = redis_copy_fallback_value(side._type, reply);
                if (!value) {
                    return {};  // gone between the reads
                }
                side._value = std::move(*value);
            }
            return side;
        };
        read_one = [&](redis_remote_client& c, const std::string& key,
                       int depth) -> redis_verify_side {
            auto r = c.pipeline({{"PTTL", key}, {"TYPE", key}, {"DUMP", key}});
            return settle_there(c, key, {std::move(r[0]), std::move(r[1]), std::move(r[2])}, depth,
                                now_ms());
        };
        const auto read_there = [&](const std::vector<std::string>& keys) {
            std::map<std::size_t, std::vector<std::size_t>> by_shard;
            for (std::size_t i = 0; i < keys.size(); ++i) {
                const auto& sh = shard_for(keys[i]);
                by_shard[static_cast<std::size_t>(&sh - shards.data())].push_back(i);
            }
            std::vector<redis_verify_side> out(keys.size());
            for (const auto& [at, idx] : by_shard) {
                auto& c = conn(shards[at]._host, shards[at]._port);
                std::vector<std::vector<std::string>> cmds;
                cmds.reserve(idx.size() * 3);
                for (auto i : idx) {
                    cmds.push_back({"PTTL", keys[i]});
                    cmds.push_back({"TYPE", keys[i]});
                    cmds.push_back({"DUMP", keys[i]});
                }
                auto replies = c.pipeline(cmds);
                const auto read_ms = now_ms();
                for (std::size_t n = 0; n < idx.size(); ++n) {
                    out[idx[n]] =
                        settle_there(c, keys[idx[n]],
                                     {std::move(replies[n * 3]), std::move(replies[n * 3 + 1]),
                                      std::move(replies[n * 3 + 2])},
                                     0, read_ms);
                }
            }
            return out;
        };
        const auto scan_args = [&](std::uint64_t at) {
            std::vector<std::string> scan{"SCAN", std::to_string(at)};
            if (!match.empty()) {
                scan.insert(scan.end(), {"MATCH", match});
            }
            scan.insert(scan.end(), {"COUNT", std::to_string(count)});
            return scan;
        };
        const auto page_of = [&](const redis_reply& page, const std::string& where) {
            if (page.is_error() || page._elements.size() != 2) {
                throw job_failure{"SCAN " + where + " answered " +
                                  (page.is_error() ? page._text : std::string("a non-page"))};
            }
            std::vector<std::string> keys;
            for (const auto& k : page._elements[1]._elements) {
                keys.push_back(k._text);
            }
            const auto& next = page._elements[0]._text;
            std::uint64_t n = 0;
            (void)std::from_chars(next.data(), next.data() + next.size(), n);
            return std::make_pair(n, std::move(keys));
        };
        // Phase here: every (or a sampled) key of this cluster, both sides.
        const auto walk_here = [&] {
            set_chance(local({"DBSIZE"}));
            for (;;) {
                auto page = local(scan_args(cursor));
                if (page.is_error() && cursor != 0 &&
                    page._text.find("invalid cursor") != std::string::npos) {
                    cursor = 0;
                    ++counts["walks-restarted"];
                    continue;
                }
                auto [next, keys] = page_of(page, "here");
                std::vector<std::string> chosen;
                for (auto& k : keys) {
                    if (picked("keys-checked-here")) {
                        chosen.push_back(std::move(k));
                        ++counts["keys-checked-here"];
                    }
                }
                std::vector<redis_verify_side> ours;
                ours.reserve(chosen.size());
                for (const auto& k : chosen) {
                    ours.push_back(read_here(k));
                }
                auto theirs = read_there(chosen);
                for (std::size_t i = 0; i < chosen.size(); ++i) {
                    ++counts["keys-checked"];
                    if (auto f = redis_verify_compare(ours[i], theirs[i], tolerance)) {
                        found(chosen[i], *f);
                    }
                }
                cursor = next;
                ++counts["pages"];
                record(true);
                pace();
                if (cursor == 0 || (sample != 0 && counts["keys-checked-here"] >= sample)) {
                    break;
                }
            }
        };
        // Phase there: each primary's keys looked for here.
        const auto walk_there = [&] {
            for (; primary < shards.size(); ++primary, cursor = 0) {
                auto& c = conn(shards[primary]._host, shards[primary]._port);
                set_chance(c.call({"DBSIZE"}));
                for (;;) {
                    // A primary that lost its slots answers for none: its
                    // SCAN is its own keys, which is what is wanted.
                    auto [next, keys] = page_of(c.call(scan_args(cursor)), "there");
                    std::vector<std::string> chosen;
                    for (auto& k : keys) {
                        if (picked("keys-checked-there")) {
                            chosen.push_back(std::move(k));
                            ++counts["keys-checked-there"];
                        }
                    }
                    for (const auto& k : chosen) {
                        auto here = local({"EXISTS", k});
                        if (here.is_error()) {
                            throw job_failure{"EXISTS '" + k + "' here answered " + here._text};
                        }
                        if (here._integer != 0) {
                            continue;  // compared in the first phase
                        }
                        auto theirs = read_one(c, k, 0);
                        ++counts["keys-checked"];
                        if (auto f = redis_verify_compare({}, theirs, tolerance)) {
                            found(k, *f);
                        }
                    }
                    cursor = next;
                    ++counts["pages-there"];
                    record(true);
                    pace();
                    if (cursor == 0 || (sample != 0 && counts["keys-checked-there"] >= sample)) {
                        break;
                    }
                }
                if (sample != 0 && counts["keys-checked-there"] >= sample) {
                    break;
                }
            }
        };

        int failures = 0;
        try {
            for (;;) {
                try {
                    pool.clear();
                    discovered = false;
                    {
                        auto& seed = conn(endpoint._host, endpoint._port);
                        auto slots = seed.call({"CLUSTER", "SLOTS"});
                        shards.clear();
                        if (!slots.is_error()) {
                            shards = redis_cluster_shards(slots, endpoint._host);
                        }
                        cluster = !shards.empty();
                        discovered = true;
                        if (peer_text.empty()) {
                            auto info = seed.call({"INFO", "server"});
                            auto cfg = seed.call({"CONFIG", "GET", "databases"});
                            const bool refused =
                                cfg.is_error() &&
                                cfg._text.find("unknown command") != std::string::npos;
                            peer = redis_detect_peer(info.is_error() ? std::string() : info._text,
                                                     endpoint._host, refused);
                            peer_text = redis_peer_describe(peer);
                            _logger.log(log_level::info, "redis migration: the other side",
                                        {{"job", job._id}, {"peer", peer_text}});
                            on_peer();
                        }
                        if (!cluster) {
                            shards.push_back({endpoint._host, endpoint._port, {}});
                            if (db != 0) {
                                if (auto r = seed.call({"SELECT", std::to_string(db)});
                                    r.is_error()) {
                                    throw job_failure{"the other side refused SELECT " +
                                                      std::to_string(db) + ": " + r._text};
                                }
                            }
                        } else if (db != 0) {
                            throw job_failure{"a cluster-mode server has only database 0"};
                        }
                    }
                    record(true);
                    if (phase == "here") {
                        walk_here();
                        phase = "there";
                        cursor = 0;
                        primary = 0;
                        record(true);
                    }
                    if (phase == "there") {
                        walk_there();
                        phase = "done";
                        record(true);
                    }
                    break;
                } catch (const redis_psync_error& e) {
                    if (!e.retry() || ++failures > 10) {
                        throw job_failure{e.what()};
                    }
                    _logger.log(log_level::warning,
                                "redis migration: link to the other side failed",
                                {{"job", job._id}, {"error", e.what()}});
                } catch (const stop_now&) {
                    throw;
                } catch (const job_failure&) {
                    throw;
                } catch (const redis_migration_lease_lost&) {
                    throw;
                } catch (const std::exception& e) {
                    if (++failures > 10) {
                        throw job_failure{e.what()};
                    }
                    _logger.log(log_level::warning,
                                "redis migration: link to the other side failed",
                                {{"job", job._id}, {"error", e.what()}});
                }
                // The page being read when the link failed is read again
                // from its recorded cursor; keys it had counted are counted
                // once more (a resumed verification may over-count).
                pause_for(std::min<std::uint64_t>(500U << std::min(failures, 6), 30000));
            }
        } catch (const stop_now& stop) {
            if (stop._release) {
                redis_migration_release(*store, job._id, epoch, now_ms());
            }
            if (stop._cancelled) {
                forget_credentials();
            }
            return;
        } catch (const job_failure& f) {
            try {
                record(true);
            } catch (const std::exception&) {
            } catch (const stop_now&) {
            }
            finish(f._what);
            return;
        } catch (const redis_migration_lease_lost&) {
            _logger.log(log_level::warning, "redis migration: lease lost", {{"job", job._id}});
            return;
        }
        const auto differences =
            counts["keys-missing"] + counts["keys-extra"] + counts["keys-differing"];
        emit("redis.migration_keys_verified", "verify",
             static_cast<std::int64_t>(counts["keys-checked"]));
        _logger.log(differences == 0 ? log_level::info : log_level::warning,
                    "redis migration: verification ended",
                    {{"job", job._id},
                     {"checked", std::to_string(counts["keys-checked"])},
                     {"missing", std::to_string(counts["keys-missing"])},
                     {"extra", std::to_string(counts["keys-extra"])},
                     {"differing", std::to_string(counts["keys-differing"])}});
        finish(std::nullopt);
    }
}

}  // namespace kythira

#include <kythira/redis/redis_front_end_cluster_member_impl.hpp>
