// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_cluster_bus.hpp
/// @brief The Redis Cluster bus: message header, every message type, the
///        ping extensions of the pinned versions and the version table
///        (.kiro/specs/redis-migration-tooling/ task 12; Requirements 15.1,
///        15.7, 15.9; design Component 8).
///
/// Written from the published Redis Cluster specification and from traffic
/// captured between real nodes of each pinned version
/// (`services/redis/tests/golden/cluster_bus/capture_cluster_bus.py`), not
/// from Redis or Valkey source (Requirement 15.9).
///
/// Every multi-byte field is big-endian. A message is one frame:
///
/// | Offset | Size | Field |
/// |---|---|---|
/// | 0 | 4 | signature `RCmb` |
/// | 4 | 4 | total length of the frame |
/// | 8 | 2 | bus protocol version (1 since Redis 4.0) |
/// | 10 | 2 | sender's client port |
/// | 12 | 2 | message type |
/// | 14 | 2 | gossip entries (`PING`, `PONG`, `MEET`) |
/// | 16 | 8 | sender's current epoch |
/// | 24 | 8 | sender's (or its primary's) config epoch |
/// | 32 | 8 | replication offset |
/// | 40 | 40 | sender's node id |
/// | 80 | 2048 | slot bitmap (slot `s` is bit `s % 8` of byte `s / 8`) |
/// | 2128 | 40 | the sender's primary, or 40 zero bytes |
/// | 2168 | 46 | sender's announced IP, NUL-padded (empty: use the peer's) |
/// | 2214 | 2 | ping extensions |
/// | 2216 | 30 | unused, zero |
/// | 2246 | 2 | sender's secondary (plaintext or TLS) client port |
/// | 2248 | 2 | sender's bus port |
/// | 2250 | 2 | sender's node flags |
/// | 2252 | 1 | cluster state as the sender sees it (0 ok, 1 fail) |
/// | 2253 | 3 | message flags (`[0]`: paused, force-ack, has extensions) |
/// | 2256 | … | type-specific data |
///
/// Type data: `PING`/`PONG`/`MEET` carry `count` gossip entries of 104
/// bytes (node id, ping sent and pong received in seconds, IP, client
/// port, bus port, flags, secondary port, two zero bytes) and then, when
/// message flag `ext_data` is set, the extensions. Each extension is
/// `{u32 length (with these 8 bytes, a multiple of 8), u16 type, u16
/// zero}` and its body: a NUL-terminated string padded with NULs
/// (hostname 0, human nodename 1; Valkey 9 client IPv4 4 and IPv6 5), a
/// node id and a u64 TTL in seconds (forgotten node 2), a 40-byte id (shard
/// id 3; Redis 8 internal secret 4), or a u16 port (Valkey 9 client port 6,
/// client TLS port 7). `FAIL` carries a node id; `PUBLISH` and
/// `PUBLISHSHARD` a u32 channel length, a u32 message length and the two
/// strings; `UPDATE` a config epoch, a node id and its slot bitmap;
/// `MODULE` a u64 module id, a u32 length, a u8 type and the payload.
/// `FAILOVER_AUTH_REQUEST`, `FAILOVER_AUTH_ACK` and `MFSTART` are the
/// header alone.
///
/// Valkey 8.0 and later send pub/sub (and module) messages to peers that
/// advertise support in a *light* header: type bit `0x8000`, the first 16
/// bytes above (offsets 10 and 14 zero) and the data straight after. A
/// Kythira member never advertises that support, so a light frame only
/// arrives from a peer that misbehaves; the decoder still reads it.
///
/// Decoding checks every length the way a Redis node does before it
/// trusts a frame (and refuses node ids that are not 40 lowercase hex
/// characters, and strings with no terminating NUL); an unknown message
/// type decodes as `redis_bus_unknown` (a newer peer's addition, ignored
/// by the caller), an unknown extension as `redis_bus_ext_unknown`
/// (skipped by length, as Redis does), and a bus version other than 1 is
/// refused. Encoding writes zero padding everywhere, so a frame a real
/// node sent re-encodes to the same bytes.

#include <kythira/redis/redis_peer.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>

namespace kythira {

inline constexpr std::string_view redis_bus_signature = "RCmb";
inline constexpr std::uint16_t redis_bus_protocol_version = 1;
inline constexpr std::size_t redis_bus_header_size = 2256;
inline constexpr std::size_t redis_bus_light_header_size = 16;
inline constexpr std::size_t redis_bus_gossip_size = 104;
inline constexpr std::size_t redis_bus_node_id_size = 40;
inline constexpr std::size_t redis_bus_ip_size = 46;
inline constexpr std::size_t redis_bus_slots = 16384;
inline constexpr std::size_t redis_bus_slot_bytes = redis_bus_slots / 8;
inline constexpr std::uint16_t redis_bus_light_bit = 0x8000;
/// Frames longer than this are refused before they are buffered. A ping
/// from a node of a 1000-node cluster gossips about a tenth of them (about
/// 10 KiB); pub/sub payloads are the only big messages.
inline constexpr std::uint32_t redis_bus_default_max_frame = 64U << 20U;

enum class redis_bus_error_kind : std::uint8_t {
    bad_signature,
    unsupported_version,  ///< a bus version other than 1: refuse the peer
    too_long,             ///< over the frame limit
    bad_length,           ///< the length disagrees with the contents
    malformed,            ///< a bad node id, unterminated string or extension
};

struct redis_bus_error {
    redis_bus_error_kind _kind = redis_bus_error_kind::malformed;
    std::string _what;
};

/// A value or the reason there is none. Kythira headers avoid
/// `std::expected`: clang 18 with libstdc++ does not provide it.
template<typename T, typename E = redis_bus_error> class redis_bus_result {
public:
    template<typename U = T>
    requires(std::is_constructible_v<T, U &&> && !std::is_same_v<std::remove_cvref_t<U>, E> &&
             !std::is_same_v<std::remove_cvref_t<U>, redis_bus_result>)
    redis_bus_result(U&& value)  // NOLINT(google-explicit-constructor)
        : _v(std::in_place_index<0>, std::forward<U>(value)) {}
    redis_bus_result(E error)  // NOLINT(google-explicit-constructor)
        : _v(std::in_place_index<1>, std::move(error)) {}

    [[nodiscard]] auto has_value() const noexcept -> bool { return _v.index() == 0; }
    explicit operator bool() const noexcept { return has_value(); }
    [[nodiscard]] auto value() & -> T& { return std::get<0>(_v); }
    [[nodiscard]] auto value() const& -> const T& { return std::get<0>(_v); }
    [[nodiscard]] auto value() && -> T&& { return std::get<0>(std::move(_v)); }
    [[nodiscard]] auto operator*() & -> T& { return value(); }
    [[nodiscard]] auto operator*() const& -> const T& { return value(); }
    [[nodiscard]] auto operator*() && -> T&& { return std::move(*this).value(); }
    [[nodiscard]] auto operator->() -> T* { return &std::get<0>(_v); }
    [[nodiscard]] auto operator->() const -> const T* { return &std::get<0>(_v); }
    /// Only when `has_value()` is false.
    [[nodiscard]] auto error() const -> const E& { return std::get<1>(_v); }

private:
    std::variant<T, E> _v;
};

enum class redis_bus_type : std::uint16_t {
    ping = 0,
    pong = 1,
    meet = 2,
    fail = 3,
    publish = 4,
    failover_auth_request = 5,
    failover_auth_ack = 6,
    update = 7,
    mfstart = 8,
    module = 9,
    publishshard = 10,
};

/// Node flags, in the header (the sender's) and in each gossip entry.
namespace redis_bus_node_flag {
inline constexpr std::uint16_t primary = 1U << 0U;
inline constexpr std::uint16_t replica = 1U << 1U;
inline constexpr std::uint16_t pfail = 1U << 2U;
inline constexpr std::uint16_t fail = 1U << 3U;
inline constexpr std::uint16_t myself = 1U << 4U;
inline constexpr std::uint16_t handshake = 1U << 5U;
inline constexpr std::uint16_t noaddr = 1U << 6U;
inline constexpr std::uint16_t meet = 1U << 7U;
inline constexpr std::uint16_t migrate_to = 1U << 8U;
inline constexpr std::uint16_t nofailover = 1U << 9U;
/// Valkey 9 advertises this; Redis keeps it to itself.
inline constexpr std::uint16_t extensions_supported = 1U << 10U;
/// Valkey 8.0+: "send me pub/sub in the light header". Never set by Kythira.
inline constexpr std::uint16_t light_publish_supported = 1U << 11U;
/// Valkey 9.0+: the same for module messages. Never set by Kythira.
inline constexpr std::uint16_t light_module_supported = 1U << 12U;
}  // namespace redis_bus_node_flag

/// Bits of message flag byte 0.
namespace redis_bus_message_flag {
inline constexpr std::uint8_t paused = 1U << 0U;     ///< primary paused for a manual failover
inline constexpr std::uint8_t force_ack = 1U << 1U;  ///< vote even though the primary is up
inline constexpr std::uint8_t ext_data = 1U << 2U;   ///< ping extensions follow the gossip
}  // namespace redis_bus_message_flag

/// Extension ids. 0-3 mean the same in every pinned version; 4 and up are
/// read by flavour (see `redis_bus_dialect`).
namespace redis_bus_ext_id {
inline constexpr std::uint16_t hostname = 0;
inline constexpr std::uint16_t human_nodename = 1;
inline constexpr std::uint16_t forgotten_node = 2;
inline constexpr std::uint16_t shard_id = 3;
inline constexpr std::uint16_t redis_internal_secret = 4;  ///< Redis 8.0+
inline constexpr std::uint16_t valkey_client_ipv4 = 4;     ///< Valkey 9.0+
inline constexpr std::uint16_t valkey_client_ipv6 = 5;
inline constexpr std::uint16_t valkey_client_port = 6;
inline constexpr std::uint16_t valkey_client_tls_port = 7;
}  // namespace redis_bus_ext_id

/// A node id: 40 lowercase hex characters, or 40 zero bytes for "none"
/// (a primary's `replica_of`).
using redis_bus_node_id = std::array<char, redis_bus_node_id_size>;
using redis_bus_slot_bitmap = std::array<std::uint8_t, redis_bus_slot_bytes>;

[[nodiscard]] inline auto redis_bus_id(std::string_view hex) -> redis_bus_node_id {
    redis_bus_node_id id{};
    std::copy_n(hex.begin(), std::min(hex.size(), id.size()), id.begin());
    return id;
}

[[nodiscard]] inline auto redis_bus_id_text(const redis_bus_node_id& id) -> std::string {
    if (std::all_of(id.begin(), id.end(), [](char c) { return c == '\0'; })) {
        return {};
    }
    return {id.begin(), id.end()};
}

[[nodiscard]] inline auto redis_bus_id_valid(const redis_bus_node_id& id) -> bool {
    return std::all_of(id.begin(), id.end(),
                       [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); });
}

[[nodiscard]] inline auto redis_bus_slot_owned(const redis_bus_slot_bitmap& slots,
                                               std::uint16_t slot) -> bool {
    return slot < redis_bus_slots && (slots[slot / 8U] & (1U << (slot % 8U))) != 0;
}

inline void redis_bus_set_slot(redis_bus_slot_bitmap& slots, std::uint16_t slot, bool owned) {
    if (slot >= redis_bus_slots) {
        return;
    }
    const auto bit = static_cast<std::uint8_t>(1U << (slot % 8U));
    if (owned) {
        slots[slot / 8U] |= bit;
    } else {
        slots[slot / 8U] &= static_cast<std::uint8_t>(~bit);
    }
}

/// Which project's extension ids a peer speaks (design "Pinned versions").
enum class redis_bus_flavour : std::uint8_t {
    redis,
    valkey
};

struct redis_bus_dialect {
    redis_bus_flavour _flavour = redis_bus_flavour::redis;
    int _major = 7;
    int _minor = 2;

    [[nodiscard]] auto at_least(int major, int minor) const -> bool {
        return _major > major || (_major == major && _minor >= minor);
    }
    /// Whether extension id 4 is Redis's internal secret.
    [[nodiscard]] auto reads_internal_secret() const -> bool {
        return _flavour == redis_bus_flavour::redis && at_least(8, 0);
    }
    /// Whether ids 4-7 are Valkey's client address extensions.
    [[nodiscard]] auto reads_client_addresses() const -> bool {
        return _flavour == redis_bus_flavour::valkey && at_least(9, 0);
    }
    friend auto operator==(const redis_bus_dialect&, const redis_bus_dialect&) -> bool = default;
};

/// The pinned versions (design table; Requirement 15.7). Adding one is a
/// task with its own captured traffic and membership tests.
inline constexpr std::array<std::pair<redis_bus_flavour, std::pair<int, int>>, 9>
    redis_bus_pinned_versions{{
        {redis_bus_flavour::redis, {7, 2}},
        {redis_bus_flavour::redis, {7, 4}},
        {redis_bus_flavour::redis, {8, 0}},
        {redis_bus_flavour::redis, {8, 2}},
        {redis_bus_flavour::redis, {8, 4}},
        {redis_bus_flavour::valkey, {7, 2}},
        {redis_bus_flavour::valkey, {8, 0}},
        {redis_bus_flavour::valkey, {8, 1}},
        {redis_bus_flavour::valkey, {9, 0}},
    }};

/// The dialect of a peer `INFO server` described, or the reason it cannot
/// be joined: not Redis or Valkey, or a version outside the table (patch
/// releases of a pinned minor are accepted).
[[nodiscard]] inline auto redis_bus_dialect_for(const redis_peer& peer)
    -> redis_bus_result<redis_bus_dialect, std::string> {
    if (peer._service != redis_peer_service::self_managed) {
        return std::string(
            "managed services do not admit outside cluster members; use RDB files, "
            "replication or bulk copy (KYTHIRA.RDB, REPLICAOF, KYTHIRA.MIGRATE)");
    }
    redis_bus_dialect d;
    if (peer._kind == redis_peer_kind::redis) {
        d._flavour = redis_bus_flavour::redis;
    } else if (peer._kind == redis_peer_kind::valkey) {
        d._flavour = redis_bus_flavour::valkey;
    } else {
        return std::string("only Redis and Valkey clusters can be joined");
    }
    const std::string_view v = peer._version;
    const auto dot = v.find('.');
    const auto dot2 = dot == std::string_view::npos ? dot : v.find('.', dot + 1);
    const auto minor_text =
        dot == std::string_view::npos ? std::string_view{} : v.substr(dot + 1, dot2 - dot - 1);
    const auto major_text = v.substr(0, dot);
    const auto [p1, e1] =
        std::from_chars(major_text.data(), major_text.data() + major_text.size(), d._major);
    const auto [p2, e2] =
        std::from_chars(minor_text.data(), minor_text.data() + minor_text.size(), d._minor);
    const auto* const name = d._flavour == redis_bus_flavour::redis ? "redis " : "valkey ";
    if (e1 != std::errc{} || e2 != std::errc{} || major_text.empty() || minor_text.empty() ||
        p1 != major_text.data() + major_text.size() ||
        p2 != minor_text.data() + minor_text.size()) {
        return std::string(name) + std::string(v) + " has no readable version";
    }
    for (const auto& [f, mm] : redis_bus_pinned_versions) {
        if (f == d._flavour && mm.first == d._major && mm.second == d._minor) {
            return d;
        }
    }
    std::string pinned;
    for (const auto& [f, mm] : redis_bus_pinned_versions) {
        if (f == d._flavour) {
            pinned += (pinned.empty() ? "" : ", ") + std::to_string(mm.first) + "." +
                      std::to_string(mm.second);
        }
    }
    return std::string(name) + std::string(v) +
           " is not a supported cluster bus version (supported: " + pinned + ")";
}

/// The fixed header, minus the fields the codec computes (signature,
/// length, type, gossip and extension counts).
struct redis_bus_header {
    std::uint16_t _version = redis_bus_protocol_version;
    std::uint16_t _port = 0;
    std::uint64_t _current_epoch = 0;
    std::uint64_t _config_epoch = 0;
    std::uint64_t _offset = 0;
    redis_bus_node_id _sender{};
    redis_bus_slot_bitmap _slots{};
    redis_bus_node_id _replica_of{};
    std::string _ip;  ///< at most 45 bytes; empty: the receiver uses the link's address
    std::uint16_t _secondary_port = 0;
    std::uint16_t _bus_port = 0;
    std::uint16_t _flags = 0;
    std::uint8_t _state = 0;
    std::array<std::uint8_t, 3> _message_flags{};

    friend auto operator==(const redis_bus_header&, const redis_bus_header&) -> bool = default;
};

struct redis_bus_gossip {
    redis_bus_node_id _node{};
    std::uint32_t _ping_sent = 0;      ///< seconds; 0: no ping in flight
    std::uint32_t _pong_received = 0;  ///< seconds since the epoch
    std::string _ip;
    std::uint16_t _port = 0;
    std::uint16_t _bus_port = 0;
    std::uint16_t _flags = 0;
    std::uint16_t _secondary_port = 0;

    friend auto operator==(const redis_bus_gossip&, const redis_bus_gossip&) -> bool = default;
};

struct redis_bus_ext_hostname {
    std::string _name;
    friend auto operator==(const redis_bus_ext_hostname&, const redis_bus_ext_hostname&)
        -> bool = default;
};
struct redis_bus_ext_human_nodename {
    std::string _name;
    friend auto operator==(const redis_bus_ext_human_nodename&, const redis_bus_ext_human_nodename&)
        -> bool = default;
};
struct redis_bus_ext_forgotten_node {
    redis_bus_node_id _node{};
    std::uint64_t _ttl_seconds = 0;
    friend auto operator==(const redis_bus_ext_forgotten_node&, const redis_bus_ext_forgotten_node&)
        -> bool = default;
};
struct redis_bus_ext_shard_id {
    redis_bus_node_id _shard{};
    friend auto operator==(const redis_bus_ext_shard_id&, const redis_bus_ext_shard_id&)
        -> bool = default;
};
/// Redis 8.0+ (id 4): 40 bytes shared by the cluster's nodes. Kept as read;
/// a Kythira member echoes the minimum it has seen, as the nodes do.
struct redis_bus_ext_internal_secret {
    std::array<char, 40> _secret{};
    friend auto operator==(const redis_bus_ext_internal_secret&,
                           const redis_bus_ext_internal_secret&) -> bool = default;
};
/// Valkey 9.0+ (ids 4, 5): the address clients should use.
struct redis_bus_ext_client_ip {
    bool _v6 = false;
    std::string _ip;
    friend auto operator==(const redis_bus_ext_client_ip&, const redis_bus_ext_client_ip&)
        -> bool = default;
};
/// Valkey 9.0+ (ids 6, 7).
struct redis_bus_ext_client_port {
    bool _tls = false;
    std::uint16_t _port = 0;
    friend auto operator==(const redis_bus_ext_client_port&, const redis_bus_ext_client_port&)
        -> bool = default;
};
/// Anything else, kept so the frame re-encodes unchanged.
struct redis_bus_ext_unknown {
    std::uint16_t _type = 0;
    std::string _body;  ///< after the 8-byte extension header, padding included
    friend auto operator==(const redis_bus_ext_unknown&, const redis_bus_ext_unknown&)
        -> bool = default;
};

using redis_bus_extension =
    std::variant<redis_bus_ext_hostname, redis_bus_ext_human_nodename, redis_bus_ext_forgotten_node,
                 redis_bus_ext_shard_id, redis_bus_ext_internal_secret, redis_bus_ext_client_ip,
                 redis_bus_ext_client_port, redis_bus_ext_unknown>;

/// `PING`, `PONG`, `MEET`.
struct redis_bus_ping {
    std::vector<redis_bus_gossip> _gossip;
    std::vector<redis_bus_extension> _extensions;
    friend auto operator==(const redis_bus_ping&, const redis_bus_ping&) -> bool = default;
};
struct redis_bus_fail {
    redis_bus_node_id _node{};
    friend auto operator==(const redis_bus_fail&, const redis_bus_fail&) -> bool = default;
};
/// `PUBLISH`, `PUBLISHSHARD`.
struct redis_bus_publish {
    std::string _channel;
    std::string _message;
    friend auto operator==(const redis_bus_publish&, const redis_bus_publish&) -> bool = default;
};
struct redis_bus_update {
    std::uint64_t _config_epoch = 0;
    redis_bus_node_id _node{};
    redis_bus_slot_bitmap _slots{};
    friend auto operator==(const redis_bus_update&, const redis_bus_update&) -> bool = default;
};
struct redis_bus_module {
    std::uint64_t _module_id = 0;
    std::uint8_t _type = 0;
    std::string _payload;
    friend auto operator==(const redis_bus_module&, const redis_bus_module&) -> bool = default;
};
/// A type this codec does not know; the data after the header, verbatim.
struct redis_bus_unknown {
    std::string _data;
    friend auto operator==(const redis_bus_unknown&, const redis_bus_unknown&) -> bool = default;
};

using redis_bus_payload =
    std::variant<std::monostate, redis_bus_ping, redis_bus_fail, redis_bus_publish,
                 redis_bus_update, redis_bus_module, redis_bus_unknown>;

struct redis_bus_message {
    /// The raw type (an unknown one decodes as `redis_bus_unknown`).
    std::uint16_t _type = 0;
    /// A Valkey light-header frame: only `_header._version` is meaningful.
    bool _light = false;
    redis_bus_header _header;
    redis_bus_payload _payload;

    [[nodiscard]] auto type() const -> redis_bus_type { return static_cast<redis_bus_type>(_type); }
    friend auto operator==(const redis_bus_message&, const redis_bus_message&) -> bool = default;
};

namespace redis_bus_detail {

[[nodiscard]] inline auto u16(std::string_view b, std::size_t at) -> std::uint16_t {
    return static_cast<std::uint16_t>((static_cast<std::uint8_t>(b[at]) << 8U) |
                                      static_cast<std::uint8_t>(b[at + 1]));
}
[[nodiscard]] inline auto u32(std::string_view b, std::size_t at) -> std::uint32_t {
    return (static_cast<std::uint32_t>(u16(b, at)) << 16U) | u16(b, at + 2);
}
[[nodiscard]] inline auto u64(std::string_view b, std::size_t at) -> std::uint64_t {
    return (static_cast<std::uint64_t>(u32(b, at)) << 32U) | u32(b, at + 4);
}
inline void put16(std::string& o, std::uint16_t v) {
    o.push_back(static_cast<char>(v >> 8U));
    o.push_back(static_cast<char>(v & 0xFFU));
}
inline void put32(std::string& o, std::uint32_t v) {
    put16(o, static_cast<std::uint16_t>(v >> 16U));
    put16(o, static_cast<std::uint16_t>(v & 0xFFFFU));
}
inline void put64(std::string& o, std::uint64_t v) {
    put32(o, static_cast<std::uint32_t>(v >> 32U));
    put32(o, static_cast<std::uint32_t>(v & 0xFFFFFFFFU));
}
/// A NUL-padded fixed field of `size` bytes; `text` is cut to leave a NUL.
inline void put_text(std::string& o, std::string_view text, std::size_t size) {
    const auto n = std::min(text.size(), size - 1);
    o.append(text.substr(0, n));
    o.append(size - n, '\0');
}
template<std::size_t N> inline void put_array(std::string& o, const std::array<char, N>& a) {
    o.append(a.data(), N);
}

[[nodiscard]] inline auto fail(redis_bus_error_kind k, std::string what) -> redis_bus_error {
    return redis_bus_error{k, std::move(what)};
}

/// The string before the first NUL of a fixed field, or nothing when the
/// field has no NUL.
[[nodiscard]] inline auto text(std::string_view field) -> std::optional<std::string> {
    const auto nul = field.find('\0');
    if (nul == std::string_view::npos) {
        return std::nullopt;
    }
    return std::string(field.substr(0, nul));
}

[[nodiscard]] inline auto read_node_id(std::string_view b, std::size_t at) -> redis_bus_node_id {
    redis_bus_node_id id{};
    std::copy_n(b.data() + at, id.size(), id.begin());
    return id;
}

[[nodiscard]] inline auto id_or_none_valid(const redis_bus_node_id& id) -> bool {
    return redis_bus_id_text(id).empty() || redis_bus_id_valid(id);
}

[[nodiscard]] inline auto padded(std::size_t body) -> std::size_t {
    return (body + 8U + 7U) / 8U * 8U;
}

inline void put_ext_header(std::string& o, std::uint32_t length, std::uint16_t type) {
    put32(o, length);
    put16(o, type);
    put16(o, 0);
}

inline void put_ext_text(std::string& o, std::uint16_t type, std::string_view s) {
    const auto length = padded(s.size() + 1);
    put_ext_header(o, static_cast<std::uint32_t>(length), type);
    o.append(s);
    o.append(length - 8U - s.size(), '\0');
}

}  // namespace redis_bus_detail

/// The length of the frame that starts `buffer`, once its first 8 bytes
/// are there: nothing until then. Refuses a bad signature, a length below
/// the light header or above `max_frame`, so a reader never buffers more
/// than that for one peer.
[[nodiscard]] inline auto redis_bus_frame_length(
    std::string_view buffer, std::uint32_t max_frame = redis_bus_default_max_frame)
    -> redis_bus_result<std::optional<std::uint32_t>> {
    using namespace redis_bus_detail;
    if (buffer.size() < 4) {
        if (!redis_bus_signature.starts_with(buffer)) {
            return fail(redis_bus_error_kind::bad_signature, "not a cluster bus frame");
        }
        return std::nullopt;
    }
    if (buffer.substr(0, 4) != redis_bus_signature) {
        return fail(redis_bus_error_kind::bad_signature, "not a cluster bus frame");
    }
    if (buffer.size() < 8) {
        return std::nullopt;
    }
    const auto total = u32(buffer, 4);
    if (total < redis_bus_light_header_size) {
        return fail(redis_bus_error_kind::bad_length, "frame shorter than a header");
    }
    if (total > max_frame) {
        return fail(redis_bus_error_kind::too_long,
                    "frame of " + std::to_string(total) + " bytes over the limit");
    }
    return total;
}

namespace redis_bus_detail {

[[nodiscard]] inline auto decode_extension(std::string_view body, std::uint16_t type,
                                           const redis_bus_dialect& dialect)
    -> redis_bus_result<redis_bus_extension> {
    using kind = redis_bus_error_kind;
    auto string_ext = [&]() -> redis_bus_result<std::string> {
        auto s = text(body);
        if (!s) {
            return fail(kind::malformed, "extension " + std::to_string(type) + " has no NUL");
        }
        return *s;
    };
    switch (type) {
        case redis_bus_ext_id::hostname: {
            auto s = string_ext();
            if (!s) {
                return s.error();
            }
            return redis_bus_ext_hostname{std::move(*s)};
        }
        case redis_bus_ext_id::human_nodename: {
            auto s = string_ext();
            if (!s) {
                return s.error();
            }
            return redis_bus_ext_human_nodename{std::move(*s)};
        }
        case redis_bus_ext_id::forgotten_node: {
            if (body.size() < 48) {
                return fail(kind::malformed, "forgotten node extension too short");
            }
            redis_bus_ext_forgotten_node f{read_node_id(body, 0), u64(body, 40)};
            if (!redis_bus_id_valid(f._node)) {
                return fail(kind::malformed, "forgotten node id is not hex");
            }
            return f;
        }
        case redis_bus_ext_id::shard_id: {
            if (body.size() < 40) {
                return fail(kind::malformed, "shard id extension too short");
            }
            return redis_bus_ext_shard_id{read_node_id(body, 0)};
        }
        default:
            break;
    }
    if (type == redis_bus_ext_id::redis_internal_secret && dialect.reads_internal_secret()) {
        if (body.size() < 40) {
            return fail(kind::malformed, "internal secret extension too short");
        }
        redis_bus_ext_internal_secret s;
        std::copy_n(body.data(), 40, s._secret.begin());
        return s;
    }
    if (dialect.reads_client_addresses()) {
        if (type == redis_bus_ext_id::valkey_client_ipv4 ||
            type == redis_bus_ext_id::valkey_client_ipv6) {
            auto s = string_ext();
            if (!s) {
                return s.error();
            }
            return redis_bus_ext_client_ip{type == redis_bus_ext_id::valkey_client_ipv6,
                                           std::move(*s)};
        }
        if (type == redis_bus_ext_id::valkey_client_port ||
            type == redis_bus_ext_id::valkey_client_tls_port) {
            if (body.size() < 2) {
                return fail(kind::malformed, "client port extension too short");
            }
            return redis_bus_ext_client_port{type == redis_bus_ext_id::valkey_client_tls_port,
                                             u16(body, 0)};
        }
    }
    return redis_bus_ext_unknown{type, std::string(body)};
}

}  // namespace redis_bus_detail

/// Decode one whole frame (`frame.size()` is its length field). `dialect`
/// says how to read extension ids 4 and up.
[[nodiscard]] inline auto redis_bus_decode(std::string_view frame,
                                           const redis_bus_dialect& dialect = {},
                                           std::uint32_t max_frame = redis_bus_default_max_frame)
    -> redis_bus_result<redis_bus_message> {
    using namespace redis_bus_detail;
    using kind = redis_bus_error_kind;
    auto length = redis_bus_frame_length(frame, max_frame);
    if (!length) {
        return length.error();
    }
    if (!*length || **length != frame.size()) {
        return fail(kind::bad_length, "frame length " +
                                          (*length ? std::to_string(**length) : std::string("?")) +
                                          " but " + std::to_string(frame.size()) + " bytes");
    }
    redis_bus_message m;
    m._header._version = u16(frame, 8);
    if (m._header._version != redis_bus_protocol_version) {
        return fail(kind::unsupported_version,
                    "cluster bus version " + std::to_string(m._header._version));
    }
    const auto raw_type = u16(frame, 12);
    m._light = (raw_type & redis_bus_light_bit) != 0;
    m._type = static_cast<std::uint16_t>(raw_type & ~redis_bus_light_bit);
    const std::size_t base = m._light ? redis_bus_light_header_size : redis_bus_header_size;
    if (frame.size() < base) {
        return fail(kind::bad_length, "frame shorter than its header");
    }
    const auto data = frame.substr(base);
    const auto exact = [&](std::size_t want) -> std::optional<redis_bus_error> {
        if (data.size() != want) {
            return fail(kind::bad_length, "type " + std::to_string(m._type) + " wants " +
                                              std::to_string(want) + " data bytes, has " +
                                              std::to_string(data.size()));
        }
        return std::nullopt;
    };
    const auto type = m.type();
    if (m._light) {
        if (type != redis_bus_type::publish && type != redis_bus_type::publishshard &&
            type != redis_bus_type::module) {
            return fail(kind::malformed, "light header on type " + std::to_string(m._type));
        }
    } else {
        auto& h = m._header;
        h._port = u16(frame, 10);
        h._current_epoch = u64(frame, 16);
        h._config_epoch = u64(frame, 24);
        h._offset = u64(frame, 32);
        h._sender = read_node_id(frame, 40);
        std::copy_n(frame.data() + 80, redis_bus_slot_bytes,
                    reinterpret_cast<char*>(h._slots.data()));
        h._replica_of = read_node_id(frame, 2128);
        auto ip = text(frame.substr(2168, redis_bus_ip_size));
        if (!ip) {
            return fail(kind::malformed, "sender IP has no NUL");
        }
        h._ip = std::move(*ip);
        h._secondary_port = u16(frame, 2246);
        h._bus_port = u16(frame, 2248);
        h._flags = u16(frame, 2250);
        h._state = static_cast<std::uint8_t>(frame[2252]);
        for (std::size_t i = 0; i < 3; ++i) {
            h._message_flags[i] = static_cast<std::uint8_t>(frame[2253 + i]);
        }
        if (!redis_bus_id_valid(h._sender)) {
            return fail(kind::malformed, "sender node id is not hex");
        }
        if (!id_or_none_valid(h._replica_of)) {
            return fail(kind::malformed, "primary node id is not hex");
        }
    }
    switch (type) {
        case redis_bus_type::ping:
        case redis_bus_type::pong:
        case redis_bus_type::meet: {
            redis_bus_ping p;
            const std::size_t count = u16(frame, 14);
            const std::size_t extensions = u16(frame, 2214);
            if (data.size() < count * redis_bus_gossip_size) {
                return fail(kind::bad_length, std::to_string(count) + " gossip entries do not fit");
            }
            p._gossip.reserve(count);
            for (std::size_t i = 0; i < count; ++i) {
                const auto g = data.substr(i * redis_bus_gossip_size, redis_bus_gossip_size);
                redis_bus_gossip e;
                e._node = read_node_id(g, 0);
                if (!redis_bus_id_valid(e._node)) {
                    return fail(kind::malformed, "gossip node id is not hex");
                }
                e._ping_sent = u32(g, 40);
                e._pong_received = u32(g, 44);
                auto gip = text(g.substr(48, redis_bus_ip_size));
                if (!gip) {
                    return fail(kind::malformed, "gossip IP has no NUL");
                }
                e._ip = std::move(*gip);
                e._port = u16(g, 94);
                e._bus_port = u16(g, 96);
                e._flags = u16(g, 98);
                e._secondary_port = u16(g, 100);
                p._gossip.push_back(std::move(e));
            }
            auto rest = data.substr(count * redis_bus_gossip_size);
            const bool has_ext =
                (m._header._message_flags[0] & redis_bus_message_flag::ext_data) != 0;
            if (has_ext) {
                for (std::size_t i = 0; i < extensions; ++i) {
                    if (rest.size() < 8) {
                        return fail(kind::bad_length, "extension header does not fit");
                    }
                    const auto ext_length = u32(rest, 0);
                    if (ext_length < 8 || ext_length % 8 != 0 || ext_length > rest.size()) {
                        return fail(kind::bad_length,
                                    "extension length " + std::to_string(ext_length));
                    }
                    if (u16(rest, 6) != 0) {
                        return fail(kind::malformed, "extension padding is not zero");
                    }
                    auto ext =
                        decode_extension(rest.substr(8, ext_length - 8), u16(rest, 4), dialect);
                    if (!ext) {
                        return ext.error();
                    }
                    p._extensions.push_back(std::move(*ext));
                    rest.remove_prefix(ext_length);
                }
            }
            if (!rest.empty()) {
                return fail(kind::bad_length,
                            std::to_string(rest.size()) + " bytes after the ping data");
            }
            m._payload = std::move(p);
            break;
        }
        case redis_bus_type::fail: {
            if (auto bad = exact(redis_bus_node_id_size)) {
                return *bad;
            }
            redis_bus_fail f{read_node_id(data, 0)};
            if (!redis_bus_id_valid(f._node)) {
                return fail(kind::malformed, "failed node id is not hex");
            }
            m._payload = f;
            break;
        }
        case redis_bus_type::publish:
        case redis_bus_type::publishshard: {
            if (data.size() < 8) {
                return fail(kind::bad_length, "publish lengths do not fit");
            }
            const std::uint64_t channel = u32(data, 0);
            const std::uint64_t message = u32(data, 4);
            if (auto bad = exact(8 + channel + message)) {
                return *bad;
            }
            m._payload = redis_bus_publish{std::string(data.substr(8, channel)),
                                           std::string(data.substr(8 + channel, message))};
            break;
        }
        case redis_bus_type::update: {
            if (auto bad = exact(8 + redis_bus_node_id_size + redis_bus_slot_bytes)) {
                return *bad;
            }
            redis_bus_update u;
            u._config_epoch = u64(data, 0);
            u._node = read_node_id(data, 8);
            if (!redis_bus_id_valid(u._node)) {
                return fail(kind::malformed, "updated node id is not hex");
            }
            std::copy_n(data.data() + 48, redis_bus_slot_bytes,
                        reinterpret_cast<char*>(u._slots.data()));
            m._payload = u;
            break;
        }
        case redis_bus_type::module: {
            if (data.size() < 13) {
                return fail(kind::bad_length, "module header does not fit");
            }
            const std::uint64_t n = u32(data, 8);
            if (auto bad = exact(13 + n)) {
                return *bad;
            }
            m._payload = redis_bus_module{u64(data, 0), static_cast<std::uint8_t>(data[12]),
                                          std::string(data.substr(13, n))};
            break;
        }
        case redis_bus_type::failover_auth_request:
        case redis_bus_type::failover_auth_ack:
        case redis_bus_type::mfstart:
            if (auto bad = exact(0)) {
                return *bad;
            }
            m._payload = std::monostate{};
            break;
        default:
            m._payload = redis_bus_unknown{std::string(data)};
            break;
    }
    return m;
}

namespace redis_bus_detail {

inline void put_extension(std::string& o, const redis_bus_extension& ext) {
    std::visit(
        [&](const auto& e) {
            using T = std::decay_t<decltype(e)>;
            if constexpr (std::is_same_v<T, redis_bus_ext_hostname>) {
                put_ext_text(o, redis_bus_ext_id::hostname, e._name);
            } else if constexpr (std::is_same_v<T, redis_bus_ext_human_nodename>) {
                put_ext_text(o, redis_bus_ext_id::human_nodename, e._name);
            } else if constexpr (std::is_same_v<T, redis_bus_ext_forgotten_node>) {
                put_ext_header(o, 56, redis_bus_ext_id::forgotten_node);
                put_array(o, e._node);
                put64(o, e._ttl_seconds);
            } else if constexpr (std::is_same_v<T, redis_bus_ext_shard_id>) {
                put_ext_header(o, 48, redis_bus_ext_id::shard_id);
                put_array(o, e._shard);
            } else if constexpr (std::is_same_v<T, redis_bus_ext_internal_secret>) {
                put_ext_header(o, 48, redis_bus_ext_id::redis_internal_secret);
                put_array(o, e._secret);
            } else if constexpr (std::is_same_v<T, redis_bus_ext_client_ip>) {
                put_ext_text(o,
                             e._v6 ? redis_bus_ext_id::valkey_client_ipv6
                                   : redis_bus_ext_id::valkey_client_ipv4,
                             e._ip);
            } else if constexpr (std::is_same_v<T, redis_bus_ext_client_port>) {
                put_ext_header(o, 16,
                               e._tls ? redis_bus_ext_id::valkey_client_tls_port
                                      : redis_bus_ext_id::valkey_client_port);
                put16(o, e._port);
                o.append(6, '\0');
            } else {
                // Keep the body whole; pad it if a caller built it short.
                const auto length = (e._body.size() + 8U + 7U) / 8U * 8U;
                put_ext_header(o, static_cast<std::uint32_t>(length), e._type);
                o.append(e._body);
                o.append(length - 8U - e._body.size(), '\0');
            }
        },
        ext);
}

}  // namespace redis_bus_detail

/// The frame for `m`. Lengths, the gossip and extension counts are
/// computed; for a `PING`/`PONG`/`MEET` with extensions the `ext_data`
/// message flag is set, as the receiver needs. Without extensions the flag
/// is left as given: Redis and Valkey set it on every ping they send.
[[nodiscard]] inline auto redis_bus_encode(const redis_bus_message& m) -> std::string {
    using namespace redis_bus_detail;
    std::string o;
    const auto& h = m._header;
    const auto* ping = std::get_if<redis_bus_ping>(&m._payload);
    o.append(redis_bus_signature);
    put32(o, 0);  // length, patched below
    put16(o, h._version);
    if (m._light) {
        put16(o, 0);
        put16(o, static_cast<std::uint16_t>(m._type | redis_bus_light_bit));
        put16(o, 0);
    } else {
        put16(o, h._port);
        put16(o, m._type);
        put16(o, static_cast<std::uint16_t>(ping != nullptr ? ping->_gossip.size() : 0));
        put64(o, h._current_epoch);
        put64(o, h._config_epoch);
        put64(o, h._offset);
        put_array(o, h._sender);
        o.append(reinterpret_cast<const char*>(h._slots.data()), h._slots.size());
        put_array(o, h._replica_of);
        put_text(o, h._ip, redis_bus_ip_size);
        put16(o, static_cast<std::uint16_t>(ping != nullptr ? ping->_extensions.size() : 0));
        o.append(30, '\0');
        put16(o, h._secondary_port);
        put16(o, h._bus_port);
        put16(o, h._flags);
        o.push_back(static_cast<char>(h._state));
        auto mflags = h._message_flags;
        if (ping != nullptr && !ping->_extensions.empty()) {
            mflags[0] |= redis_bus_message_flag::ext_data;
        }
        for (auto f : mflags) {
            o.push_back(static_cast<char>(f));
        }
    }
    std::visit(
        [&](const auto& p) {
            using T = std::decay_t<decltype(p)>;
            if constexpr (std::is_same_v<T, redis_bus_ping>) {
                for (const auto& g : p._gossip) {
                    put_array(o, g._node);
                    put32(o, g._ping_sent);
                    put32(o, g._pong_received);
                    put_text(o, g._ip, redis_bus_ip_size);
                    put16(o, g._port);
                    put16(o, g._bus_port);
                    put16(o, g._flags);
                    put16(o, g._secondary_port);
                    put16(o, 0);
                }
                for (const auto& e : p._extensions) {
                    put_extension(o, e);
                }
            } else if constexpr (std::is_same_v<T, redis_bus_fail>) {
                put_array(o, p._node);
            } else if constexpr (std::is_same_v<T, redis_bus_publish>) {
                put32(o, static_cast<std::uint32_t>(p._channel.size()));
                put32(o, static_cast<std::uint32_t>(p._message.size()));
                o.append(p._channel);
                o.append(p._message);
            } else if constexpr (std::is_same_v<T, redis_bus_update>) {
                put64(o, p._config_epoch);
                put_array(o, p._node);
                o.append(reinterpret_cast<const char*>(p._slots.data()), p._slots.size());
            } else if constexpr (std::is_same_v<T, redis_bus_module>) {
                put64(o, p._module_id);
                put32(o, static_cast<std::uint32_t>(p._payload.size()));
                o.push_back(static_cast<char>(p._type));
                o.append(p._payload);
            } else if constexpr (std::is_same_v<T, redis_bus_unknown>) {
                o.append(p._data);
            }
        },
        m._payload);
    const auto total = static_cast<std::uint32_t>(o.size());
    for (int i = 0; i < 4; ++i) {
        o[4 + static_cast<std::size_t>(i)] = static_cast<char>((total >> (24U - 8U * i)) & 0xFFU);
    }
    return o;
}

/// Splits a byte stream from one peer into frames.
class redis_bus_reader {
public:
    explicit redis_bus_reader(redis_bus_dialect dialect = {},
                              std::uint32_t max_frame = redis_bus_default_max_frame)
        : _dialect(dialect), _max_frame(max_frame) {}

    void set_dialect(const redis_bus_dialect& d) { _dialect = d; }

    /// Append bytes read from the link.
    void feed(std::string_view bytes) { _buffer.append(bytes); }

    /// The next whole message, nothing while one is incomplete, or an error
    /// (after which the link should be closed, as a Redis node does).
    [[nodiscard]] auto next() -> redis_bus_result<std::optional<redis_bus_message>> {
        auto length = redis_bus_frame_length(_buffer, _max_frame);
        if (!length) {
            return length.error();
        }
        if (!*length || _buffer.size() < **length) {
            return std::nullopt;
        }
        auto m =
            redis_bus_decode(std::string_view(_buffer).substr(0, **length), _dialect, _max_frame);
        _buffer.erase(0, **length);
        if (!m) {
            return m.error();
        }
        return std::optional<redis_bus_message>(std::move(*m));
    }

    [[nodiscard]] auto buffered() const -> std::size_t { return _buffer.size(); }

private:
    redis_bus_dialect _dialect;
    std::uint32_t _max_frame;
    std::string _buffer;
};

}  // namespace kythira
