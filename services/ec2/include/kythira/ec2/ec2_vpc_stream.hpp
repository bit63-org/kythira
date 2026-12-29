// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_vpc_stream.hpp
/// @brief VPC streams in the network group (`.kiro/specs/ec2-controller-scale/`
///        task 2, Requirements 1.1, 1.3, 1.5 and 1.6, design "VPC streams in
///        the network group").
///
/// Where the per-VPC frames (`ec2_network_frames.hpp`) are a full copy of
/// a VPC for each member server, each signed on its own, a stream is one
/// signed snapshot and then signed deltas that every member shares
/// (antikythera `fleet-scale-networking` Requirement 4, `VpcStream`).
///
/// `vpc_stream_group` is the network group's state machine with streams
/// added: it applies network commands unchanged (their bytes and results
/// are the network group's own, so callers do not change) and stream
/// commands, which start with `k_stream_command_tag`, a byte no network
/// command starts with (they start with their format version). Per VPC in stream mode it keeps:
///
/// - the records the stream has carried up to its sequence (`_cut`), which
///   are the VPC's state as of the last delta;
/// - the deltas since the newest snapshot, each with its signature once
///   the leader commits one;
/// - the newest snapshot: its records, its parts' signatures;
/// - each member's reported sequence, for "live everywhere" waits.
///
/// Cutting is a commit (`cut_stream_command`): every replica diffs the
/// VPC's committed state against `_cut` and gets the same delta, so the
/// log carries a few bytes per cut and the delta is committed once,
/// whatever the number of servers. A cut names the sequence it expects,
/// so a deposed leader's late cut changes nothing. The diff lists puts in
/// dependency order (settings, tables, subnets, NICs, addresses, routes)
/// and then removes in the reverse order, so a subnet precedes the first
/// NIC in it and a NIC its addresses (Requirement 1.3); antikythera's
/// applier checks a delta's references when the whole delta is applied.
/// A diff that would not fit one delta (more than `_max_records`, or past
/// the frame size) is not split, since a prefix of it need not be a valid
/// state: the stream skips a sequence instead and asks for a snapshot,
/// which every member then takes.
///
/// Signatures are the leader's (`ec2_vpc_stream_frames.hpp`): it builds a
/// delta's frame from the committed records, signs it once through the
/// signer (the key stays in KMS or the HSM, Requirement 1.6) and commits
/// the signature. Ed25519 is deterministic, so a new leader signing the
/// same delta again commits the same bytes; the first signature stays.
///
/// What a stream carries from the network group (record types of the
/// `fleet-scale-networking` design table): settings (4), subnets (5),
/// tables (6), routes (7), and attached interfaces with their addresses
/// (1-3), as the per-VPC frames carry them. A route to an interface that
/// is not attached is left out: antikythera's stream has no blackhole
/// route, and a route naming a NIC the stream lacks would refuse the
/// whole delta. Gateways, security groups and the rest join with their
/// own groups (vpc-internet-gateways, vpc-security-groups).
///
/// Mode (Requirement 1.5): a VPC is in frames mode until a
/// `set_stream_mode_command` turns streams on, and can go back. Turning
/// it on starts at the next sequence with a snapshot of the current state
/// (a stream that ran before keeps counting, so members see a newer
/// snapshot, never an older sequence); turning it off drops the deltas
/// and snapshot and keeps the sequence. The publisher sends frames for a
/// VPC only while it is in frames mode.
///
/// Memory: a stream holds its VPC's records twice (the cut and the newest
/// snapshot) next to the network state, a few tens of bytes per NIC and
/// address. A cut diffs the whole VPC: O(records), done at most once per
/// window per VPC.
///
/// Not under `KYTHIRA_EC2_FLEET`: the record bodies are plain bytes. The
/// frames (`ec2_vpc_stream_frames.hpp`) need antikythera's codecs.

#include <kythira/ec2/ec2_codec.hpp>
#include <kythira/ec2/ec2_network_group.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <utility>
#include <variant>
#include <vector>

namespace kythira::ec2 {

// ---- records ------------------------------------------------------------------

/// The record types a network group's stream carries (antikythera
/// `StreamRecordType`; values are wire values).
enum class stream_type : std::uint8_t {
    nic_binding = 1,
    ipv4_address = 2,
    ipv6_address = 3,
    vpc_settings = 4,
    subnet = 5,
    route_table = 6,
    route = 7,
};

enum class stream_op : std::uint8_t {
    put = 1,
    remove = 2,
};

struct stream_record {
    stream_type _type = stream_type::nic_binding;
    stream_op _op = stream_op::put;
    std::vector<std::byte> _body{};  ///< the put body, or the key for a remove
    friend auto operator==(const stream_record&, const stream_record&) -> bool = default;
};

/// Bytes of a record's key: its body's leading bytes.
[[nodiscard]] constexpr auto stream_key_bytes(stream_type t) -> std::size_t {
    switch (t) {
        case stream_type::nic_binding:
        case stream_type::subnet:
            return 8;
        case stream_type::ipv4_address:
            return 4;
        case stream_type::ipv6_address:
            return 16;
        case stream_type::vpc_settings:
            return 0;
        case stream_type::route_table:
            return 2;
        case stream_type::route:
            return 20;
    }
    return 0;
}

/// The order snapshots sort by (antikythera `stream_sort_key`): integers
/// compared by value (big-endian here), addresses as bytes, a route by
/// table, family, prefix, then length.
[[nodiscard]] inline auto stream_sort_key(stream_type t, std::span<const std::byte> body)
    -> std::vector<std::byte> {
    std::vector<std::byte> k;
    const auto be = [&](std::size_t at, std::size_t n) {
        for (std::size_t i = n; i > 0; --i) {
            k.push_back(body[at + i - 1]);
        }
    };
    const auto raw = [&](std::size_t at, std::size_t n) {
        const auto s = body.subspan(at, n);
        k.insert(k.end(), s.begin(), s.end());
    };
    switch (t) {
        case stream_type::nic_binding:
        case stream_type::subnet:
            be(0, 8);
            break;
        case stream_type::ipv4_address:
            raw(0, 4);
            break;
        case stream_type::ipv6_address:
            raw(0, 16);
            break;
        case stream_type::vpc_settings:
            break;
        case stream_type::route_table:
            be(0, 2);
            break;
        case stream_type::route:
            be(0, 2);
            raw(2, 1);
            raw(4, 16);
            raw(3, 1);
            break;
    }
    return k;
}

/// A VPC's records by (type, sort key): what a snapshot at one sequence
/// holds, in the order its parts list them.
using stream_key = std::pair<std::uint8_t, std::vector<std::byte>>;
using stream_records = std::map<stream_key, std::vector<std::byte>>;

/// The DHCP settings a stream's settings record carries (the frames'
/// `network_frame_config`, here because the record is committed state).
struct stream_settings {
    std::uint64_t _gateway_mac = 0x02'4b'59'ff'ff'feULL;
    std::string _domain = "ec2.internal";
    std::uint32_t _lease_seconds = 3600;
    friend auto operator==(const stream_settings&, const stream_settings&) -> bool = default;
};

namespace stream_detail {

struct body {
    std::vector<std::byte> _b;
    auto le(std::uint64_t v, std::size_t n) -> body& {
        for (std::size_t i = 0; i < n; ++i) {
            _b.push_back(static_cast<std::byte>((v >> (8U * i)) & 0xFFU));
        }
        return *this;
    }
    auto u8(std::uint8_t v) -> body& { return le(v, 1); }
    auto zero(std::size_t n) -> body& {
        _b.insert(_b.end(), n, std::byte{0});
        return *this;
    }
    auto v4(std::uint32_t a) -> body& {
        for (int s = 24; s >= 0; s -= 8) {
            _b.push_back(static_cast<std::byte>((a >> static_cast<unsigned>(s)) & 0xFFU));
        }
        return *this;
    }
    auto v6(const ipv6_address& a) -> body& {
        for (const auto x : a) {
            _b.push_back(static_cast<std::byte>(x));
        }
        return *this;
    }
    auto mac(std::uint64_t m) -> body& {
        for (int s = 40; s >= 0; s -= 8) {
            _b.push_back(static_cast<std::byte>((m >> static_cast<unsigned>(s)) & 0xFFU));
        }
        return *this;
    }
    auto text(std::string_view s) -> body& {
        for (const char c : s) {
            _b.push_back(static_cast<std::byte>(c));
        }
        return *this;
    }
};

inline auto add(stream_records& out, stream_type t, std::vector<std::byte> b) -> void {
    auto key = stream_sort_key(t, b);
    out.insert_or_assign(stream_key{static_cast<std::uint8_t>(t), std::move(key)}, std::move(b));
}

/// Puts in this order, removes in the reverse: what a record names comes
/// before it.
inline constexpr std::array<stream_type, 7> k_dependency_order{
    stream_type::vpc_settings, stream_type::route_table,  stream_type::subnet,
    stream_type::nic_binding,  stream_type::ipv4_address, stream_type::ipv6_address,
    stream_type::route,
};

}  // namespace stream_detail

/// Every record of the VPC's committed state.
[[nodiscard]] inline auto vpc_stream_records(const network_state_machine& sm, const vpc_record& v,
                                             const stream_settings& cfg) -> stream_records {
    using stream_detail::add;
    using stream_detail::body;
    stream_records out;
    if (v._ipv4.empty()) {
        return out;
    }
    // Settings: the primary block first, then the secondaries ascending,
    // as VpcConfig orders them; DNS at the primary's base + 2.
    {
        std::vector<ipv4_cidr> blocks{v._ipv4.front()._cidr};
        std::vector<ipv4_cidr> rest;
        for (std::size_t i = 1; i < v._ipv4.size(); ++i) {
            rest.push_back(v._ipv4.at(i)._cidr);
        }
        std::ranges::sort(rest, {}, &ipv4_cidr::_prefix);
        blocks.insert(blocks.end(), rest.begin(), rest.end());
        body b;
        b.mac(cfg._gateway_mac)
            .u8(static_cast<std::uint8_t>(blocks.size()))
            .u8(v._ipv6 ? 1 : 0)
            .u8(1)
            .u8(0)
            .u8(static_cast<std::uint8_t>(cfg._domain.size()))
            .u8(0)
            .le(cfg._lease_seconds, 4)
            .zero(4);
        if (v._ipv6) {
            b.v6(v._ipv6->_prefix);
        } else {
            b.zero(16);
        }
        for (const auto& c : blocks) {
            b.v4(c._prefix).u8(c._length).zero(3);
        }
        b.v4(v._ipv4.front()._cidr._prefix + 2).text(cfg._domain);
        add(out, stream_type::vpc_settings, std::move(b._b));
    }
    std::set<std::uint64_t> attached;
    for (const auto id : v._interfaces) {
        const auto& i = sm.interfaces().at(id);
        if (i._attachment) {
            attached.insert(i._id);
        }
    }
    for (const auto tid : v._tables) {
        const auto& t = sm.tables().at(tid);
        add(out, stream_type::route_table, body{}.le(t._number, 2).u8(t._main ? 1 : 0).zero(5)._b);
        for (const auto& r : t._routes) {
            const bool local = r._target == route_target::local;
            if (!local && !attached.contains(r._interface_id)) {
                continue;  // a blackhole: the stream has no such route
            }
            add(out, stream_type::route,
                body{}
                    .le(t._number, 2)
                    .u8(r._family)
                    .u8(r._length)
                    .v6(r._prefix)
                    .u8(local ? 1 : 2)
                    .zero(3)
                    .le(local ? 0 : r._interface_id, 8)
                    ._b);
        }
    }
    for (const auto sid : v._subnets) {
        const auto& s = sm.subnets().at(sid);
        const auto* t = sm.table_of(s);
        body b;
        b.le(s._id, 8)
            .v4(s._cidr._prefix)
            .le(t == nullptr ? 0 : t->_number, 2)
            .u8(s._ipv6 ? 1 : 0)
            .u8(s._cidr._length);
        if (s._ipv6) {
            b.v6(s._ipv6->_prefix);
        } else {
            b.zero(16);
        }
        add(out, stream_type::subnet, std::move(b._b));
    }
    for (const auto id : attached) {
        const auto& i = sm.interfaces().at(id);
        add(out, stream_type::nic_binding,
            body{}
                .le(i._id, 8)
                .le(i._subnet_id, 8)
                .v6(i._attachment->_vtep)
                .mac(i._mac)
                .u8(i._source_dest_check ? 0 : 1)
                .u8(0)
                ._b);
        for (const auto a : i._ipv4) {
            add(out, stream_type::ipv4_address, body{}.v4(a).le(i._id, 8)._b);
        }
        for (const auto& a : i._ipv6) {
            add(out, stream_type::ipv6_address, body{}.v6(a).le(i._id, 8)._b);
        }
    }
    return out;
}

/// What turns `from` into `to`: puts in dependency order, then removes in
/// the reverse order.
[[nodiscard]] inline auto stream_diff(const stream_records& from, const stream_records& to)
    -> std::vector<stream_record> {
    std::vector<stream_record> out;
    for (const auto t : stream_detail::k_dependency_order) {
        const auto type = static_cast<std::uint8_t>(t);
        const auto lo = to.lower_bound(stream_key{type, {}});
        for (auto it = lo; it != to.end() && it->first.first == type; ++it) {
            const auto was = from.find(it->first);
            if (was == from.end() || was->second != it->second) {
                out.push_back({t, stream_op::put, it->second});
            }
        }
    }
    for (auto o = stream_detail::k_dependency_order.rbegin();
         o != stream_detail::k_dependency_order.rend(); ++o) {
        const auto type = static_cast<std::uint8_t>(*o);
        const auto lo = from.lower_bound(stream_key{type, {}});
        for (auto it = lo; it != from.end() && it->first.first == type; ++it) {
            if (!to.contains(it->first)) {
                const auto n = stream_key_bytes(*o);
                out.push_back(
                    {*o, stream_op::remove, {it->second.begin(), it->second.begin() + n}});
            }
        }
    }
    return out;
}

/// Applies a delta's records to a record set (the tests' and the
/// harness's model of a member).
inline auto apply_stream_records(stream_records& state, std::span<const stream_record> records)
    -> void {
    for (const auto& r : records) {
        const auto type = static_cast<std::uint8_t>(r._type);
        if (r._op == stream_op::put) {
            state.insert_or_assign(stream_key{type, stream_sort_key(r._type, r._body)}, r._body);
            continue;
        }
        // A remove carries the key bytes, which sort the same as the body's
        // first bytes (a route's key holds every field its sort key uses).
        state.erase(stream_key{type, stream_sort_key(r._type, r._body)});
    }
}

/// A record's encoded size in a frame (antikythera: type, op, len, body).
inline constexpr std::size_t k_stream_record_header = 4;
/// A frame's fixed bytes: the header and the signature.
inline constexpr std::size_t k_stream_frame_overhead = 0x48 + 64;
/// The largest frame antikythera accepts (`max_vpc_stream_size`).
inline constexpr std::size_t k_max_stream_frame = 491'624;
/// The largest snapshot part this group builds (the design's bulk-channel
/// budget), and the most parts a snapshot can have.
inline constexpr std::size_t k_stream_part_budget = 295'032;
inline constexpr std::size_t k_max_stream_parts = 4096;

[[nodiscard]] inline auto stream_frame_size(std::span<const stream_record> records) -> std::size_t {
    std::size_t n = k_stream_frame_overhead;
    for (const auto& r : records) {
        n += k_stream_record_header + r._body.size();
    }
    return n;
}

// ---- stream state ---------------------------------------------------------------

using stream_signature = std::array<std::byte, 64>;

struct stream_delta {
    std::uint64_t _from = 0;
    std::uint64_t _to = 0;
    std::vector<stream_record> _records{};
    std::uint16_t _key_id = 0;  ///< with the signature
    std::optional<stream_signature> _signature{};
    friend auto operator==(const stream_delta&, const stream_delta&) -> bool = default;
};

struct stream_snapshot {
    std::uint64_t _id = 0;  ///< non-zero; the index of the command that built it
    std::uint64_t _sequence = 0;
    stream_records _records{};
    /// The parts' first and one-past-last record positions.
    std::vector<std::pair<std::uint32_t, std::uint32_t>> _parts{};
    std::uint16_t _key_id = 0;
    std::vector<stream_signature> _signatures{};  ///< one per part once signed
    friend auto operator==(const stream_snapshot&, const stream_snapshot&) -> bool = default;
    [[nodiscard]] auto signed_() const -> bool { return !_signatures.empty(); }
};

struct vpc_stream {
    std::uint64_t _vpc_id = 0;
    std::uint32_t _vni = 0;
    std::uint32_t _incarnation = 1;
    bool _on = false;
    bool _lookup = false;
    stream_settings _settings{};
    std::uint64_t _sequence = 0;
    /// The VPC's versions at the last cut: a cut is due once they move.
    std::uint64_t _cut_config_version = 0;
    std::uint64_t _cut_map_version = 0;
    stream_records _cut{};
    std::deque<stream_delta> _deltas{};  ///< after the snapshot, ascending
    std::optional<stream_snapshot> _snapshot{};
    /// A snapshot at `_sequence` is wanted (turned on, a skipped
    /// sequence, or a member's `need_snapshot`).
    bool _need_snapshot = false;
    std::map<std::uint64_t, std::uint64_t> _applied{};  ///< member -> sequence
    friend auto operator==(const vpc_stream&, const vpc_stream&) -> bool = default;
};

// ---- commands -----------------------------------------------------------------

/// The first byte of every stream command; network commands start with
/// their format version, which stays far below it.
inline constexpr std::uint8_t k_stream_command_tag = 0xF5;
static_assert(k_network_command_version < k_stream_command_tag);

struct set_stream_mode_command {
    std::uint64_t _vpc_id = 0;
    bool _on = false;
    bool _lookup = false;
    stream_settings _settings{};
};
/// Cut the changes since the last delta, if the stream is at `_expect`.
struct cut_stream_command {
    std::uint64_t _vpc_id = 0;
    std::uint64_t _expect = 0;
    std::uint32_t _max_records = 4096;
};
/// The leader's signature over a delta's frame.
struct sign_stream_delta_command {
    std::uint64_t _vpc_id = 0;
    std::uint64_t _to = 0;
    std::uint16_t _key_id = 0;
    stream_signature _signature{};
};
/// Build a snapshot at the stream's sequence, if it is at `_expect`.
struct snapshot_stream_command {
    std::uint64_t _vpc_id = 0;
    std::uint64_t _expect = 0;
    std::uint32_t _part_budget = static_cast<std::uint32_t>(k_stream_part_budget);
};
struct sign_stream_snapshot_command {
    std::uint64_t _vpc_id = 0;
    std::uint64_t _snapshot_id = 0;
    std::uint16_t _key_id = 0;
    std::vector<stream_signature> _signatures{};
};
/// A member's `stream_status`: the sequence it applied, and whether it
/// needs a snapshot.
struct stream_applied_command {
    std::uint64_t _vpc_id = 0;
    std::uint64_t _server_id = 0;
    std::uint64_t _sequence = 0;
    bool _need_snapshot = false;
};

using stream_command =
    std::variant<set_stream_mode_command, cut_stream_command, sign_stream_delta_command,
                 snapshot_stream_command, sign_stream_snapshot_command, stream_applied_command>;

enum class stream_status : std::uint8_t {
    ok = 0,
    not_found = 1,  ///< no such VPC, or not in stream mode
    stale = 2,      ///< the stream is not at the sequence the command expected
    invalid = 3,
};

struct stream_result {
    stream_status _status = stream_status::ok;
    std::uint64_t _sequence = 0;
    /// cut_stream: a delta was committed; or the diff was too large and
    /// the stream skipped to `_sequence` for a snapshot.
    bool _cut = false;
    bool _skipped = false;
    std::uint64_t _snapshot_id = 0;
    std::vector<std::uint64_t> _servers{};  ///< the VPC's members
    friend auto operator==(const stream_result&, const stream_result&) -> bool = default;
};

namespace stream_codec {

inline auto put(codec::writer& w, const stream_settings& s) -> void {
    w.u64(s._gateway_mac).str(s._domain).u32(s._lease_seconds);
}
inline auto get_settings(codec::reader& r) -> stream_settings {
    stream_settings s;
    s._gateway_mac = r.u64();
    s._domain = r.str();
    s._lease_seconds = r.u32();
    return s;
}
inline auto put(codec::writer& w, const stream_signature& s) -> void {
    w.raw(s);
}
inline auto get_signature(codec::reader& r) -> stream_signature {
    stream_signature s{};
    const auto b = r.take(s.size());
    std::ranges::copy(b, s.begin());
    return s;
}
inline auto put(codec::writer& w, const stream_record& rec) -> void {
    w.u8(static_cast<std::uint8_t>(rec._type))
        .u8(static_cast<std::uint8_t>(rec._op))
        .bytes(rec._body);
}
inline auto get_record(codec::reader& r) -> stream_record {
    stream_record rec;
    rec._type = static_cast<stream_type>(r.u8());
    rec._op = static_cast<stream_op>(r.u8());
    rec._body = r.bytes();
    return rec;
}
inline auto put(codec::writer& w, const stream_records& m) -> void {
    w.u32(static_cast<std::uint32_t>(m.size()));
    for (const auto& [k, b] : m) {
        w.u8(k.first).bytes(b);
    }
}
inline auto get_records(codec::reader& r) -> stream_records {
    stream_records m;
    for (auto n = r.count(5); n > 0; --n) {
        const auto t = r.u8();
        auto b = r.bytes();
        auto key = stream_sort_key(static_cast<stream_type>(t), b);
        m.emplace(stream_key{t, std::move(key)}, std::move(b));
    }
    return m;
}

}  // namespace stream_codec

[[nodiscard]] inline auto encode_command(const stream_command& c) -> std::vector<std::byte> {
    using namespace stream_codec;
    codec::writer w;
    w.u8(k_stream_command_tag).u8(static_cast<std::uint8_t>(c.index()));
    std::visit(
        [&w](const auto& v) {
            using T = std::decay_t<decltype(v)>;
            if constexpr (std::is_same_v<T, set_stream_mode_command>) {
                w.u64(v._vpc_id).boolean(v._on).boolean(v._lookup);
                put(w, v._settings);
            } else if constexpr (std::is_same_v<T, cut_stream_command>) {
                w.u64(v._vpc_id).u64(v._expect).u32(v._max_records);
            } else if constexpr (std::is_same_v<T, sign_stream_delta_command>) {
                w.u64(v._vpc_id).u64(v._to).u16(v._key_id);
                put(w, v._signature);
            } else if constexpr (std::is_same_v<T, snapshot_stream_command>) {
                w.u64(v._vpc_id).u64(v._expect).u32(v._part_budget);
            } else if constexpr (std::is_same_v<T, sign_stream_snapshot_command>) {
                w.u64(v._vpc_id).u64(v._snapshot_id).u16(v._key_id);
                w.u32(static_cast<std::uint32_t>(v._signatures.size()));
                for (const auto& s : v._signatures) {
                    put(w, s);
                }
            } else {
                w.u64(v._vpc_id).u64(v._server_id).u64(v._sequence).boolean(v._need_snapshot);
            }
        },
        c);
    return w.take();
}

/// Throws `ec2_codec_error` on bytes that are not a stream command.
[[nodiscard]] inline auto decode_stream_command(std::span<const std::byte> bytes)
    -> stream_command {
    using namespace stream_codec;
    codec::reader r{bytes};
    if (r.u8() != k_stream_command_tag) {
        throw ec2_codec_error("not a stream command");
    }
    stream_command out;
    switch (r.u8()) {
        case 0: {
            set_stream_mode_command c;
            c._vpc_id = r.u64();
            c._on = r.boolean();
            c._lookup = r.boolean();
            c._settings = get_settings(r);
            out = c;
            break;
        }
        case 1: {
            cut_stream_command c;
            c._vpc_id = r.u64();
            c._expect = r.u64();
            c._max_records = r.u32();
            out = c;
            break;
        }
        case 2: {
            sign_stream_delta_command c;
            c._vpc_id = r.u64();
            c._to = r.u64();
            c._key_id = r.u16();
            c._signature = get_signature(r);
            out = c;
            break;
        }
        case 3: {
            snapshot_stream_command c;
            c._vpc_id = r.u64();
            c._expect = r.u64();
            c._part_budget = r.u32();
            out = c;
            break;
        }
        case 4: {
            sign_stream_snapshot_command c;
            c._vpc_id = r.u64();
            c._snapshot_id = r.u64();
            c._key_id = r.u16();
            for (auto n = r.count(64); n > 0; --n) {
                c._signatures.push_back(get_signature(r));
            }
            out = c;
            break;
        }
        case 5: {
            stream_applied_command c;
            c._vpc_id = r.u64();
            c._server_id = r.u64();
            c._sequence = r.u64();
            c._need_snapshot = r.boolean();
            out = c;
            break;
        }
        default:
            throw ec2_codec_error("unknown stream command");
    }
    r.expect_end("stream command");
    return out;
}

[[nodiscard]] inline auto encode_stream_result(const stream_result& s) -> std::vector<std::byte> {
    codec::writer w;
    w.u8(static_cast<std::uint8_t>(s._status))
        .u64(s._sequence)
        .boolean(s._cut)
        .boolean(s._skipped)
        .u64(s._snapshot_id);
    w.u32(static_cast<std::uint32_t>(s._servers.size()));
    for (const auto x : s._servers) {
        w.u64(x);
    }
    return w.take();
}

[[nodiscard]] inline auto decode_stream_result(std::span<const std::byte> bytes) -> stream_result {
    codec::reader r{bytes};
    stream_result s;
    s._status = r.enumeration<stream_status>(3);
    s._sequence = r.u64();
    s._cut = r.boolean();
    s._skipped = r.boolean();
    s._snapshot_id = r.u64();
    for (auto n = r.count(8); n > 0; --n) {
        s._servers.push_back(r.u64());
    }
    r.expect_end("stream result");
    return s;
}

// ---- the state machine ------------------------------------------------------------

/// The network group's state machine with VPC streams.
class vpc_stream_group {
public:
    auto apply(const std::vector<std::byte>& command, std::uint64_t index)
        -> std::vector<std::byte> {
        if (command.empty() ||
            std::to_integer<std::uint8_t>(command.front()) != k_stream_command_tag) {
            _last_applied = index;
            auto out = _net.apply(command, index);
            forget_deleted();
            return out;
        }
        _last_applied = index;
        stream_command c;
        try {
            c = decode_stream_command(command);
        } catch (const ec2_codec_error&) {
            return encode_stream_result({._status = stream_status::invalid});
        }
        return encode_stream_result(
            std::visit([&](const auto& v) { return apply_one(v, index); }, c));
    }

    [[nodiscard]] auto get_state() const -> std::vector<std::byte>;
    auto restore_from_snapshot(const std::vector<std::byte>& data, std::uint64_t index) -> void;

    [[nodiscard]] auto network() const -> const network_state_machine& { return _net; }
    [[nodiscard]] auto streams() const -> const std::map<std::uint64_t, vpc_stream>& {
        return _streams;
    }
    [[nodiscard]] auto find_stream(std::uint64_t vpc_id) const -> const vpc_stream* {
        const auto it = _streams.find(vpc_id);
        return it == _streams.end() ? nullptr : &it->second;
    }
    /// In stream mode: the publisher sends this VPC no per-VPC frames.
    [[nodiscard]] auto streaming(std::uint64_t vpc_id) const -> bool {
        const auto* s = find_stream(vpc_id);
        return s != nullptr && s->_on;
    }
    /// Committed changes the stream has not cut yet.
    [[nodiscard]] auto cut_due(const vpc_stream& s) const -> bool {
        const auto* v = _net.find_vpc(s._vpc_id);
        return s._on && v != nullptr &&
               (v->_config_version != s._cut_config_version ||
                v->_map_version != s._cut_map_version);
    }
    /// Every member of the VPC has applied `sequence` (Requirement 1.4).
    [[nodiscard]] auto live_everywhere(std::uint64_t vpc_id, std::uint64_t sequence) const -> bool {
        const auto* s = find_stream(vpc_id);
        const auto* v = _net.find_vpc(vpc_id);
        if (s == nullptr || v == nullptr) {
            return false;
        }
        for (const auto server : _net.members(*v)) {
            const auto it = s->_applied.find(server);
            if (it == s->_applied.end() || it->second < sequence) {
                return false;
            }
        }
        return true;
    }
    [[nodiscard]] auto last_applied_index() const -> std::uint64_t { return _last_applied; }

private:
    static constexpr std::uint8_t k_snapshot_version = 1;

    network_state_machine _net{};
    std::map<std::uint64_t, vpc_stream> _streams{};
    std::uint64_t _last_applied = 0;

    auto forget_deleted() -> void {
        std::erase_if(_streams,
                      [this](const auto& kv) { return _net.find_vpc(kv.first) == nullptr; });
    }

    auto members(std::uint64_t vpc_id) const -> std::vector<std::uint64_t> {
        const auto* v = _net.find_vpc(vpc_id);
        return v == nullptr ? std::vector<std::uint64_t>{} : _net.members(*v);
    }

    /// `_servers` costs a walk of the VPC's interfaces: only the commands
    /// whose caller writes references (mode, cut, snapshot) carry it.
    auto result(const vpc_stream& s, bool with_servers = false) const -> stream_result {
        stream_result r{._sequence = s._sequence};
        if (with_servers) {
            r._servers = members(s._vpc_id);
        }
        return r;
    }

    auto live(std::uint64_t vpc_id) -> vpc_stream* {
        const auto it = _streams.find(vpc_id);
        return it == _streams.end() || !it->second._on ? nullptr : &it->second;
    }

    /// Takes the state as it is now, at the next sequence, wanting a
    /// snapshot: the start of a stream, or a skip past a diff too big.
    auto restart(vpc_stream& s, const vpc_record& v) -> void {
        ++s._sequence;
        s._cut = vpc_stream_records(_net, v, s._settings);
        s._cut_config_version = v._config_version;
        s._cut_map_version = v._map_version;
        s._deltas.clear();
        s._snapshot.reset();
        s._need_snapshot = true;
    }

    auto apply_one(const set_stream_mode_command& c, std::uint64_t) -> stream_result {
        const auto* v = _net.find_vpc(c._vpc_id);
        if (v == nullptr) {
            return {._status = stream_status::not_found};
        }
        auto& s = _streams[c._vpc_id];
        s._vpc_id = v->_id;
        s._vni = v->_vni;
        s._incarnation = v->_incarnation;
        if (c._on == s._on && c._lookup == s._lookup && c._settings == s._settings) {
            return result(s, true);  // a retry
        }
        s._lookup = c._lookup;
        s._settings = c._settings;
        if (c._on) {
            s._on = true;
            restart(s, *v);
        } else {
            s._on = false;
            s._cut.clear();
            s._deltas.clear();
            s._snapshot.reset();
            s._need_snapshot = false;
            s._applied.clear();
        }
        return result(s, true);
    }

    auto apply_one(const cut_stream_command& c, std::uint64_t) -> stream_result {
        auto* s = live(c._vpc_id);
        if (s == nullptr) {
            return {._status = stream_status::not_found};
        }
        if (s->_sequence != c._expect) {
            auto r = result(*s);
            r._status = stream_status::stale;
            return r;
        }
        const auto& v = *_net.find_vpc(c._vpc_id);
        auto now = vpc_stream_records(_net, v, s->_settings);
        auto records = stream_diff(s->_cut, now);
        s->_cut_config_version = v._config_version;
        s->_cut_map_version = v._map_version;
        auto r = result(*s, true);
        // Reports from servers that left stop counting (pruned here, once
        // a window, rather than on every report).
        std::erase_if(s->_applied, [&r](const auto& kv) {
            return !std::ranges::binary_search(r._servers, kv.first);
        });
        if (records.empty()) {
            return r;
        }
        const auto limit = std::min<std::size_t>(
            c._max_records == 0 ? 4096 : c._max_records,
            (k_max_stream_frame - k_stream_frame_overhead) / k_stream_record_header);
        if (records.size() > limit || stream_frame_size(records) > k_max_stream_frame) {
            restart(*s, v);
            r._sequence = s->_sequence;
            r._skipped = true;
            return r;
        }
        ++s->_sequence;
        s->_cut = std::move(now);
        s->_deltas.push_back(
            {._from = s->_sequence, ._to = s->_sequence, ._records = std::move(records)});
        r._sequence = s->_sequence;
        r._cut = true;
        return r;
    }

    auto apply_one(const sign_stream_delta_command& c, std::uint64_t) -> stream_result {
        auto* s = live(c._vpc_id);
        if (s == nullptr) {
            return {._status = stream_status::not_found};
        }
        for (auto& d : s->_deltas) {
            if (d._to == c._to) {
                if (!d._signature && c._key_id != 0) {
                    d._key_id = c._key_id;
                    d._signature = c._signature;
                }
                return result(*s);
            }
        }
        auto r = result(*s);
        r._status = stream_status::stale;  // trimmed by a snapshot meanwhile
        return r;
    }

    auto apply_one(const snapshot_stream_command& c, std::uint64_t index) -> stream_result {
        auto* s = live(c._vpc_id);
        if (s == nullptr) {
            return {._status = stream_status::not_found};
        }
        if (s->_sequence != c._expect) {
            auto r = result(*s);
            r._status = stream_status::stale;
            return r;
        }
        if (s->_snapshot && s->_snapshot->_sequence == s->_sequence) {
            auto r = result(*s);  // already built at this sequence
            r._snapshot_id = s->_snapshot->_id;
            return r;
        }
        const std::size_t budget = std::clamp<std::size_t>(
            c._part_budget, k_stream_frame_overhead + 4096, k_max_stream_frame);
        stream_snapshot snap{._id = index, ._sequence = s->_sequence, ._records = s->_cut};
        std::uint32_t first = 0;
        std::uint32_t at = 0;
        std::size_t size = k_stream_frame_overhead;
        for (const auto& [k, b] : snap._records) {
            const auto add = k_stream_record_header + b.size();
            if (size + add > budget && at > first) {
                snap._parts.emplace_back(first, at);
                first = at;
                size = k_stream_frame_overhead;
            }
            size += add;
            ++at;
        }
        snap._parts.emplace_back(first, at);
        if (snap._parts.size() > k_max_stream_parts) {
            auto r = result(*s);
            r._status = stream_status::invalid;  // past a million NICs
            return r;
        }
        s->_snapshot = std::move(snap);
        s->_need_snapshot = false;
        // Deltas at or before the snapshot are covered by it.
        while (!s->_deltas.empty() && s->_deltas.front()._to <= s->_sequence) {
            s->_deltas.pop_front();
        }
        auto r = result(*s, true);
        r._snapshot_id = index;
        return r;
    }

    auto apply_one(const sign_stream_snapshot_command& c, std::uint64_t) -> stream_result {
        auto* s = live(c._vpc_id);
        if (s == nullptr) {
            return {._status = stream_status::not_found};
        }
        auto r = result(*s);
        if (!s->_snapshot || s->_snapshot->_id != c._snapshot_id) {
            r._status = stream_status::stale;
            return r;
        }
        if (c._signatures.size() != s->_snapshot->_parts.size() || c._key_id == 0) {
            r._status = stream_status::invalid;
            return r;
        }
        if (!s->_snapshot->signed_()) {
            s->_snapshot->_key_id = c._key_id;
            s->_snapshot->_signatures = c._signatures;
        }
        r._snapshot_id = c._snapshot_id;
        return r;
    }

    auto apply_one(const stream_applied_command& c, std::uint64_t) -> stream_result {
        auto* s = live(c._vpc_id);
        if (s == nullptr) {
            return {._status = stream_status::not_found};
        }
        // O(1) in the VPC's size: a report from a server that is not (or no
        // longer) a member is pruned at the next cut, and never counts
        // towards live_everywhere, which walks the members.
        if (c._server_id == 0) {
            return {._status = stream_status::invalid};
        }
        auto& applied = s->_applied[c._server_id];
        applied = std::max(applied, std::min(c._sequence, s->_sequence));
        if (c._need_snapshot) {
            s->_need_snapshot = true;
        }
        return result(*s);
    }
};

inline auto vpc_stream_group::get_state() const -> std::vector<std::byte> {
    using namespace stream_codec;
    codec::writer w;
    w.u8(k_snapshot_version);
    w.bytes(_net.get_state());
    w.u32(static_cast<std::uint32_t>(_streams.size()));
    for (const auto& [_, s] : _streams) {
        w.u64(s._vpc_id).u32(s._vni).u32(s._incarnation).boolean(s._on).boolean(s._lookup);
        put(w, s._settings);
        w.u64(s._sequence).u64(s._cut_config_version).u64(s._cut_map_version);
        put(w, s._cut);
        w.u32(static_cast<std::uint32_t>(s._deltas.size()));
        for (const auto& d : s._deltas) {
            w.u64(d._from).u64(d._to);
            w.u32(static_cast<std::uint32_t>(d._records.size()));
            for (const auto& rec : d._records) {
                put(w, rec);
            }
            w.u16(d._key_id).boolean(d._signature.has_value());
            if (d._signature) {
                put(w, *d._signature);
            }
        }
        w.boolean(s._snapshot.has_value());
        if (s._snapshot) {
            const auto& p = *s._snapshot;
            w.u64(p._id).u64(p._sequence);
            put(w, p._records);
            w.u32(static_cast<std::uint32_t>(p._parts.size()));
            for (const auto& [a, b] : p._parts) {
                w.u32(a).u32(b);
            }
            w.u16(p._key_id).u32(static_cast<std::uint32_t>(p._signatures.size()));
            for (const auto& sig : p._signatures) {
                put(w, sig);
            }
        }
        w.boolean(s._need_snapshot);
        w.u32(static_cast<std::uint32_t>(s._applied.size()));
        for (const auto& [server, seq] : s._applied) {
            w.u64(server).u64(seq);
        }
    }
    return w.take();
}

inline auto vpc_stream_group::restore_from_snapshot(const std::vector<std::byte>& data,
                                                    std::uint64_t index) -> void {
    using namespace stream_codec;
    codec::reader r{data};
    if (r.u8() != k_snapshot_version) {
        throw ec2_codec_error("unknown stream group snapshot version");
    }
    network_state_machine net;
    const auto inner = r.bytes();
    net.restore_from_snapshot(inner, index);
    std::map<std::uint64_t, vpc_stream> streams;
    for (auto n = r.count(30); n > 0; --n) {
        vpc_stream s;
        s._vpc_id = r.u64();
        s._vni = r.u32();
        s._incarnation = r.u32();
        s._on = r.boolean();
        s._lookup = r.boolean();
        s._settings = get_settings(r);
        s._sequence = r.u64();
        s._cut_config_version = r.u64();
        s._cut_map_version = r.u64();
        s._cut = get_records(r);
        for (auto m = r.count(19); m > 0; --m) {
            stream_delta d;
            d._from = r.u64();
            d._to = r.u64();
            for (auto k = r.count(6); k > 0; --k) {
                d._records.push_back(get_record(r));
            }
            d._key_id = r.u16();
            if (r.boolean()) {
                d._signature = get_signature(r);
            }
            s._deltas.push_back(std::move(d));
        }
        if (r.boolean()) {
            stream_snapshot p;
            p._id = r.u64();
            p._sequence = r.u64();
            p._records = get_records(r);
            for (auto m = r.count(8); m > 0; --m) {
                const auto a = r.u32();
                p._parts.emplace_back(a, r.u32());
            }
            p._key_id = r.u16();
            for (auto m = r.count(64); m > 0; --m) {
                p._signatures.push_back(get_signature(r));
            }
            s._snapshot = std::move(p);
        }
        s._need_snapshot = r.boolean();
        for (auto m = r.count(16); m > 0; --m) {
            const auto server = r.u64();
            s._applied[server] = r.u64();
        }
        streams.emplace(s._vpc_id, std::move(s));
    }
    r.expect_end("stream group snapshot");
    _net = std::move(net);
    _streams = std::move(streams);
    _last_applied = index;
}

}  // namespace kythira::ec2
