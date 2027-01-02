// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0
#pragma once

/// @file persistent_kv_state_machine.hpp
/// @brief The Redis gateway's command set on a `kv_engine`
///        (.kiro/specs/persistent-state-machine/ task 2, Requirements 2.1-2.4
///        and 9.1; typed values from .kiro/specs/redis-general-data-types/
///        task 10, Requirement 13.2).
///
/// `redis_kv_state_machine` keeps a shard in a `std::map` and moves it as one
/// buffer on every snapshot, restart and split. This class applies the same
/// commands (`redis_kv_commands.hpp`) to a range of the node's engine instead,
/// with the same results, so the gateway can run on either one.
///
/// Layout, for a host namespace `ns` and a shard range `[start, end)`:
///
/// - `data` column family, a string: `ns + K` → `u64 BE expire_at_ms` then
///   the value.
/// - `data` column family, a collection (hash, set or list; after the
///   group's format gate, redis-general-data-types Component 6): a header
///   row `ns + K + "\x00\x00"` → `u64 expire_at_ms, u8 type, u64 count,
///   u64 bytes, u64 head`, then one row per element:
///   - hash: `ns + K + "\x00\x01" + field` → the value;
///   - set: `ns + K + "\x00\x01" + member` → empty;
///   - list: `ns + K + "\x00\x02" + u64 BE seq` → the element, with seqs
///     `head .. head + count - 1` in list order. A new list starts at
///     2^63, so pushing at either end has room for 2^63 elements.
///
///   An element write rewrites only that element's row and the header
///   (Requirement 13.2), and a key's rows sort together between the key
///   and the next user key, so the engine's range operations (checkpoint,
///   ingest, drop, split, merge) carry a collection whole.
/// - `meta` column family: one record at `ns + start`, the first key of the
///   group's own range, holding the applied index, the counters
///   (`approximate_size_bytes`, key count, expiring count) and, once the
///   group has passed a format gate, its format level and applied command
///   time.
///
/// **Key escaping.** For the composite keys above to be unambiguous, `K` is
/// the user key with every `0x00` byte written as `0x00 0xFF` once the group
/// has passed its format gate. Then `0x00` followed by anything but `0xFF`
/// ends the key, and the escaping keeps byte order, so a key's rows still
/// sort before the next user key's. Before the gate `K` is the raw key, as
/// it always was, so a binary that predates typed values reads the same
/// rows; the gate rewrites the group's few keys that contain `0x00` into the
/// escaped form in its own batch. A shard bound has to mean the same engine
/// key either way, so this store never splits at a key containing `0x00`
/// (`can_split_at`), and a group whose bounds contain one (from a split made
/// by an older build) refuses the gate: its typed commands keep answering
/// the format-gate error until it is merged away.
///
/// Keeping the meta record inside the group's range (in its own column
/// family, so it never collides with data) means the engine's range
/// operations treat it as part of the group: a checkpoint carries the
/// leader's applied index and counters, an ingest replaces them, a drop
/// removes them, and no other group's range can contain them, since ranges
/// on one engine are disjoint. A split writes a record at each child's start;
/// a merge erases the source's record in the batch that widens the target.
/// The design sketched `<ns>/group/<id>/applied_index` instead, which needs a
/// group id this concept's `open(engine, range)` does not carry and would sit
/// inside whichever group's range happens to cover that string.
///
/// A meta record with a format level is 48 bytes instead of 32. A build
/// without typed values refuses one ("meta record has the wrong size") and
/// stops, which is the loud failure Requirement 14.4 asks for: such a build
/// cannot read the escaped keys or the collection rows behind it.
///
/// Every `apply` writes its effects and the new meta record in one batch
/// (Requirement 2.1) without syncing (2.4): the Raft log is durable, so a
/// batch lost in a power cut is replayed, and `durable_applied_index()` maps
/// the engine's durable sequence back to the highest applied index it covers
/// so the node never compacts past it (Requirement 3.1).
///
/// `apply` stays a pure function of the log, as in the in-memory machine:
/// expiry is a deadline stamped by the leader and removed by a `sweep` entry,
/// never by `apply` reading a clock. Format-0x03 `exec` records run through
/// the same appliers as the in-memory machine (`redis_*_exec.hpp`), on an
/// adaptor that decodes each key it touches and writes back only what
/// changed.
///
/// The decoded collections the appliers last wrote are kept in a bounded
/// cache, so a run of writes to one large collection decodes it once rather
/// than on every command. Like every other member it is only touched under
/// the node's lock (`raft::node::with_state_machine` and apply), which
/// serialises reads against writes.

#include <raft/memory_kv_engine.hpp>
#include <raft/persistent_state_machine.hpp>
#include <kythira/redis/redis_apply_tap.hpp>
#include <kythira/redis/redis_format_level.hpp>
#include <kythira/redis/redis_kv_commands.hpp>
#include <kythira/redis/redis_kv_state_machine.hpp>
#include <kythira/redis/redis_reply.hpp>
#include <kythira/redis/redis_exec_appliers.hpp>
#include <kythira/redis/redis_range_delete.hpp>
#include <kythira/redis/redis_typed_read.hpp>
#include <kythira/redis/redis_value.hpp>
#include <raft/types.hpp>

#include <algorithm>
#include <bit>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <deque>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace kythira {

namespace persistent_kv_detail {

inline auto put_u64(std::string& out, std::uint64_t v) -> void {
    for (int shift = 56; shift >= 0; shift -= 8) {
        out.push_back(static_cast<char>((v >> shift) & 0xFFU));
    }
}

inline auto get_u64(std::string_view in, std::size_t at) -> std::uint64_t {
    std::uint64_t v = 0;
    for (std::size_t i = 0; i < 8; ++i) {
        v = (v << 8U) | static_cast<unsigned char>(in[at + i]);
    }
    return v;
}

inline auto put_u32(std::string& out, std::uint32_t v) -> void {
    for (int shift = 24; shift >= 0; shift -= 8) {
        out.push_back(static_cast<char>((v >> shift) & 0xFFU));
    }
}

inline auto get_u32(std::string_view in, std::size_t at) -> std::uint32_t {
    std::uint32_t v = 0;
    for (std::size_t i = 0; i < 4; ++i) {
        v = (v << 8U) | static_cast<unsigned char>(in[at + i]);
    }
    return v;
}

/// The smallest string greater than every string starting with `prefix`, or
/// nullopt when there is none (empty, or all 0xFF bytes).
inline auto prefix_successor(std::string prefix) -> std::optional<std::string> {
    while (!prefix.empty()) {
        auto& last = prefix.back();
        if (static_cast<unsigned char>(last) != 0xFFU) {
            last = static_cast<char>(static_cast<unsigned char>(last) + 1U);
            return prefix;
        }
        prefix.pop_back();
    }
    return std::nullopt;
}

/// A stored data value: the deadline, then the bytes.
inline auto encode_value(std::uint64_t expire_at_ms, const std::vector<std::byte>& value)
    -> std::string {
    std::string out;
    out.reserve(8 + value.size());
    put_u64(out, expire_at_ms);
    out.append(reinterpret_cast<const char*>(value.data()), value.size());
    return out;
}

inline auto value_expiry(std::string_view stored) -> std::uint64_t {
    if (stored.size() < 8) {
        throw persistent_storage_error("persistent_kv_state_machine: truncated value record");
    }
    return get_u64(stored, 0);
}

inline auto value_size(std::string_view stored) -> std::size_t {
    return stored.size() - 8;
}

inline auto decode_value(std::string_view stored) -> std::shared_ptr<const redis_kv_value_entry> {
    auto entry = std::make_shared<redis_kv_value_entry>();
    entry->_expire_at_ms = value_expiry(stored);
    const auto body = stored.substr(8);
    entry->_value.resize(body.size());
    std::memcpy(entry->_value.data(), body.data(), body.size());
    return entry;
}

// ---- typed-value rows (redis-general-data-types task 10) -------------------

/// The suffixes after an escaped key: its header row, its hash or set
/// element rows (a stream's entries too, keyed by ID), its list element
/// rows (a stream's metadata row is the bare list suffix). The end of the
/// element rows is `"\x00\x03"`.
inline constexpr std::string_view k_header_suffix{"\x00\x00", 2};
inline constexpr std::string_view k_member_suffix{"\x00\x01", 2};
inline constexpr std::string_view k_list_suffix{"\x00\x02", 2};
inline constexpr std::string_view k_elements_end{"\x00\x03", 2};

/// The seq of a new list's first element: the middle of the u64 range, so
/// either end can grow.
inline constexpr std::uint64_t k_list_origin = std::uint64_t{1} << 63U;

/// `key` with each `0x00` written as `0x00 0xFF`: order-preserving, and no
/// escaped key contains `0x00` followed by anything else.
inline auto escape_key(std::string_view key) -> std::string {
    std::string out;
    out.reserve(key.size());
    for (const char c : key) {
        out.push_back(c);
        if (c == '\0') {
            out.push_back('\xFF');
        }
    }
    return out;
}

[[nodiscard]] inline auto has_nul(std::string_view s) noexcept -> bool {
    return s.find('\0') != std::string_view::npos;
}

enum class row_kind : std::uint8_t {
    string,
    header,
    element
};

struct parsed_row {
    row_kind kind = row_kind::string;
    /// The user key, unescaped.
    std::string key;
};

/// What a data row is, from its key without the namespace. `escaped` is
/// whether the group has passed its gate; before it every row is a string.
inline auto parse_row(std::string_view row, bool escaped) -> parsed_row {
    if (!escaped) {
        return {row_kind::string, std::string(row)};
    }
    parsed_row out;
    out.key.reserve(row.size());
    for (std::size_t i = 0; i < row.size(); ++i) {
        if (row[i] != '\0') {
            out.key.push_back(row[i]);
            continue;
        }
        if (i + 1 >= row.size()) {
            throw persistent_storage_error("persistent_kv_state_machine: malformed row key");
        }
        const auto next = static_cast<unsigned char>(row[i + 1]);
        if (next == 0xFFU) {
            out.key.push_back('\0');
            ++i;
            continue;
        }
        out.kind = next == 0 ? row_kind::header : row_kind::element;
        return out;
    }
    return out;
}

/// A collection's header row.
struct collection_header {
    std::uint64_t expire_at_ms = 0;
    redis_value_type type = redis_value_type::hash;
    std::uint64_t count = 0;
    std::uint64_t bytes = 0;
    /// A list's first seq; 0 for a hash or set.
    std::uint64_t head = 0;

    static constexpr std::size_t k_encoded_size = 33;

    [[nodiscard]] auto encode() const -> std::string {
        std::string out;
        out.reserve(k_encoded_size);
        put_u64(out, expire_at_ms);
        out.push_back(static_cast<char>(type));
        put_u64(out, count);
        put_u64(out, bytes);
        put_u64(out, head);
        return out;
    }

    [[nodiscard]] static auto decode(std::string_view in) -> collection_header {
        if (in.size() != k_encoded_size) {
            throw persistent_storage_error(
                "persistent_kv_state_machine: collection header has the wrong size");
        }
        const auto type = static_cast<std::uint8_t>(in[8]);
        if (type < static_cast<std::uint8_t>(redis_value_type::hash) ||
            type > static_cast<std::uint8_t>(redis_value_type::cuckoo)) {
            throw persistent_storage_error(
                "persistent_kv_state_machine: collection header names an unknown type " +
                std::to_string(type));
        }
        return {get_u64(in, 0), static_cast<redis_value_type>(type), get_u64(in, 9),
                get_u64(in, 17), get_u64(in, 25)};
    }
};

/// A stream entry's row key after the member suffix: its ID as two
/// big-endian u64s, so rows sort in ID order.
inline auto stream_row(redis_stream_id id) -> std::string {
    std::string out;
    out.reserve(16);
    put_u64(out, id._ms);
    put_u64(out, id._seq);
    return out;
}

/// A stream entry's row value: its ordinal, the string count, and each
/// string as `u32 BE len, bytes`.
inline auto stream_row_value(const redis_stream_entry& e) -> std::string {
    std::string out;
    put_u64(out, e._ordinal);
    put_u32(out, static_cast<std::uint32_t>(e._fields.size()));
    for (const auto& f : e._fields) {
        put_u32(out, static_cast<std::uint32_t>(f.size()));
        out += f;
    }
    return out;
}

/// `write_redis_stream_groups`' sink and `read_redis_stream_groups`'
/// source over row bytes; the source throws past the end.
struct stream_groups_out {
    std::string& _out;
    auto u32(std::uint32_t v) -> void { put_u32(_out, v); }
    auto u64(std::uint64_t v) -> void { put_u64(_out, v); }
    auto bytes(std::string_view v) -> void { _out += v; }
};

struct stream_groups_in {
    std::string_view _in;
    std::size_t _at = 0;
    auto need(std::size_t n) -> void {
        if (_in.size() - _at < n) {
            throw persistent_storage_error("persistent_kv_state_machine: malformed stream row");
        }
    }
    auto u32() -> std::uint32_t {
        need(4);
        _at += 4;
        return get_u32(_in, _at - 4);
    }
    auto u64() -> std::uint64_t {
        need(8);
        _at += 8;
        return get_u64(_in, _at - 8);
    }
    auto string(std::size_t n) -> std::string {
        need(n);
        _at += n;
        return std::string(_in.substr(_at - n, n));
    }
};

/// A stream's metadata row value (redis_kv_detail::put_stream_meta's
/// layout), then its consumer groups (write_redis_stream_groups' layout)
/// when it has any: a stream without groups keeps the 64-byte row it had
/// before task 40.
inline auto stream_meta_value(const redis_stream& s) -> std::string {
    const auto& m = s.meta();
    std::string out;
    for (const auto v :
         {m._last_id._ms, m._last_id._seq, m._entries_added, m._max_deleted_id._ms,
          m._max_deleted_id._seq, m._first_id._ms, m._first_id._seq, m._next_ordinal}) {
        put_u64(out, v);
    }
    if (!s.groups().empty()) {
        stream_groups_out sink{out};
        write_redis_stream_groups(s, sink);
    }
    return out;
}

inline auto list_seq(std::uint64_t seq) -> std::string {
    std::string out;
    out.reserve(8);
    put_u64(out, seq);
    return out;
}

/// Builds one collection from its header and element rows, in row order.
class collection_builder {
public:
    explicit collection_builder(collection_header h) : _h(h) {}

    /// `suffix` is the element row's key after the escaped key.
    auto add(std::string_view suffix, std::string_view value) -> void {
        if (suffix.size() < 2) {
            throw persistent_storage_error("persistent_kv_state_machine: malformed element row");
        }
        const auto tail = suffix.substr(2);
        switch (_h.type) {
            case redis_value_type::hash:
                // A field's deadline row (task 42) follows every field row.
                if (suffix.substr(0, 2) == k_list_suffix) {
                    if (value.size() != 8) {
                        throw persistent_storage_error(
                            "persistent_kv_state_machine: malformed hash deadline row");
                    }
                    _deadlines.emplace_hint(_deadlines.end(), std::string(tail), get_u64(value, 0));
                    break;
                }
                _pairs.emplace_back(std::string(tail), std::string(value));
                break;
            case redis_value_type::set:
                _members.emplace_back(tail);
                break;
            case redis_value_type::list:
                _members.emplace_back(value);
                break;
            case redis_value_type::stream:
                add_stream(suffix, value);
                break;
            case redis_value_type::json:
                // One row, the document's binary form (task 49).
                if (suffix != k_member_suffix || _json) {
                    throw persistent_storage_error(
                        "persistent_kv_state_machine: malformed JSON row");
                }
                _json = redis_json::decode(value);
                if (!_json) {
                    throw persistent_storage_error(
                        "persistent_kv_state_machine: a malformed JSON document");
                }
                break;
            case redis_value_type::bloom: {
                // One row, the chain's binary form (task 50).
                if (suffix != k_member_suffix || _bloom) {
                    throw persistent_storage_error(
                        "persistent_kv_state_machine: malformed Bloom filter row");
                }
                auto c = redis_bloom::chain::decode(value);
                if (!c) {
                    throw persistent_storage_error(
                        "persistent_kv_state_machine: a malformed Bloom filter");
                }
                _bloom = std::make_shared<const redis_bloom::chain>(std::move(*c));
                break;
            }
            case redis_value_type::cuckoo: {
                // One row, the filter's binary form (task 50).
                if (suffix != k_member_suffix || _cuckoo) {
                    throw persistent_storage_error(
                        "persistent_kv_state_machine: malformed cuckoo filter row");
                }
                auto f = redis_cuckoo::filter::decode(value);
                if (!f) {
                    throw persistent_storage_error(
                        "persistent_kv_state_machine: a malformed cuckoo filter");
                }
                _cuckoo = std::make_shared<const redis_cuckoo::filter>(std::move(*f));
                break;
            }
            case redis_value_type::zset: {
                if (value.size() != 8) {
                    throw persistent_storage_error(
                        "persistent_kv_state_machine: malformed sorted set row");
                }
                const auto score = std::bit_cast<double>(get_u64(value, 0));
                if (std::isnan(score)) {
                    throw persistent_storage_error(
                        "persistent_kv_state_machine: a NaN sorted set score");
                }
                _scored.push_back({score, std::string(tail)});
                break;
            }
            case redis_value_type::string:
                break;
        }
    }

    [[nodiscard]] auto finish() -> std::shared_ptr<const redis_kv_value_entry> {
        auto e = std::make_shared<redis_kv_value_entry>();
        e->_expire_at_ms = _h.expire_at_ms;
        e->_type = _h.type;
        std::size_t n = 0;
        switch (_h.type) {
            case redis_value_type::hash: {
                n = _pairs.size();
                auto h = redis_hash::from_sorted(std::move(_pairs), std::move(_deadlines));
                if (!h) {
                    throw persistent_storage_error(
                        "persistent_kv_state_machine: a hash deadline row without its field");
                }
                e->_hash = std::make_shared<redis_hash>(std::move(*h));
                break;
            }
            case redis_value_type::set:
                n = _members.size();
                e->_set = std::make_shared<redis_set>(redis_set::from_sorted(std::move(_members)));
                break;
            case redis_value_type::list:
                n = _members.size();
                e->_list =
                    std::make_shared<redis_list>(redis_list::from_elements(std::move(_members)));
                break;
            case redis_value_type::zset: {
                // Rows come in member order, which also refuses a member
                // twice; the set wants (score, member) order.
                n = _scored.size();
                std::ranges::sort(
                    _scored, [](const redis_zset_entry& a, const redis_zset_entry& b) {
                        return redis_zset_less(a._score, a._member, b._score, b._member);
                    });
                e->_zset =
                    std::make_shared<redis_zset>(redis_zset::from_sorted(std::move(_scored)));
                break;
            }
            case redis_value_type::stream: {
                n = _entries.size();
                if (!_stream_meta) {
                    throw persistent_storage_error(
                        "persistent_kv_state_machine: a stream without its metadata row");
                }
                auto stream = redis_stream::from_entries(*_stream_meta, std::move(_entries));
                if (!stream || !stream->set_groups(std::move(_stream_groups))) {
                    throw persistent_storage_error(
                        "persistent_kv_state_machine: a malformed stream");
                }
                e->_stream = std::make_shared<redis_stream>(std::move(*stream));
                // A stream may be empty, as in Redis.
                if (n != _h.count) {
                    throw persistent_storage_error(
                        "persistent_kv_state_machine: a collection's "
                        "rows do not match its header");
                }
                return e;
            }
            case redis_value_type::json:
                n = _json ? 1 : 0;
                e->_json = _json;
                break;
            case redis_value_type::bloom:
                n = _bloom ? 1 : 0;
                e->_bloom = _bloom;
                break;
            case redis_value_type::cuckoo:
                n = _cuckoo ? 1 : 0;
                e->_cuckoo = _cuckoo;
                break;
            case redis_value_type::string:
                break;
        }
        if (n != _h.count || n == 0) {
            throw persistent_storage_error(
                "persistent_kv_state_machine: a collection's rows do not match its header");
        }
        return e;
    }

    [[nodiscard]] auto header() const noexcept -> const collection_header& { return _h; }

private:
    auto add_stream(std::string_view suffix, std::string_view value) -> void {
        const auto bad = [] {
            throw persistent_storage_error("persistent_kv_state_machine: malformed stream row");
        };
        if (suffix == k_list_suffix) {
            if (value.size() < 64) {
                bad();
            }
            if (value.size() > 64) {
                stream_groups_in in{value, 64};
                auto groups = read_redis_stream_groups(in);
                if (!groups || in._at != value.size()) {
                    bad();
                }
                _stream_groups = std::move(*groups);
            }
            redis_stream_meta m;
            m._last_id = {get_u64(value, 0), get_u64(value, 8)};
            m._entries_added = get_u64(value, 16);
            m._max_deleted_id = {get_u64(value, 24), get_u64(value, 32)};
            m._first_id = {get_u64(value, 40), get_u64(value, 48)};
            m._next_ordinal = get_u64(value, 56);
            _stream_meta = m;
            return;
        }
        const auto tail = suffix.substr(2);
        if (suffix.substr(0, 2) != k_member_suffix || tail.size() != 16 || value.size() < 12) {
            bad();
        }
        redis_stream_entry x;
        x._id = {get_u64(tail, 0), get_u64(tail, 8)};
        x._ordinal = get_u64(value, 0);
        const auto count = get_u32(value, 8);
        std::size_t at = 12;
        for (std::uint32_t k = 0; k < count; ++k) {
            if (value.size() < at + 4) {
                bad();
            }
            const auto len = get_u32(value, at);
            at += 4;
            if (value.size() - at < len) {
                bad();
            }
            x._fields.emplace_back(value.substr(at, len));
            at += len;
        }
        if (at != value.size()) {
            bad();
        }
        _entries.push_back(std::move(x));
    }

    collection_header _h;
    redis_json::node _json;
    std::shared_ptr<const redis_bloom::chain> _bloom;
    std::shared_ptr<const redis_cuckoo::filter> _cuckoo;
    std::optional<redis_stream_meta> _stream_meta;
    redis_stream_groups _stream_groups;
    std::vector<redis_stream_entry> _entries;
    std::vector<std::pair<std::string, std::string>> _pairs;
    redis_hash::deadline_map _deadlines;
    std::vector<std::string> _members;
    std::vector<redis_zset_entry> _scored;
};

/// The per-group meta record.
struct meta_record {
    std::uint64_t applied = 0;
    std::uint64_t keys = 0;
    std::uint64_t bytes = 0;
    std::uint64_t expiring = 0;
    /// The format level the group has passed a gate for; 0 before any.
    std::uint64_t level = 0;
    /// The largest command time a format-0x03 entry has applied at.
    std::uint64_t applied_time = 0;
    /// The group's stream positions (redis_stream_fence.hpp), written after
    /// `applied_time` from level 6 on.
    redis_stream_fences fences;
    /// The group's `noeviction` budget (task 47; 0: none), written after
    /// the fences from level 14 on.
    std::uint64_t oom_budget = 0;

    static constexpr std::size_t k_encoded_size = 32;
    static constexpr std::size_t k_encoded_size_v3 = 48;

    /// 32 bytes, as every earlier build wrote it, until the group passes a
    /// gate; then 48.
    [[nodiscard]] auto encode() const -> std::string {
        std::string out;
        out.reserve(level > 0 ? k_encoded_size_v3 : k_encoded_size);
        put_u64(out, applied);
        put_u64(out, keys);
        put_u64(out, bytes);
        put_u64(out, expiring);
        if (level > 0) {
            put_u64(out, level);
            put_u64(out, applied_time);
        }
        if (level >= k_redis_fence_level) {
            std::vector<std::byte> f;
            fences.encode(f);
            out.append(reinterpret_cast<const char*>(f.data()), f.size());
        }
        if (level >= k_redis_memory_level) {
            put_u64(out, oom_budget);
        }
        return out;
    }

    [[nodiscard]] static auto decode(std::string_view in) -> meta_record {
        // 32 bytes before any gate, 48 after one, and longer from level 6,
        // which adds the stream fences.
        if (in.size() != k_encoded_size && in.size() < k_encoded_size_v3) {
            throw persistent_storage_error(
                "persistent_kv_state_machine: meta record has the wrong size");
        }
        meta_record m{get_u64(in, 0), get_u64(in, 8), get_u64(in, 16), get_u64(in, 24)};
        if (in.size() >= k_encoded_size_v3) {
            m.level = get_u64(in, 32);
            m.applied_time = get_u64(in, 40);
            if (m.level > k_redis_format_level) {
                throw redis_format_too_new(static_cast<std::uint16_t>(m.level));
            }
            if ((m.level >= k_redis_fence_level) != (in.size() > k_encoded_size_v3)) {
                throw persistent_storage_error(
                    "persistent_kv_state_machine: meta record has the wrong size");
            }
            if (m.level >= k_redis_fence_level) {
                const auto rest = in.substr(k_encoded_size_v3);
                redis_kv_detail::reader r(
                    std::as_bytes(std::span<const char>(rest.data(), rest.size())));
                try {
                    m.fences = redis_stream_fences::decode(r);
                    if (m.level >= k_redis_memory_level) {
                        m.oom_budget = r.u64();
                    }
                } catch (const redis_kv_codec_error& e) {
                    throw persistent_storage_error(
                        std::string("persistent_kv_state_machine: meta record fences: ") +
                        e.what());
                }
                if (r.remaining() != 0) {
                    throw persistent_storage_error(
                        "persistent_kv_state_machine: meta record has the wrong size");
                }
            }
        }
        return m;
    }
};

}  // namespace persistent_kv_detail

template<typename Engine = memory_kv_engine, typename LogIndex = std::uint64_t>
requires log_index<LogIndex>
class persistent_kv_state_machine {
public:
    using engine_type = Engine;
    using key_type = std::string;
    using entry_handle = std::shared_ptr<const redis_kv_value_entry>;

    /// The decoded collections kept between commands, in `redis_entry_bytes`.
    static constexpr std::size_t k_cache_bytes = std::size_t{64} << 20U;

    /// `ns` prefixes every engine key, keeping two hosts in one process apart
    /// (design "One engine per node, groups as key ranges").
    explicit persistent_kv_state_machine(std::string ns = {}) : _ns(std::move(ns)) {}

    // ---- persistent_state_machine -----------------------------------------

    /// Attaches to `range` of `engine` (in shard-key space) and reads its meta
    /// record back. Nothing else is read (Requirement 4.1). What was recovered
    /// is durable, so the durable applied index starts there.
    auto open(engine_type& engine, const key_range& range) -> void {
        _engine = &engine;
        _range = range;
        _seqs.clear();
        discard_staged();
        clear_cache();
        const auto stored = engine.get(column_family::meta, meta_key());
        _meta = stored.has_value() ? persistent_kv_detail::meta_record::decode(*stored)
                                   : persistent_kv_detail::meta_record{};
        _durable_floor = static_cast<LogIndex>(_meta.applied);
    }

    /// Applies one committed entry and records `index` in the same batch
    /// (Requirement 2.1). An index at or below `applied_index()` is a replay
    /// of something the engine already holds and changes nothing (2.3). The
    /// reply is the in-memory machine's: one byte, 1 if the entry changed
    /// anything, or for a format-0x03 record its status or encoded reply.
    auto apply(const std::vector<std::byte>& command, LogIndex index) -> std::vector<std::byte> {
        require_open();
        if (static_cast<std::uint64_t>(index) <= _meta.applied) {
            return {std::byte{0}};
        }
        write_batch batch;
        try {
            auto reply = stage(command, batch);
            commit_staged(batch, index);
            return reply;
        } catch (...) {
            discard_staged();
            throw;
        }
    }

    // ---- persistent_staged_state_machine ----------------------------------

    /// Adds `command`'s effects to `batch` (Requirement 8.1). Later `stage`
    /// calls of the same entry read what this one wrote, and the counters
    /// carry over until `commit_staged`.
    auto stage(const std::vector<std::byte>& command, write_batch& batch)
        -> std::vector<std::byte> {
        require_open();
        if (!_staged.has_value()) {
            _overlay.clear();
            _staged = _meta;
        }
        // A record from a newer format halts the group rather than being
        // skipped (redis-general-data-types Requirement 14.4).
        require_redis_record_level(command);
        if (_apply_tap) [[unlikely]] {
            // The change feed (redis-migration-tooling task 6): the keys
            // and their committed values before the entry.
            try {
                _apply_tap->on_write(command,
                                     redis_apply_tap_reader_of<persistent_kv_state_machine>(*this));
            } catch (...) {
                _apply_tap->on_reset(_meta.applied);
            }
        }
        _batch = &batch;
        try {
            std::vector<std::byte> reply;
            std::span<const std::byte> record = command;
            if (is_redis_fenced_record(record)) {
                // A stream's copy that committed late changes nothing
                // (redis_stream_fence.hpp). The staged meta record carries
                // the fences, so a discarded stage forgets the admission.
                const auto fenced = decode_redis_fenced(record);
                if (_staged->level >= k_redis_fence_level &&
                    !_staged->fences.admit(fenced._fence)) {
                    _batch = nullptr;
                    return redis_fenced_copy_result(fenced._inner);
                }
                record = fenced._inner;
            }
            if (redis_oom_refuses(*this, record)) {
                _batch = nullptr;
                return redis_oom_result(record);
            }
            if (is_redis_kv_v3_record(record)) {
                reply = stage_v3(decode_redis_kv_v3_command(record));
            } else {
                auto decoded = decode_redis_kv_command(record);
                const bool changed = std::visit([&](auto& c) { return apply_one(c); }, decoded);
                reply = {changed ? std::byte{1} : std::byte{0}};
            }
            _batch = nullptr;
            return reply;
        } catch (...) {
            _batch = nullptr;
            throw;
        }
    }

    /// Writes `batch` with `index` as the applied index and the staged
    /// counters, in one write.
    auto commit_staged(write_batch& batch, LogIndex index) -> void {
        require_open();
        auto next = _staged.value_or(_meta);
        _staged.reset();
        next.applied = static_cast<std::uint64_t>(index);
        batch.put(column_family::meta, meta_key(), next.encode());
        commit(batch, next);
        for (auto& [key, l] : _overlay) {
            remember(key, std::move(l));
        }
        _overlay.clear();
        if (_apply_tap) [[unlikely]] {
            try {
                _apply_tap->on_applied(
                    static_cast<std::uint64_t>(index),
                    redis_apply_tap_reader_of<persistent_kv_state_machine>(*this));
            } catch (...) {
                _apply_tap->on_reset(static_cast<std::uint64_t>(index));
            }
        }
    }

    auto discard_staged() -> void {
        _staged.reset();
        _overlay.clear();
        if (_apply_tap) {
            _apply_tap->on_discard();
        }
    }

    /// The change feed's tap (redis_apply_tap.hpp); null removes it. Set
    /// under the group's lock.
    auto set_apply_tap(std::shared_ptr<redis_apply_tap> tap) noexcept -> void {
        _apply_tap = std::move(tap);
    }
    [[nodiscard]] auto apply_tap() const noexcept -> const std::shared_ptr<redis_apply_tap>& {
        return _apply_tap;
    }

    [[nodiscard]] auto key_prefix() const noexcept -> const std::string& { return _ns; }

    [[nodiscard]] auto applied_index() const -> LogIndex {
        return static_cast<LogIndex>(_meta.applied);
    }

    /// The highest applied index whose batch the engine has made durable.
    [[nodiscard]] auto durable_applied_index() const -> LogIndex {
        if (_engine == nullptr) {
            return _durable_floor;
        }
        const auto durable = _engine->durable_sequence();
        while (!_seqs.empty() && _seqs.front().second <= durable) {
            _durable_floor = _seqs.front().first;
            _seqs.pop_front();
        }
        return _durable_floor;
    }

    /// Makes every batch applied so far durable. The node calls it before
    /// compacting when the durable index lags by more than
    /// `raft_configuration::_persistent_sync_lag_entries`; without it an
    /// engine that syncs only when asked (RocksDB) never advances the
    /// durable index, and the group's log is never compacted.
    auto sync_durable() -> void {
        require_open();
        if (!_seqs.empty()) {
            _engine->sync(_seqs.back().second);
        }
    }

    /// A checkpoint of the whole range at `applied_index()`, meta record
    /// included, for a follower (file-install-snapshot).
    auto checkpoint(const std::filesystem::path& dir) -> snapshot_manifest {
        require_open();
        return _engine->checkpoint(engine_range(), dir);
    }

    /// Replaces the range with a leader's checkpoint taken at `index`. The
    /// checkpoint brought the leader's meta record, format level included;
    /// the applied index is set to `index` in a second batch, and a crash
    /// between the two leaves the leader's own applied index, which is the
    /// checkpoint's point too.
    auto ingest(const std::filesystem::path& dir, const snapshot_manifest& manifest, LogIndex index)
        -> void {
        require_open();
        clear_cache();
        _engine->ingest(engine_range(), dir, manifest);
        const auto stored = _engine->get(column_family::meta, meta_key());
        auto next = stored.has_value() ? persistent_kv_detail::meta_record::decode(*stored)
                                       : persistent_kv_detail::meta_record{};
        next.applied = static_cast<std::uint64_t>(index);
        write_batch batch;
        batch.put(column_family::meta, meta_key(), next.encode());
        commit(batch, next);
        tap_reset();
    }

    /// Deletes every key of the range, meta record included.
    auto drop() -> void {
        require_open();
        clear_cache();
        _engine->drop(engine_range());
        _meta = {};
        _seqs.clear();
        _durable_floor = LogIndex{};
        tap_reset();
    }

    // ---- persistent_splittable_state_machine -------------------------------

    /// Narrows this range to the part below the first cut and returns the
    /// child ranges in key order. One batch writes a meta record at each
    /// child's start, carrying this group's applied index, format level and
    /// command time (a child's applied index starts at the split entry's, as
    /// a derived child's does today) and the counters of its part. No data
    /// key moves: a cut is a user key, and all of a key's rows sort between
    /// it and the next user key. The counters are recounted by a scan of
    /// each part. A cut containing `0x00` is dropped (`can_split_at`).
    auto split_at(const std::vector<std::string>& keys) -> std::vector<key_range> {
        require_open();
        tap_reset();
        std::vector<std::string> cuts = keys;
        std::ranges::sort(cuts);
        cuts.erase(std::unique(cuts.begin(), cuts.end()), cuts.end());
        std::erase_if(cuts, [&](const std::string& k) {
            return !_range.contains(k) || persistent_kv_detail::has_nul(k);
        });
        if (cuts.empty() || cuts.front() == _range.start) {
            if (!cuts.empty()) {
                throw std::invalid_argument(
                    "persistent_kv_state_machine: split at the range start");
            }
            return {};
        }

        std::vector<key_range> children;
        for (std::size_t i = 0; i < cuts.size(); ++i) {
            children.push_back(key_range{cuts[i], i + 1 < cuts.size()
                                                      ? std::optional<std::string>(cuts[i + 1])
                                                      : _range.end});
        }
        write_batch batch;
        for (const auto& child : children) {
            auto m = count(child, escaped());
            carry_header(m, _meta);
            batch.put(column_family::meta, _ns + child.start, m.encode());
        }
        _range.end = cuts.front();
        auto next = count(_range, escaped());
        carry_header(next, _meta);
        batch.put(column_family::meta, meta_key(), next.encode());
        commit(batch, next);
        clear_cache();
        return children;
    }

    /// Widens this range over the adjacent `range`, above or below it,
    /// already in the same engine. The source's meta record is folded into
    /// this one in one batch; no data key moves. Adopting from below moves
    /// this group's record to the new start, which is the source's key, so
    /// the source's record is overwritten rather than erased. Adopting a
    /// range already covered is a no-op (design "Split and merge",
    /// idempotence).
    ///
    /// The merged group takes the higher format level and command time. When
    /// only one side had passed its gate, the same batch escapes the other
    /// side's keys that contain `0x00`. That needs bounds without `0x00`,
    /// which every split since this build guarantees; an older split's bound
    /// is refused with `persistent_storage_error`.
    auto adopt(const key_range& range) -> void {
        require_open();
        tap_reset();
        if (_range.contains(range)) {
            return;
        }
        const bool above = _range.end.has_value() && range.start == *_range.end;
        const bool below = range.end.has_value() && *range.end == _range.start;
        if (!above && !below) {
            throw std::invalid_argument(
                "persistent_kv_state_machine: adopt of a range that is not adjacent");
        }
        const auto source_key = _ns + range.start;
        const auto stored = _engine->get(column_family::meta, source_key);
        const auto source = stored.has_value() ? persistent_kv_detail::meta_record::decode(*stored)
                                               : persistent_kv_detail::meta_record{};
        auto next = _meta;
        next.keys += source.keys;
        next.bytes += source.bytes;
        next.expiring += source.expiring;
        next.level = std::max(_meta.level, source.level);
        next.applied_time = std::max(_meta.applied_time, source.applied_time);
        next.fences.merge(source.fences);
        next.oom_budget = std::max(_meta.oom_budget, source.oom_budget);
        write_batch batch;
        const bool mine_gated = _meta.level >= k_redis_typed_values_level;
        const bool source_gated = source.level >= k_redis_typed_values_level;
        if (mine_gated != source_gated) {
            const auto merged_end = above ? range.end : _range.end;
            const auto merged_start = above ? _range.start : range.start;
            if (persistent_kv_detail::has_nul(merged_start) ||
                (merged_end && persistent_kv_detail::has_nul(*merged_end)) ||
                persistent_kv_detail::has_nul(range.start) ||
                (range.end && persistent_kv_detail::has_nul(*range.end))) {
                throw persistent_storage_error(
                    "persistent_kv_state_machine: cannot merge a typed group with an untyped one "
                    "across a shard bound containing a NUL byte");
            }
            std::map<std::string, entry_handle, std::less<>> moving;
            for (auto& [key, stored] : raw_nul_keys(mine_gated ? range : _range)) {
                moving.emplace(key, persistent_kv_detail::decode_value(stored));
            }
            write_escaped(moving, batch);
        }
        if (above) {
            batch.erase(column_family::meta, source_key);
            _range.end = range.end;
        } else {
            batch.erase(column_family::meta, meta_key());
            _range.start = range.start;
        }
        batch.put(column_family::meta, meta_key(), next.encode());
        commit(batch, next);
        clear_cache();
    }

    // ---- splittable_state_machine's size hints -----------------------------

    [[nodiscard]] auto approximate_size_bytes() const noexcept -> std::size_t {
        return static_cast<std::size_t>(_meta.bytes);
    }
    [[nodiscard]] auto approximate_key_count() const noexcept -> std::size_t {
        return static_cast<std::size_t>(_meta.keys);
    }
    [[nodiscard]] auto expiring_key_count() const noexcept -> std::size_t {
        return static_cast<std::size_t>(_meta.expiring);
    }

    /// The in-memory machine's choice: evenly spaced by key count, never the
    /// first key. Keys containing `0x00` are passed over (`can_split_at`).
    [[nodiscard]] auto suggest_split_keys(std::size_t max) const -> std::vector<key_type> {
        std::vector<key_type> out;
        const auto n = approximate_key_count();
        if (max == 0 || n < 2) {
            return out;
        }
        const std::size_t wanted = std::min(max, n - 1);
        const std::size_t stride = n / (wanted + 1);
        if (stride == 0) {
            return out;
        }
        std::size_t index = 0;
        for_each_user_row([&](const persistent_kv_detail::parsed_row& row, std::string_view) {
            ++index;
            if (out.size() < wanted && index % stride == 0 && index < n &&
                !persistent_kv_detail::has_nul(row.key)) {
                out.push_back(row.key);
            }
            return out.size() < wanted;
        });
        return out;
    }

    /// A shard bound must name the same engine key before and after the
    /// format gate, so never one containing `0x00` (see the file comment).
    [[nodiscard]] auto can_split_at(const key_type& key) const -> bool {
        return !persistent_kv_detail::has_nul(key);
    }

    // ---- command time and format level (redis-general-data-types) ---------

    /// The format level the group has passed a gate for; 0 before any. Inside
    /// a staged entry, the level that entry has reached.
    [[nodiscard]] auto format_level() const noexcept -> std::uint16_t {
        return static_cast<std::uint16_t>(_staged ? _staged->level : _meta.level);
    }

    /// The group's `noeviction` budget (task 47; 0: none), held against
    /// the counted bytes. Set by an applied `KYTHIRA.MAXMEMORY`, inside
    /// `stage`.
    [[nodiscard]] auto oom_budget() const noexcept -> std::uint64_t {
        return _staged ? _staged->oom_budget : _meta.oom_budget;
    }
    auto set_oom_budget(std::uint64_t budget) -> void {
        if (!_staged) {
            throw std::logic_error("persistent_kv_state_machine: set_oom_budget outside stage");
        }
        _staged->oom_budget = budget;
    }
    [[nodiscard]] auto oom_used_bytes() const noexcept -> std::uint64_t {
        return _staged ? _staged->bytes : _meta.bytes;
    }

    /// Raises the group's format level (one way). Called by
    /// `apply_redis_v3_common` for a gate inside `stage`, which has already
    /// checked the bounds: the same batch escapes the keys that contain
    /// `0x00`.
    auto enable_format(std::uint16_t level) -> void {
        if (!_staged || _batch == nullptr) {
            throw std::logic_error("persistent_kv_state_machine: enable_format outside stage");
        }
        if (level <= _staged->level) {
            return;
        }
        const bool was_escaped = _staged->level >= k_redis_typed_values_level;
        if (!was_escaped && level >= k_redis_typed_values_level) {
            // The final value of each key with a NUL byte: the engine's raw
            // row, unless this entry already wrote the key (the overlay).
            std::map<std::string, entry_handle, std::less<>> moving;
            for (auto& [key, stored] : raw_nul_keys(_range)) {
                moving.emplace(key, persistent_kv_detail::decode_value(stored));
            }
            for (const auto& [key, l] : _overlay) {
                if (persistent_kv_detail::has_nul(key)) {
                    moving[key] = l.entry;
                }
            }
            write_escaped(moving, *_batch);
            for (auto& [key, entry] : moving) {
                _overlay[key] = loaded{std::move(entry), 0};
            }
        }
        _staged->level = level;
    }

    /// The command time a format-0x03 entry stamped `entry_now_ms` runs at,
    /// as in the in-memory machine (Requirement 2.2-2.3).
    auto advance_command_time(std::uint64_t entry_now_ms) -> std::uint64_t {
        auto& m = _staged ? *_staged : _meta;
        m.applied_time = std::max(m.applied_time, entry_now_ms);
        return m.applied_time;
    }

    [[nodiscard]] auto applied_time_ms() const noexcept -> std::uint64_t {
        return _meta.applied_time;
    }

    // ---- read path (the in-memory machine's API) ---------------------------

    /// A handle to a value, read from the engine; null if absent. Like the
    /// in-memory machine it ignores the deadline.
    [[nodiscard]] auto lookup(std::string_view key) const -> entry_handle {
        require_open();
        return load_committed(std::string(key)).entry;
    }

    /// The reply to a read of `key` at the serving node's time `now_ms`, as
    /// the in-memory machine's `evaluate_read`.
    [[nodiscard]] auto evaluate_read(redis_command_id id, const key_type& key,
                                     std::span<const std::string> args, std::uint64_t now_ms) const
        -> redis_reply {
        const auto entry = lookup(key);
        if (auto reply = evaluate_redis_read(entry.get(), id, args, now_ms)) {
            return *reply;
        }
        return redis_reply::error("ERR command id " + std::to_string(static_cast<int>(id)) +
                                  " is not a read of this store");
    }

    /// Keys whose deadline is non-zero and at or before `now_ms`, in key
    /// order, at most `max`.
    [[nodiscard]] auto collect_expired(std::uint64_t now_ms, std::size_t max) const
        -> std::vector<redis_kv_sweep_entry> {
        std::vector<redis_kv_sweep_entry> out;
        if (max == 0) {
            return out;
        }
        for_each_user_row(
            [&](const persistent_kv_detail::parsed_row& row, std::string_view stored) {
                const auto expire = row_expiry(row, stored);
                if (expire != 0 && expire <= now_ms) {
                    out.push_back({row.key, expire});
                }
                return out.size() < max;
            });
        return out;
    }

    /// Hash fields past their deadline at `now_ms` (task 42), at most
    /// `max`: the leader's field sweep. Only header and deadline rows are
    /// decoded; a hash's deadline rows follow its field rows.
    [[nodiscard]] auto collect_expired_fields(std::uint64_t now_ms, std::size_t max) const
        -> std::vector<redis_expired_field> {
        std::vector<redis_expired_field> out;
        require_open();
        if (max == 0 || _meta.level < k_redis_hash_ttl_level) {
            return out;
        }
        namespace d = persistent_kv_detail;
        std::optional<std::string> hash_key;  // the live hash whose rows follow
        std::size_t hash_row_size = 0;
        _engine->scan(
            column_family::data, to_engine(_range), scan_direction::forward,
            [&](std::string_view key, std::string_view stored) {
                const auto rest = key.substr(_ns.size());
                auto row = d::parse_row(rest, true);
                if (row.kind == d::row_kind::header) {
                    const auto h = d::collection_header::decode(stored);
                    hash_key.reset();
                    if (h.type == redis_value_type::hash &&
                        (h.expire_at_ms == 0 || h.expire_at_ms > now_ms)) {
                        hash_row_size = d::escape_key(row.key).size();
                        hash_key = std::move(row.key);
                    }
                    return true;
                }
                if (row.kind != d::row_kind::element || !hash_key || row.key != *hash_key) {
                    return true;
                }
                const auto suffix = rest.substr(hash_row_size);
                if (suffix.substr(0, 2) != d::k_list_suffix || stored.size() != 8) {
                    return true;
                }
                const auto at = d::get_u64(stored, 0);
                if (at != 0 && at <= now_ms) {
                    out.push_back({*hash_key, std::string(suffix.substr(2)), at});
                }
                return out.size() < max;
            });
        return out;
    }

    /// Keys in `[from, to)` (`to` empty: no bound) in key order, for the
    /// SCAN family (task 12): `f(key, expire_at_ms, type)` returns whether
    /// to go on. Only the string and header rows are read, so a page over
    /// large collections costs one row per key. Expired keys are visited
    /// too; the caller skips them.
    template<typename F>
    auto scan_keys(std::string_view from, const std::optional<std::string>& to, F&& f) const
        -> void {
        require_open();
        const bool esc = _meta.level >= k_redis_typed_values_level;
        const auto engine_key = [esc](std::string_view k) {
            return esc ? persistent_kv_detail::escape_key(k) : std::string(k);
        };
        key_range r{std::max(_range.start, engine_key(from)), _range.end};
        if (to) {
            const auto end = engine_key(*to);
            if (!r.end || end < *r.end) {
                r.end = end;
            }
        }
        if (r.end && *r.end <= r.start) {
            return;
        }
        for_each_user_row(
            r, esc, [&](const persistent_kv_detail::parsed_row& row, std::string_view stored) {
                const auto type =
                    row.kind == persistent_kv_detail::row_kind::string
                        ? redis_value_type::string
                        : persistent_kv_detail::collection_header::decode(stored).type;
                return f(row.key, row_expiry(row, stored), type);
            });
    }

    /// Every key in order with its entry. A collection is built from its
    /// rows in the same scan, since they follow its header.
    template<typename F> auto for_each_key(F&& f) const -> void {
        require_open();
        const bool esc = _meta.level >= k_redis_typed_values_level;
        std::optional<std::pair<std::string, persistent_kv_detail::collection_builder>> building;
        std::size_t open_key_end = 0;
        std::string open_row;
        const auto flush = [&] {
            if (building) {
                const auto entry = building->second.finish();
                f(building->first, *entry);
                building.reset();
            }
        };
        _engine->scan(
            column_family::data, engine_range(), scan_direction::forward,
            [&](std::string_view engine_key, std::string_view stored) {
                const auto row_key = engine_key.substr(_ns.size());
                // An element row of the collection being built:
                // its escaped key, then 0x00 0x01 or 0x00 0x02.
                if (building && row_key.size() >= open_key_end + 2 &&
                    row_key.substr(0, open_key_end) == open_row && row_key[open_key_end] == '\0' &&
                    (row_key[open_key_end + 1] == '\x01' || row_key[open_key_end + 1] == '\x02')) {
                    building->second.add(row_key.substr(open_key_end), stored);
                    return true;
                }
                flush();
                auto row = persistent_kv_detail::parse_row(row_key, esc);
                if (row.kind == persistent_kv_detail::row_kind::string) {
                    const auto entry = persistent_kv_detail::decode_value(stored);
                    f(row.key, *entry);
                } else if (row.kind == persistent_kv_detail::row_kind::header) {
                    open_key_end = row_key.size() - 2;
                    open_row = std::string(row_key.substr(0, open_key_end));
                    building.emplace(std::move(row.key),
                                     persistent_kv_detail::collection_builder(
                                         persistent_kv_detail::collection_header::decode(stored)));
                }
                return true;
            });
        flush();
    }

    [[nodiscard]] auto range() const noexcept -> const key_range& { return _range; }

private:
    /// A decoded key and, for a list, its first seq.
    struct loaded {
        entry_handle entry;
        std::uint64_t head = 0;
    };

    // ---- format-0x03 records ----------------------------------------------

    auto stage_v3(const redis_kv_v3_command& record) -> std::vector<std::byte> {
        if (const auto* gate = std::get_if<redis_kv_format_gate_command>(&record)) {
            // A bound with a NUL byte would name a different engine key once
            // escaped, so such a group stays at its level (file comment).
            if (gate->_level <= k_redis_format_level &&
                gate->_level >= k_redis_typed_values_level &&
                format_level() < k_redis_typed_values_level && bounds_have_nul()) {
                return redis_v3_apply_result(redis_v3_apply_status::unchanged);
            }
        }
        if (auto status = apply_redis_v3_common(*this, record)) {
            return redis_v3_apply_result(*status);
        }
        if (const auto* exec = std::get_if<redis_kv_exec_command>(&record)) {
            return apply_exec(*exec);
        }
        if (const auto* script = std::get_if<redis_kv_script_command>(&record)) {
            const auto t = advance_command_time(script->_now_ms);
            store_ops ops{*this};
            return encode_redis_reply(apply_redis_script(ops, *script, t));
        }
        if (const auto* range = std::get_if<redis_kv_range_delete_command>(&record)) {
            return apply_redis_range_delete(
                *range, [this](const auto& lo, const auto& hi, auto&& f) { scan_keys(lo, hi, f); },
                [this](const key_type& key) { return erase(key); });
        }
        // remove_members is not proposed (sets use exec records); it
        // changes nothing, as in memory.
        return redis_v3_apply_result(redis_v3_apply_status::unchanged);
    }

    /// The store the appliers and the script runner write through.
    struct store_ops {
        persistent_kv_state_machine& _sm;
        [[nodiscard]] auto find(const key_type& key) const -> entry_handle {
            return _sm.load(key).entry;
        }
        auto put(const key_type& key, std::vector<std::byte> value, std::uint64_t expire_at_ms)
            -> void {
            auto entry = std::make_shared<redis_kv_value_entry>();
            entry->_value = std::move(value);
            entry->_expire_at_ms = expire_at_ms;
            _sm.store(key, std::move(entry));
        }
        auto put_entry(const key_type& key, entry_handle entry) -> void {
            _sm.store(key, std::move(entry));
        }
        auto erase(const key_type& key) -> bool { return _sm.erase(key); }
        /// The group's format level, so a script refuses a command whose
        /// values need a higher one.
        [[nodiscard]] auto format_level() const noexcept -> std::uint16_t {
            return _sm.format_level();
        }
    };

    auto apply_exec(const redis_kv_exec_command& c) -> std::vector<std::byte> {
        const auto t = advance_command_time(c._now_ms);
        store_ops ops{*this};
        auto reply = apply_redis_exec(ops, c, t);
        if (!reply) {
            throw redis_unknown_command_id(c._command_id);
        }
        return encode_redis_reply(*reply);
    }

    // ---- format-0x01/0x02 records ------------------------------------------

    auto apply_one(redis_kv_set_command& c) -> bool {
        auto entry = std::make_shared<redis_kv_value_entry>();
        entry->_value = std::move(c._value);
        entry->_expire_at_ms = c._expire_at_ms;
        store(c._key, std::move(entry));
        return true;
    }

    auto apply_one(const redis_kv_del_command& c) -> bool { return erase(c._key); }

    /// Deletes each key only if its stored deadline still equals the one the
    /// sweep was built from, as the in-memory machine does.
    auto apply_one(const redis_kv_sweep_command& c) -> bool {
        bool changed = false;
        for (const auto& e : c._entries) {
            if (e._expire_at_ms == 0) {
                continue;
            }
            const auto current = load(e._key).entry;
            if (current && current->_expire_at_ms == e._expire_at_ms) {
                changed = erase(e._key) || changed;
            }
        }
        return changed;
    }

    /// The disk-backed store's records; no-ops here as in the in-memory
    /// machine.
    auto apply_one(const redis_kv_put_chunk_command&) -> bool { return false; }
    auto apply_one(const redis_kv_commit_command&) -> bool { return false; }
    auto apply_one(const redis_kv_touch_command&) -> bool { return false; }

    auto apply_one(const redis_kv_evict_command& c) -> bool {
        bool changed = false;
        for (const auto& k : c._keys) {
            changed = erase(k) || changed;
        }
        return changed;
    }

    // ---- user-level reads and writes ---------------------------------------

    /// Whether the staged (inside `stage`) or committed level escapes keys.
    [[nodiscard]] auto escaped() const noexcept -> bool {
        return format_level() >= k_redis_typed_values_level;
    }

    [[nodiscard]] auto row_key(const std::string& key, bool esc) const -> std::string {
        return _ns + (esc ? persistent_kv_detail::escape_key(key) : key);
    }

    /// `key` as this entry has left it so far. A batch is applied only at
    /// commit, so later commands of the same entry (a sweep or evict naming
    /// one key twice, an `LMOVE` from a list to itself) must see earlier
    /// ones' effects.
    auto load(const std::string& key) -> loaded {
        if (const auto it = _overlay.find(key); it != _overlay.end()) {
            return it->second;
        }
        return load_engine(key, escaped());
    }

    /// `key` as committed: the cache, else the engine.
    [[nodiscard]] auto load_committed(const std::string& key) const -> loaded {
        return load_engine(key, _meta.level >= k_redis_typed_values_level);
    }

    [[nodiscard]] auto load_engine(const std::string& key, bool esc) const -> loaded {
        if (const auto it = _cache.find(key); it != _cache.end()) {
            return it->second;
        }
        const auto rk = row_key(key, esc);
        if (auto stored = _engine->get(column_family::data, rk)) {
            return {persistent_kv_detail::decode_value(*stored), 0};
        }
        if (!esc) {
            return {};
        }
        const auto header_row = rk + std::string(persistent_kv_detail::k_header_suffix);
        const auto stored = _engine->get(column_family::data, header_row);
        if (!stored) {
            return {};
        }
        persistent_kv_detail::collection_builder builder(
            persistent_kv_detail::collection_header::decode(*stored));
        _engine->scan(column_family::data,
                      key_range{rk + std::string(persistent_kv_detail::k_member_suffix),
                                rk + std::string(persistent_kv_detail::k_elements_end)},
                      scan_direction::forward, [&](std::string_view k, std::string_view v) {
                          builder.add(k.substr(rk.size()), v);
                          return true;
                      });
        const auto head = builder.header().head;
        return {builder.finish(), head};
    }

    /// Replaces `key`'s value with `next`, writing only the rows that
    /// differ, and updates the counters.
    auto store(const std::string& key, entry_handle next) -> void {
        auto& m = *_staged;
        const auto old = load(key);
        if (old.entry) {
            uncount(key, *old.entry, m);
        }
        const auto next_type = redis_entry_type(*next);
        if (next_type != redis_value_type::string && next_type != redis_value_type::stream &&
            collection_size(*next) == 0) {
            // An applier never leaves an empty collection; store nothing.
            if (old.entry) {
                erase_rows(key, old);
            }
            _overlay[key] = loaded{};
            return;
        }
        if (next_type != redis_value_type::string && !escaped()) {
            // apply_redis_v3_common refuses typed records before the gate.
            throw std::logic_error("persistent_kv_state_machine: a collection before the gate");
        }
        m.keys += 1;
        m.bytes += key.size() + redis_entry_bytes(*next);
        m.expiring += next->_expire_at_ms != 0 ? 1 : 0;
        const auto rk = row_key(key, escaped());
        const auto old_type = old.entry ? redis_entry_type(*old.entry) : next_type;
        if (old.entry && old_type != next_type) {
            erase_rows(key, old);
        }
        const loaded base = old.entry && old_type == next_type ? old : loaded{};
        std::uint64_t head = 0;
        switch (next_type) {
            case redis_value_type::string:
                _batch->put(column_family::data, rk,
                            persistent_kv_detail::encode_value(next->_expire_at_ms, next->_value));
                break;
            case redis_value_type::hash:
                write_hash(rk, base.entry ? base.entry->_hash.get() : nullptr, *next->_hash);
                break;
            case redis_value_type::set:
                write_set(rk, base.entry ? base.entry->_set.get() : nullptr, *next->_set);
                break;
            case redis_value_type::list:
                head = write_list(rk, base.entry ? base.entry->_list.get() : nullptr, base.head,
                                  *next->_list);
                break;
            case redis_value_type::zset:
                write_zset(rk, base.entry ? base.entry->_zset.get() : nullptr, *next->_zset);
                break;
            case redis_value_type::stream:
                write_stream(rk, base.entry ? base.entry->_stream.get() : nullptr, *next->_stream);
                break;
            case redis_value_type::json:
                // The whole document in one row (task 49): a write copies
                // only its path in memory, but the row is rewritten.
                _batch->put(column_family::data,
                            rk + std::string(persistent_kv_detail::k_member_suffix),
                            redis_json::encode(*next->_json));
                break;
            case redis_value_type::bloom:
                // The whole chain in one row (task 50), rewritten by each
                // change: the collection byte limit bounds it.
                _batch->put(column_family::data,
                            rk + std::string(persistent_kv_detail::k_member_suffix),
                            next->_bloom->encode());
                break;
            case redis_value_type::cuckoo:
                // Likewise the whole filter (task 50).
                _batch->put(column_family::data,
                            rk + std::string(persistent_kv_detail::k_member_suffix),
                            next->_cuckoo->encode());
                break;
        }
        if (next_type != redis_value_type::string) {
            persistent_kv_detail::collection_header h{next->_expire_at_ms, next_type,
                                                      collection_size(*next),
                                                      redis_entry_bytes(*next), head};
            _batch->put(column_family::data,
                        rk + std::string(persistent_kv_detail::k_header_suffix), h.encode());
        }
        _overlay[key] = loaded{std::move(next), head};
    }

    auto erase(const std::string& key) -> bool {
        const auto old = load(key);
        if (!old.entry) {
            return false;
        }
        uncount(key, *old.entry, *_staged);
        erase_rows(key, old);
        _overlay[key] = loaded{};
        return true;
    }

    auto erase_rows(const std::string& key, const loaded& old) -> void {
        const auto rk = row_key(key, escaped());
        if (redis_entry_type(*old.entry) == redis_value_type::string) {
            _batch->erase(column_family::data, rk);
            return;
        }
        _batch->erase(column_family::data, rk + std::string(persistent_kv_detail::k_header_suffix));
        _batch->erase_range(column_family::data,
                            key_range{rk + std::string(persistent_kv_detail::k_member_suffix),
                                      rk + std::string(persistent_kv_detail::k_elements_end)});
    }

    static auto uncount(const std::string& key, const redis_kv_value_entry& e,
                        persistent_kv_detail::meta_record& m) -> void {
        m.keys -= 1;
        m.bytes -= key.size() + redis_entry_bytes(e);
        m.expiring -= e._expire_at_ms != 0 ? 1 : 0;
    }

    [[nodiscard]] static auto collection_size(const redis_kv_value_entry& e) -> std::uint64_t {
        switch (redis_entry_type(e)) {
            case redis_value_type::hash:
                return e._hash ? e._hash->size() : 0;
            case redis_value_type::set:
                return e._set ? e._set->size() : 0;
            case redis_value_type::list:
                return e._list ? e._list->size() : 0;
            case redis_value_type::zset:
                return e._zset ? e._zset->size() : 0;
            case redis_value_type::stream:
                return e._stream ? e._stream->size() : 0;
            case redis_value_type::json:
                return e._json ? 1 : 0;
            case redis_value_type::bloom:
                return e._bloom ? 1 : 0;
            case redis_value_type::cuckoo:
                return e._cuckoo ? 1 : 0;
            case redis_value_type::string:
                break;
        }
        return 0;
    }

    /// Merges two sorted element sequences, calling `put(e)` for each new or
    /// changed element of `next` and `erase(key)` for each key only in
    /// `old`.
    template<typename Entry, typename Put, typename Erase>
    static auto diff_sorted(const std::vector<const Entry*>& old,
                            const std::vector<const Entry*>& next, Put&& put, Erase&& erase)
        -> void {
        using traits = redis_value_detail::element_traits<Entry>;
        std::size_t i = 0;
        std::size_t j = 0;
        while (i < old.size() || j < next.size()) {
            if (j == next.size() ||
                (i < old.size() && traits::key(*old[i]) < traits::key(*next[j]))) {
                erase(traits::key(*old[i]));
                ++i;
            } else if (i == old.size() || traits::key(*next[j]) < traits::key(*old[i])) {
                put(*next[j]);
                ++j;
            } else {
                if (!(*old[i] == *next[j])) {
                    put(*next[j]);
                }
                ++i;
                ++j;
            }
        }
    }

    template<typename Collection>
    [[nodiscard]] static auto entries_of(const Collection* c)
        -> std::vector<const typename Collection::entry*> {
        std::vector<const typename Collection::entry*> out;
        if (c != nullptr) {
            out.reserve(c->size());
            c->for_each_entry([&](const typename Collection::entry& e) { out.push_back(&e); });
        }
        return out;
    }

    auto write_hash(const std::string& rk, const redis_hash* old, const redis_hash& next) -> void {
        if (old == &next) {
            return;
        }
        const auto prefix = rk + std::string(persistent_kv_detail::k_member_suffix);
        diff_sorted<redis_hash::entry>(
            entries_of(old), entries_of(&next),
            [&](const redis_hash::entry& e) {
                _batch->put(column_family::data, prefix + e.first, e.second);
            },
            [&](std::string_view field) {
                _batch->erase(column_family::data, prefix + std::string(field));
            });
        // Field deadlines (task 42): a row per field that has one, after
        // the field rows, holding the deadline as u64 BE.
        const auto* was = old != nullptr ? old->deadlines() : nullptr;
        const auto* now = next.deadlines();
        if (was == now) {
            return;
        }
        const auto deadline_prefix = rk + std::string(persistent_kv_detail::k_list_suffix);
        if (was != nullptr) {
            for (const auto& [field, at] : *was) {
                if (now == nullptr || !now->contains(field)) {
                    _batch->erase(column_family::data, deadline_prefix + field);
                }
            }
        }
        if (now != nullptr) {
            for (const auto& [field, at] : *now) {
                if (was == nullptr || !was->contains(field) || was->at(field) != at) {
                    _batch->put(column_family::data, deadline_prefix + field,
                                persistent_kv_detail::list_seq(at));
                }
            }
        }
    }

    auto write_set(const std::string& rk, const redis_set* old, const redis_set& next) -> void {
        if (old == &next) {
            return;
        }
        const auto prefix = rk + std::string(persistent_kv_detail::k_member_suffix);
        diff_sorted<redis_set::entry>(
            entries_of(old), entries_of(&next),
            [&](const std::string& member) {
                _batch->put(column_family::data, prefix + member, std::string{});
            },
            [&](std::string_view member) {
                _batch->erase(column_family::data, prefix + std::string(member));
            });
    }

    /// A stream's rows: one per entry, keyed by its ID, plus the metadata
    /// row. Entries never change once written, so only the chunks `next`
    /// does not share with `old` are compared: an `XADD` writes one entry
    /// row and the metadata row, whatever the stream's length.
    auto write_stream(const std::string& rk, const redis_stream* old, const redis_stream& next)
        -> void {
        if (old == &next) {
            return;
        }
        const auto prefix = rk + std::string(persistent_kv_detail::k_member_suffix);
        std::vector<const redis_stream_entry*> gone;
        std::vector<const redis_stream_entry*> fresh;
        const auto unshared = [](const redis_stream* from, const redis_stream* other,
                                 std::vector<const redis_stream_entry*>& out) {
            if (from == nullptr) {
                return;
            }
            std::vector<const redis_stream::chunk*> held;
            if (other != nullptr) {
                for (const auto& c : other->chunks()) {
                    held.push_back(c.get());
                }
                std::ranges::sort(held);
            }
            for (const auto& c : from->chunks()) {
                if (std::ranges::binary_search(held, c.get())) {
                    continue;
                }
                for (const auto& x : *c) {
                    out.push_back(&x);
                }
            }
        };
        unshared(old, &next, gone);
        unshared(&next, old, fresh);
        std::size_t i = 0;
        std::size_t j = 0;
        while (i < gone.size() || j < fresh.size()) {
            if (j == fresh.size() || (i < gone.size() && gone[i]->_id < fresh[j]->_id)) {
                _batch->erase(column_family::data,
                              prefix + persistent_kv_detail::stream_row(gone[i]->_id));
                ++i;
            } else if (i == gone.size() || fresh[j]->_id < gone[i]->_id) {
                _batch->put(column_family::data,
                            prefix + persistent_kv_detail::stream_row(fresh[j]->_id),
                            persistent_kv_detail::stream_row_value(*fresh[j]));
                ++j;
            } else {
                // The same entry in a chunk both copied: unchanged.
                ++i;
                ++j;
            }
        }
        _batch->put(column_family::data, rk + std::string(persistent_kv_detail::k_list_suffix),
                    persistent_kv_detail::stream_meta_value(next));
    }

    /// A sorted set's rows: one per member, keyed by the member like a
    /// hash's fields, holding the score's bits (8 bytes, big-endian). A
    /// score change rewrites one row.
    auto write_zset(const std::string& rk, const redis_zset* old, const redis_zset& next) -> void {
        if (old == &next) {
            return;
        }
        using pair = redis_zset::member_index::entry;
        const auto prefix = rk + std::string(persistent_kv_detail::k_member_suffix);
        diff_sorted<pair>(
            entries_of(old != nullptr ? &old->by_member() : nullptr), entries_of(&next.by_member()),
            [&](const pair& e) {
                std::string bits;
                persistent_kv_detail::put_u64(bits, std::bit_cast<std::uint64_t>(e.second));
                _batch->put(column_family::data, prefix + e.first, bits);
            },
            [&](std::string_view member) {
                _batch->erase(column_family::data, prefix + std::string(member));
            });
    }

    /// Writes `next` over `old` (whose first seq is `old_head`) and returns
    /// `next`'s first seq. The new seqs are anchored either at the old head
    /// or at the old tail, whichever rewrites fewer rows: a push or pop at
    /// either end, an `LSET` or an `LTRIM` writes O(1) rows, and an insert
    /// or removal in the middle shifts the shorter side.
    auto write_list(const std::string& rk, const redis_list* old, std::uint64_t old_head,
                    const redis_list& next) -> std::uint64_t {
        if (old == &next) {
            return old_head;
        }
        std::vector<const std::string*> before;
        std::vector<const std::string*> after;
        if (old != nullptr) {
            before.reserve(old->size());
            old->visit(0, old->size() - 1, [&](std::size_t, const std::string& v) {
                before.push_back(&v);
                return true;
            });
        }
        after.reserve(next.size());
        next.visit(0, next.size() - 1, [&](std::size_t, const std::string& v) {
            after.push_back(&v);
            return true;
        });
        const auto n0 = before.size();
        const auto n1 = after.size();
        // Rows to write when element i of `after` lands on the seq where
        // element i + shift of `before` was.
        const auto writes = [&](std::ptrdiff_t shift) {
            std::size_t w = 0;
            for (std::size_t i = 0; i < n1; ++i) {
                const auto at = static_cast<std::ptrdiff_t>(i) + shift;
                if (at < 0 || at >= static_cast<std::ptrdiff_t>(n0) ||
                    *before[static_cast<std::size_t>(at)] != *after[i]) {
                    ++w;
                }
            }
            return w;
        };
        std::uint64_t head = persistent_kv_detail::k_list_origin;
        std::ptrdiff_t shift = 0;
        if (old != nullptr) {
            // Anchored at the head: shift 0. At the tail: the last elements
            // line up.
            const auto tail_shift =
                static_cast<std::ptrdiff_t>(n0) - static_cast<std::ptrdiff_t>(n1);
            shift = writes(tail_shift) < writes(0) ? tail_shift : 0;
            head = old_head + static_cast<std::uint64_t>(shift);
        }
        const auto prefix = rk + std::string(persistent_kv_detail::k_list_suffix);
        for (std::size_t i = 0; i < n1; ++i) {
            const auto at = static_cast<std::ptrdiff_t>(i) + shift;
            if (old == nullptr || at < 0 || at >= static_cast<std::ptrdiff_t>(n0) ||
                *before[static_cast<std::size_t>(at)] != *after[i]) {
                _batch->put(column_family::data, prefix + persistent_kv_detail::list_seq(head + i),
                            *after[i]);
            }
        }
        if (old != nullptr) {
            // Old seqs outside [head, head + n1).
            const auto old_end = old_head + n0;
            const auto new_end = head + n1;
            if (old_head < head) {
                _batch->erase_range(
                    column_family::data,
                    key_range{prefix + persistent_kv_detail::list_seq(old_head),
                              prefix + persistent_kv_detail::list_seq(std::min(head, old_end))});
            }
            if (old_end > new_end) {
                _batch->erase_range(
                    column_family::data,
                    key_range{prefix + persistent_kv_detail::list_seq(std::max(new_end, old_head)),
                              prefix + persistent_kv_detail::list_seq(old_end)});
            }
        }
        return head;
    }

    /// The raw (unescaped) rows of `range` whose key contains `0x00`, with
    /// the namespace stripped. Only strings exist before the gate.
    [[nodiscard]] auto raw_nul_keys(const key_range& range) const
        -> std::vector<std::pair<std::string, std::string>> {
        std::vector<std::pair<std::string, std::string>> found;
        _engine->scan(column_family::data, to_engine(range), scan_direction::forward,
                      [&](std::string_view key, std::string_view stored) {
                          const auto user = key.substr(_ns.size());
                          if (persistent_kv_detail::has_nul(user)) {
                              found.emplace_back(std::string(user), std::string(stored));
                          }
                          return true;
                      });
        return found;
    }

    /// Moves each key of `moving` from its raw row to its escaped one, with
    /// its value (a null entry: the key is gone). Every erase goes before any
    /// put, since one key's escaped form can be another key's raw form
    /// (`"a\0"` escapes to the raw `"a\0\xFF"`), and that other key, having
    /// a NUL byte too, is in `moving` as well.
    auto write_escaped(const std::map<std::string, entry_handle, std::less<>>& moving,
                       write_batch& batch) const -> void {
        for (const auto& [key, entry] : moving) {
            batch.erase(column_family::data, _ns + key);
        }
        for (const auto& [key, entry] : moving) {
            if (entry) {
                batch.put(column_family::data, _ns + persistent_kv_detail::escape_key(key),
                          persistent_kv_detail::encode_value(entry->_expire_at_ms, entry->_value));
            }
        }
    }

    [[nodiscard]] auto bounds_have_nul() const -> bool {
        return persistent_kv_detail::has_nul(_range.start) ||
               (_range.end && persistent_kv_detail::has_nul(*_range.end));
    }

    // ---- the decoded-collection cache --------------------------------------

    auto remember(const std::string& key, loaded l) -> void {
        if (const auto it = _cache.find(key); it != _cache.end()) {
            _cache_bytes -= redis_entry_bytes(*it->second.entry);
            _cache.erase(it);
        }
        if (!l.entry || redis_entry_type(*l.entry) == redis_value_type::string) {
            return;
        }
        const auto size = redis_entry_bytes(*l.entry);
        if (size > k_cache_bytes) {
            return;
        }
        if (_cache_bytes + size > k_cache_bytes) {
            clear_cache();
        }
        _cache_bytes += size;
        _cache.emplace(key, std::move(l));
    }

    /// The store changed other than by an entry: the change feed's effects
    /// before now no longer describe it.
    auto tap_reset() noexcept -> void {
        if (_apply_tap) {
            _apply_tap->on_reset(_meta.applied);
        }
    }

    auto clear_cache() -> void {
        _cache.clear();
        _cache_bytes = 0;
    }

    // ---- scans ---------------------------------------------------------------

    /// The deadline of a string or header row.
    [[nodiscard]] static auto row_expiry(const persistent_kv_detail::parsed_row& row,
                                         std::string_view stored) -> std::uint64_t {
        return row.kind == persistent_kv_detail::row_kind::string
                   ? persistent_kv_detail::value_expiry(stored)
                   : persistent_kv_detail::collection_header::decode(stored).expire_at_ms;
    }

    /// The bytes a string or header row's key counts for.
    [[nodiscard]] static auto row_bytes(const persistent_kv_detail::parsed_row& row,
                                        std::string_view stored) -> std::uint64_t {
        return row.key.size() +
               (row.kind == persistent_kv_detail::row_kind::string
                    ? persistent_kv_detail::value_size(stored)
                    : persistent_kv_detail::collection_header::decode(stored).bytes);
    }

    /// Visits one row per user key (its string or header row) of `range`, in
    /// key order, skipping element rows.
    template<typename F>
    auto for_each_user_row(const key_range& range, bool esc, F&& f) const -> void {
        _engine->scan(column_family::data, to_engine(range), scan_direction::forward,
                      [&](std::string_view key, std::string_view stored) {
                          const auto row =
                              persistent_kv_detail::parse_row(key.substr(_ns.size()), esc);
                          if (row.kind == persistent_kv_detail::row_kind::element) {
                              return true;
                          }
                          return f(row, stored);
                      });
    }

    template<typename F> auto for_each_user_row(F&& f) const -> void {
        require_open();
        for_each_user_row(_range, _meta.level >= k_redis_typed_values_level, std::forward<F>(f));
    }

    auto commit(const write_batch& batch, const persistent_kv_detail::meta_record& next) -> void {
        const auto seq = _engine->write(batch);
        _meta = next;
        _seqs.emplace_back(static_cast<LogIndex>(next.applied), seq);
    }

    /// The applied index, level and command time a split child carries.
    static auto carry_header(persistent_kv_detail::meta_record& m,
                             const persistent_kv_detail::meta_record& from) -> void {
        m.applied = from.applied;
        m.level = from.level;
        m.applied_time = from.applied_time;
        // Every child keeps every stream's position: a copy that commits
        // late in any of them is still a copy.
        m.fences = from.fences;
        // Each child keeps the budget until its leader proposes its own.
        m.oom_budget = from.oom_budget;
    }

    /// Counts the keys, bytes and deadlines of a shard-key range.
    [[nodiscard]] auto count(const key_range& range, bool esc) const
        -> persistent_kv_detail::meta_record {
        persistent_kv_detail::meta_record m;
        for_each_user_row(
            range, esc, [&](const persistent_kv_detail::parsed_row& row, std::string_view stored) {
                m.keys += 1;
                m.bytes += row_bytes(row, stored);
                m.expiring += row_expiry(row, stored) != 0 ? 1 : 0;
                return true;
            });
        return m;
    }

    [[nodiscard]] auto to_engine(const key_range& range) const -> key_range {
        return key_range{_ns + range.start, range.end.has_value()
                                                ? std::optional<std::string>(_ns + *range.end)
                                                : persistent_kv_detail::prefix_successor(_ns)};
    }

    [[nodiscard]] auto engine_range() const -> key_range { return to_engine(_range); }
    [[nodiscard]] auto meta_key() const -> std::string { return _ns + _range.start; }

    auto require_open() const -> void {
        if (_engine == nullptr) {
            throw std::logic_error("persistent_kv_state_machine: used before open()");
        }
    }

    std::string _ns;
    engine_type* _engine = nullptr;
    key_range _range;
    persistent_kv_detail::meta_record _meta;
    mutable LogIndex _durable_floor{};
    /// (applied index, engine sequence) of each batch not yet known durable.
    mutable std::deque<std::pair<LogIndex, engine_sequence>> _seqs;
    /// Keys this entry has already written (a null entry = erased), so later
    /// commands of the same entry read them; cleared at commit.
    std::map<std::string, loaded, std::less<>> _overlay;
    /// The counters, level and command time as the entry being staged has
    /// left them; empty between entries.
    std::optional<persistent_kv_detail::meta_record> _staged;
    /// The batch `stage` is filling, for `enable_format`; null outside it.
    write_batch* _batch = nullptr;
    /// Committed collections, decoded (see the file comment).
    std::map<std::string, loaded, std::less<>> _cache;
    std::shared_ptr<redis_apply_tap> _apply_tap;
    std::size_t _cache_bytes = 0;
};

}  // namespace kythira
