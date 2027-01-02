// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0
#pragma once

/// @file redis_rdb.hpp
/// @brief The RDB value codec and the `DUMP` envelope
///        (.kiro/specs/redis-general-data-types/ task 43, design Component
///        19, Requirement 44.1).
///
/// `redis_rdb_file.hpp` frames whole files and hands out each key as a type
/// byte and a payload: the value's serialization after the type byte, which
/// is also the body of a `DUMP` reply without its footer. This header turns
/// a payload into a value and a value back into a payload, for every type
/// Kythira holds (strings, lists, sets, hashes, sorted sets and streams),
/// and wraps and unwraps
/// the `DUMP` envelope around one.
///
/// ## Decoding
///
/// `rdb_decode_value(format, type, payload)` reads every encoding the
/// reference servers write or still load for those types:
///
/// | type | encoding                                    | written by      |
/// |------|---------------------------------------------|-----------------|
/// | 0    | string (raw, int8/16/32, LZF)               | every version   |
/// | 1    | list of strings                             | before 3.2      |
/// | 2    | set of strings                              | every version   |
/// | 4    | hash of string pairs                        | every version   |
/// | 9    | zipmap hash                                 | before 2.6      |
/// | 10   | ziplist list                                | before 3.2      |
/// | 11   | intset                                      | every version   |
/// | 13   | ziplist hash                                | before 7.0      |
/// | 14   | quicklist of ziplists                       | 3.2 to 6.2      |
/// | 16   | listpack hash                               | 7.0 and later   |
/// | 18   | quicklist 2 (listpack and plain nodes)      | 7.0 and later   |
/// | 3    | sorted set, scores as text                  | before 3.0      |
/// | 5    | sorted set, binary scores (`ZSET_2`)        | every version   |
/// | 12   | ziplist sorted set                          | before 7.0      |
/// | 17   | listpack sorted set                         | 7.0 and later   |
/// | 20   | listpack set                                | 7.2 and later   |
/// | 15   | stream (radix tree of listpacks)            | 5.0 to 6.2      |
/// | 19   | stream, with first/deleted IDs and counts   | 7.0             |
/// | 21   | stream, with consumer active times          | 7.2 and later   |
/// | 22   | Valkey hash with field expiry (`HASH_2`)    | Valkey 9.0      |
/// | 24   | Redis hash with field expiry, table form    | Redis 7.4-8.4   |
/// | 25   | Redis hash with field expiry, listpack form | Redis 7.4-8.4   |
///
/// Every blob (listpack, ziplist, intset, zipmap) is validated as deeply as
/// Redis's `sanitize-dump-payload yes` does: declared sizes and counts
/// match, each listpack back-length and ziplist previous-length is right,
/// intsets are strictly ascending, and a set or hash holding the same
/// member or field twice is refused. Nothing is sized from a count in the
/// input, so a corrupt count runs out of bytes instead of memory.
///
/// A stream's nodes are checked as `streamValidateListpackIntegrity` does
/// in deep mode (master entry, flags, `lp-count` of every entry), and
/// further: node keys and entry IDs rise, each node's live count is right,
/// the length matches and no entry is above the last ID. Deleted entries
/// (Redis's tombstones) are dropped; a type-15 stream gets the metadata
/// Redis gives it on load (entries-added = length, first ID = first entry).
///
/// A JSON document is RedisJSON's module value (7, module id `ReJSON-RL`
/// encoding 3: one string field holding the JSON text); other module
/// values (6, 7), RedisJSON's older encodings and the
/// pre-release field-expiry hashes of the Redis 7.4 release candidates (22
/// and 23 in `REDIS0012`) are refused as `unsupported_type` with the
/// type's name: Kythira does not hold them yet, and a caller (an import
/// job, `RESTORE`) reports the key rather than storing something else.
///
/// ## Encoding
///
/// `rdb_encode_value(value, format)` writes what a reference server of that
/// format would write for the value at its default thresholds, so the
/// target loads it with the encoding it would have chosen itself:
///
/// - strings as `rdbSaveRawString` does (integer forms, LZF over 20 bytes);
/// - lists as quicklist 2: listpack nodes of at most 8 KiB
///   (`list-max-listpack-size -2`), and an element over 8 KiB as a plain
///   node of its own;
/// - sets as an intset when every member is a canonical 64-bit integer and
///   there are at most 512 (`set-max-intset-entries`), as a listpack (RDB
///   11 and later) when there are at most 128 members of at most 64 bytes,
///   otherwise as a plain set;
/// - hashes as a listpack when there are at most 512 fields and every field
///   and value is at most 64 bytes, otherwise as a plain hash; with field
///   expirations, as Redis 7.4+'s types 25/24 or Valkey 9's type 22, and
///   refused (`unsupported_type`) for formats that have no such type;
/// - sorted sets as a listpack when there are at most 128 members of at
///   most 64 bytes (`zset-max-listpack-*`), scores written as Redis 7.2's
///   `zzlInsertAt` writes them (an integral score within +-2^62 as an
///   integer, otherwise its `d2string` text), else as `ZSET_2` with the
///   highest score first, as `rdbSaveObject` walks the skiplist (task 37);
/// - streams as the radix tree of listpacks a stream built by `XADD`
///   alone has at `stream-node-max-bytes 4096` and
///   `stream-node-max-entries 100` (task 39): type 19 for RDB 10, 21
///   after it. Without LZF, the bytes are exactly what Redis 7.2-8.4 and
///   Valkey 7.2-9.0 write for such a stream (`streams.dumps`); Kythira's
///   LZF differs from liblzf's, so compressed nodes differ in bytes only.
///
/// The thresholds only choose an encoding: every server converts a value
/// past its own configured limits on load, so a value encoded for one
/// target loads everywhere its type bytes exist (`rdb_type_portable`).
///
/// ## The DUMP envelope
///
/// A `DUMP` reply is the type byte, the payload, the RDB version as two
/// little-endian bytes, and the CRC64 (Jones, as in `redis_rdb_crc64.hpp`)
/// of everything before it, little-endian. `rdb_dump_wrap` builds one and
/// `rdb_dump_unwrap` checks and splits one. The version names the dialect:
/// 9 to 12 are Redis's (12 is Redis 7.4+, whose types 22-25 are its own),
/// 80 is Valkey 9's. Versions below 9, from 13 to 79 and above 80 are
/// refused as `unsupported_version`, which is what Redis and Valkey
/// answer for versions newer than their own.
///
/// `rdb_dump_default_format` (`REDIS0011`, Redis 7.2) is the one format
/// every pinned Redis and Valkey version restores; it is what a `DUMP`
/// answers unless the caller asks for another.

#include <kythira/redis/redis_rdb_crc64.hpp>
#include <kythira/redis/redis_double_text.hpp>
#include <kythira/redis/redis_rdb_file.hpp>
#include <kythira/redis/redis_stream_value.hpp>

#include <algorithm>
#include <array>
#include <bit>
#include <charconv>
#include <cmath>
#include <cstdlib>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <limits>
#include <map>
#include <optional>
#include <set>
#include <ranges>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace kythira {

// ---------------------------------------------------------------------------
// Values
// ---------------------------------------------------------------------------

/// What an RDB value holds, among the types Kythira stores.
enum class rdb_value_kind : std::uint8_t {
    string,
    list,
    set,
    hash,
    zset,
    stream,
    json,  ///< RedisJSON's `ReJSON-RL` module type (task 49)
};

[[nodiscard]] constexpr auto to_string(rdb_value_kind k) noexcept -> std::string_view {
    switch (k) {
        case rdb_value_kind::string:
            return "string";
        case rdb_value_kind::list:
            return "list";
        case rdb_value_kind::set:
            return "set";
        case rdb_value_kind::hash:
            return "hash";
        case rdb_value_kind::zset:
            return "zset";
        case rdb_value_kind::stream:
            return "stream";
        case rdb_value_kind::json:
            return "ReJSON-RL";
    }
    return "unknown";
}

/// One hash field. `_expire_ms` is the field's absolute expiry in Unix
/// milliseconds, 0 when it has none (Redis 7.4+ and Valkey 9 only).
struct rdb_hash_field {
    std::string _field;
    std::string _value;
    std::int64_t _expire_ms = 0;
    friend auto operator==(const rdb_hash_field&, const rdb_hash_field&) -> bool = default;
};

/// One sorted-set member and its score (never NaN).
struct rdb_zset_member {
    std::string _member;
    double _score = 0;
    friend auto operator==(const rdb_zset_member&, const rdb_zset_member&) -> bool = default;
};

/// One stream entry: its ID and its fields and values, alternating.
struct rdb_stream_entry {
    redis_stream_id _id;
    std::vector<std::string> _fields;
    friend auto operator==(const rdb_stream_entry&, const rdb_stream_entry&) -> bool = default;
};

/// A stream: its live entries in ID order, the metadata Redis keeps
/// beside them, and its consumer groups by name (task 40), each pending
/// entry naming its consumer.
struct rdb_stream {
    std::vector<rdb_stream_entry> _entries;
    redis_stream_id _last_id;
    redis_stream_id _first_id;
    redis_stream_id _max_deleted_id;
    std::uint64_t _entries_added = 0;
    std::map<std::string, redis_stream_group> _groups;
    friend auto operator==(const rdb_stream&, const rdb_stream&) -> bool = default;
};

/// A decoded value. Only the member for `_kind` is used: `_string` for a
/// string, `_elements` for a list (in order) or a set (in the order the
/// server wrote, which carries no meaning), `_fields` for a hash (likewise),
/// `_scored` for a sorted set (in (score, member) order, whatever order the
/// server wrote), `_stream` for a stream, `_string` for a JSON document
/// (its JSON text, as the module saves it).
struct rdb_value {
    rdb_value_kind _kind = rdb_value_kind::string;
    std::string _string;
    std::vector<std::string> _elements;
    std::vector<rdb_hash_field> _fields;
    std::vector<rdb_zset_member> _scored;
    rdb_stream _stream;

    [[nodiscard]] static auto make_string(std::string s) -> rdb_value {
        rdb_value v;
        v._string = std::move(s);
        return v;
    }
    [[nodiscard]] static auto make_list(std::vector<std::string> elements) -> rdb_value {
        rdb_value v;
        v._kind = rdb_value_kind::list;
        v._elements = std::move(elements);
        return v;
    }
    [[nodiscard]] static auto make_set(std::vector<std::string> members) -> rdb_value {
        rdb_value v;
        v._kind = rdb_value_kind::set;
        v._elements = std::move(members);
        return v;
    }
    [[nodiscard]] static auto make_hash(std::vector<rdb_hash_field> fields) -> rdb_value {
        rdb_value v;
        v._kind = rdb_value_kind::hash;
        v._fields = std::move(fields);
        return v;
    }
    [[nodiscard]] static auto make_zset(std::vector<rdb_zset_member> members) -> rdb_value {
        rdb_value v;
        v._kind = rdb_value_kind::zset;
        v._scored = std::move(members);
        return v;
    }

    [[nodiscard]] static auto make_json(std::string text) -> rdb_value {
        rdb_value v;
        v._kind = rdb_value_kind::json;
        v._string = std::move(text);
        return v;
    }

    [[nodiscard]] static auto make_stream(rdb_stream stream) -> rdb_value {
        rdb_value v;
        v._kind = rdb_value_kind::stream;
        v._stream = std::move(stream);
        return v;
    }

    /// Whether any hash field carries an expiry.
    [[nodiscard]] auto has_field_expiry() const noexcept -> bool {
        return std::ranges::any_of(_fields,
                                   [](const rdb_hash_field& f) { return f._expire_ms != 0; });
    }

    friend auto operator==(const rdb_value&, const rdb_value&) -> bool = default;
};

/// A value as a type byte and payload, ready for a file record or a `DUMP`.
struct rdb_encoded_value {
    std::uint8_t _type = rdb_type::string;
    std::string _payload;
    friend auto operator==(const rdb_encoded_value&, const rdb_encoded_value&) -> bool = default;
};

/// The format a `DUMP` answers by default: RDB 11 (Redis 7.2), which every
/// pinned Redis (7.2-8.4) and Valkey (7.2-9.0) version restores.
inline constexpr rdb_format rdb_dump_default_format{rdb_magic::redis, 11};

/// The format `DUMP` answers for `value`: the default, or RDB 12 (Redis
/// 7.4) for a hash with field expirations, which no older format holds
/// (task 42; Valkey 9 holds them too, but under its own types), and for a
/// JSON document, which only Redis 8 (RDB 12, with its JSON module)
/// reads, so the bytes are Redis 8's own.
[[nodiscard]] inline auto rdb_dump_format_for(const rdb_value& value) noexcept -> rdb_format {
    return (value._kind == rdb_value_kind::hash && value.has_field_expiry()) ||
                   value._kind == rdb_value_kind::json
               ? rdb_format{rdb_magic::redis, 12}
               : rdb_dump_default_format;
}

// ---------------------------------------------------------------------------
// Blob codecs: listpack, ziplist, intset, zipmap
// ---------------------------------------------------------------------------

namespace rdb_value_detail {

[[noreturn]] inline void corrupt(const std::string& what) {
    throw rdb_error(rdb_error_kind::corrupt, 0, what);
}

[[nodiscard]] inline auto u8(std::string_view b, std::size_t i) noexcept -> std::uint8_t {
    return static_cast<std::uint8_t>(b[i]);
}

[[nodiscard]] inline auto get_le(std::string_view b, std::size_t at, int n) -> std::uint64_t {
    if (at + static_cast<std::size_t>(n) > b.size()) {
        corrupt("blob ends inside an integer");
    }
    std::uint64_t v = 0;
    for (int i = n - 1; i >= 0; --i) {
        v = (v << 8U) | u8(b, at + static_cast<std::size_t>(i));
    }
    return v;
}

/// Sign-extend the low `bits` bits of `v`.
[[nodiscard]] constexpr auto sign_extend(std::uint64_t v, unsigned bits) noexcept -> std::int64_t {
    if (bits >= 64) {
        return static_cast<std::int64_t>(v);
    }
    const std::uint64_t m = std::uint64_t{1} << (bits - 1U);
    v &= (std::uint64_t{1} << bits) - 1U;
    return static_cast<std::int64_t>((v ^ m) - m);
}

/// The int64 a string spells if Redis's `string2ll` accepts it: canonical
/// decimal, no sign but a leading '-', no leading zeros, no "-0".
[[nodiscard]] inline auto canonical_int64(std::string_view s) noexcept
    -> std::optional<std::int64_t> {
    if (s.empty() || s.size() > 20) {
        return std::nullopt;
    }
    std::int64_t v = 0;
    const auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
    if (ec != std::errc{} || ptr != s.data() + s.size()) {
        return std::nullopt;
    }
    std::array<char, 24> buf{};
    const auto r = std::to_chars(buf.data(), buf.data() + buf.size(), v);
    if (std::string_view(buf.data(), static_cast<std::size_t>(r.ptr - buf.data())) != s) {
        return std::nullopt;
    }
    return v;
}

// --- listpack --------------------------------------------------------------

inline constexpr std::size_t lp_header = 6;
inline constexpr std::uint8_t lp_eof = 0xff;
inline constexpr std::uint16_t lp_unknown_count = 0xffff;

/// Bytes `lpEncodeBacklen` writes for an entry of `l` bytes, into `out`.
inline auto lp_backlen(std::uint64_t l, std::array<std::uint8_t, 5>& out) -> std::size_t {
    if (l <= 127) {
        out[0] = static_cast<std::uint8_t>(l);
        return 1;
    }
    if (l < 16383) {
        out[0] = static_cast<std::uint8_t>(l >> 7U);
        out[1] = static_cast<std::uint8_t>((l & 127U) | 128U);
        return 2;
    }
    if (l < 2097151) {
        out[0] = static_cast<std::uint8_t>(l >> 14U);
        out[1] = static_cast<std::uint8_t>(((l >> 7U) & 127U) | 128U);
        out[2] = static_cast<std::uint8_t>((l & 127U) | 128U);
        return 3;
    }
    if (l < 268435455) {
        out[0] = static_cast<std::uint8_t>(l >> 21U);
        out[1] = static_cast<std::uint8_t>(((l >> 14U) & 127U) | 128U);
        out[2] = static_cast<std::uint8_t>(((l >> 7U) & 127U) | 128U);
        out[3] = static_cast<std::uint8_t>((l & 127U) | 128U);
        return 4;
    }
    out[0] = static_cast<std::uint8_t>(l >> 28U);
    out[1] = static_cast<std::uint8_t>(((l >> 21U) & 127U) | 128U);
    out[2] = static_cast<std::uint8_t>(((l >> 14U) & 127U) | 128U);
    out[3] = static_cast<std::uint8_t>(((l >> 7U) & 127U) | 128U);
    out[4] = static_cast<std::uint8_t>((l & 127U) | 128U);
    return 5;
}

/// Every entry of a listpack, integers printed in decimal.
[[nodiscard]] inline auto listpack_entries(std::string_view b) -> std::vector<std::string> {
    if (b.size() < lp_header + 1) {
        corrupt("listpack shorter than its header");
    }
    if (get_le(b, 0, 4) != b.size()) {
        corrupt("listpack total length does not match its bytes");
    }
    const auto declared = static_cast<std::uint16_t>(get_le(b, 4, 2));
    std::vector<std::string> out;
    std::size_t pos = lp_header;
    const auto need = [&](std::size_t n) {
        if (n > b.size() - pos) {
            corrupt("listpack entry runs past its end");
        }
    };
    for (;;) {
        need(1);
        const std::uint8_t e = u8(b, pos);
        if (e == lp_eof) {
            if (pos != b.size() - 1) {
                corrupt("bytes after the listpack terminator");
            }
            break;
        }
        const std::size_t start = pos;
        const auto take_string = [&](std::size_t header, std::uint64_t len) {
            need(header);
            pos += header;
            if (len > b.size() - pos) {
                corrupt("listpack string runs past its end");
            }
            out.emplace_back(b.substr(pos, static_cast<std::size_t>(len)));
            pos += static_cast<std::size_t>(len);
        };
        const auto take_int = [&](std::size_t bytes, unsigned bits) {
            need(1 + bytes);
            const auto v = sign_extend(get_le(b, pos + 1, static_cast<int>(bytes)), bits);
            out.push_back(std::to_string(v));
            pos += 1 + bytes;
        };
        if ((e & 0x80U) == 0) {
            out.push_back(std::to_string(e & 0x7fU));
            pos += 1;
        } else if ((e & 0xc0U) == 0x80) {
            take_string(1, e & 0x3fU);
        } else if ((e & 0xe0U) == 0xc0) {
            need(2);
            const std::uint64_t uv = (std::uint64_t{e & 0x1fU} << 8U) | u8(b, pos + 1);
            out.push_back(std::to_string(sign_extend(uv, 13)));
            pos += 2;
        } else if ((e & 0xf0U) == 0xe0) {
            need(2);
            take_string(2, (std::uint64_t{e & 0x0fU} << 8U) | u8(b, pos + 1));
        } else if (e == 0xf0) {
            need(5);
            take_string(5, get_le(b, pos + 1, 4));
        } else if (e == 0xf1) {
            take_int(2, 16);
        } else if (e == 0xf2) {
            take_int(3, 24);
        } else if (e == 0xf3) {
            take_int(4, 32);
        } else if (e == 0xf4) {
            take_int(8, 64);
        } else {
            corrupt("unknown listpack entry encoding");
        }
        std::array<std::uint8_t, 5> bl{};
        const std::size_t n = lp_backlen(pos - start, bl);
        need(n);
        for (std::size_t i = 0; i < n; ++i) {
            if (u8(b, pos + i) != bl[i]) {
                corrupt("listpack back-length does not match its entry");
            }
        }
        pos += n;
    }
    if (declared != lp_unknown_count && declared != out.size()) {
        corrupt("listpack count does not match its entries");
    }
    return out;
}

/// Builds a listpack the way `lpAppend` does.
class listpack_builder {
public:
    listpack_builder() { _bytes.assign(lp_header, '\0'); }

    void append(std::string_view s) {
        const std::size_t start = _bytes.size();
        if (const auto v = canonical_int64(s)) {
            append_int(*v);
        } else if (s.size() < 64) {
            _bytes.push_back(static_cast<char>(0x80U | s.size()));
            _bytes.append(s);
        } else if (s.size() < 4096) {
            _bytes.push_back(static_cast<char>(0xe0U | (s.size() >> 8U)));
            _bytes.push_back(static_cast<char>(s.size() & 0xffU));
            _bytes.append(s);
        } else {
            _bytes.push_back(static_cast<char>(0xf0));
            rdb_detail::put_le(_bytes, s.size(), 4);
            _bytes.append(s);
        }
        std::array<std::uint8_t, 5> bl{};
        const std::size_t n = lp_backlen(_bytes.size() - start, bl);
        _bytes.append(reinterpret_cast<const char*>(bl.data()), n);
        ++_count;
    }

    /// Bytes the listpack would have with `s` appended (for node splitting).
    [[nodiscard]] auto size() const noexcept -> std::size_t { return _bytes.size() + 1; }
    [[nodiscard]] auto count() const noexcept -> std::size_t { return _count; }

    [[nodiscard]] auto finish() && -> std::string {
        _bytes.push_back(static_cast<char>(lp_eof));
        const std::uint64_t total = _bytes.size();
        for (int i = 0; i < 4; ++i) {
            _bytes[static_cast<std::size_t>(i)] =
                static_cast<char>((total >> (8U * static_cast<unsigned>(i))) & 0xffU);
        }
        const std::uint64_t count = _count < lp_unknown_count ? _count : lp_unknown_count;
        _bytes[4] = static_cast<char>(count & 0xffU);
        _bytes[5] = static_cast<char>((count >> 8U) & 0xffU);
        return std::move(_bytes);
    }

private:
    void append_int(std::int64_t v) {
        if (v >= 0 && v <= 127) {
            _bytes.push_back(static_cast<char>(v));
        } else if (v >= -4096 && v <= 4095) {
            const auto uv = static_cast<std::uint64_t>(v) & 0x1fffU;
            _bytes.push_back(static_cast<char>(0xc0U | (uv >> 8U)));
            _bytes.push_back(static_cast<char>(uv & 0xffU));
        } else if (v >= -32768 && v <= 32767) {
            _bytes.push_back(static_cast<char>(0xf1));
            rdb_detail::put_le(_bytes, static_cast<std::uint64_t>(v), 2);
        } else if (v >= -8388608 && v <= 8388607) {
            _bytes.push_back(static_cast<char>(0xf2));
            rdb_detail::put_le(_bytes, static_cast<std::uint64_t>(v), 3);
        } else if (v >= std::numeric_limits<std::int32_t>::min() &&
                   v <= std::numeric_limits<std::int32_t>::max()) {
            _bytes.push_back(static_cast<char>(0xf3));
            rdb_detail::put_le(_bytes, static_cast<std::uint64_t>(v), 4);
        } else {
            _bytes.push_back(static_cast<char>(0xf4));
            rdb_detail::put_le(_bytes, static_cast<std::uint64_t>(v), 8);
        }
    }

    std::string _bytes;
    std::size_t _count = 0;
};

// --- ziplist (read only: no reference version writes one since 7.0) --------

[[nodiscard]] inline auto ziplist_entries(std::string_view b) -> std::vector<std::string> {
    constexpr std::size_t header = 10;
    if (b.size() < header + 1) {
        corrupt("ziplist shorter than its header");
    }
    if (get_le(b, 0, 4) != b.size()) {
        corrupt("ziplist total length does not match its bytes");
    }
    const std::uint64_t tail = get_le(b, 4, 4);
    const auto declared = static_cast<std::uint16_t>(get_le(b, 8, 2));
    std::vector<std::string> out;
    std::size_t pos = header;
    std::size_t last_start = header;
    std::size_t prev_len = 0;
    const auto need = [&](std::size_t n) {
        if (n > b.size() - pos) {
            corrupt("ziplist entry runs past its end");
        }
    };
    for (;;) {
        need(1);
        if (u8(b, pos) == 0xff) {
            if (pos != b.size() - 1) {
                corrupt("bytes after the ziplist terminator");
            }
            break;
        }
        const std::size_t start = pos;
        std::size_t prev = u8(b, pos);
        if (prev < 254) {
            pos += 1;
        } else if (prev == 254) {
            need(5);
            prev = static_cast<std::size_t>(get_le(b, pos + 1, 4));
            pos += 5;
        } else {
            corrupt("invalid ziplist previous-entry length");
        }
        if (prev != prev_len) {
            corrupt("ziplist previous-entry length does not match");
        }
        need(1);
        const std::uint8_t enc = u8(b, pos);
        const auto take_string = [&](std::size_t header_len, std::uint64_t len) {
            need(header_len);
            pos += header_len;
            if (len > b.size() - pos) {
                corrupt("ziplist string runs past its end");
            }
            out.emplace_back(b.substr(pos, static_cast<std::size_t>(len)));
            pos += static_cast<std::size_t>(len);
        };
        const auto take_int = [&](std::size_t bytes, unsigned bits) {
            need(1 + bytes);
            out.push_back(
                std::to_string(sign_extend(get_le(b, pos + 1, static_cast<int>(bytes)), bits)));
            pos += 1 + bytes;
        };
        switch (enc >> 6U) {
            case 0:
                take_string(1, enc & 0x3fU);
                break;
            case 1:
                need(2);
                take_string(2, (std::uint64_t{enc & 0x3fU} << 8U) | u8(b, pos + 1));
                break;
            case 2:
                if (enc != 0x80) {
                    corrupt("invalid ziplist string encoding");
                }
                need(5);
                take_string(5, (std::uint64_t{u8(b, pos + 1)} << 24U) |
                                   (std::uint64_t{u8(b, pos + 2)} << 16U) |
                                   (std::uint64_t{u8(b, pos + 3)} << 8U) | u8(b, pos + 4));
                break;
            default:
                if (enc == 0xc0) {
                    take_int(2, 16);
                } else if (enc == 0xd0) {
                    take_int(4, 32);
                } else if (enc == 0xe0) {
                    take_int(8, 64);
                } else if (enc == 0xf0) {
                    take_int(3, 24);
                } else if (enc == 0xfe) {
                    take_int(1, 8);
                } else if (enc >= 0xf1 && enc <= 0xfd) {
                    out.push_back(std::to_string((enc & 0x0fU) - 1U));
                    pos += 1;
                } else {
                    corrupt("invalid ziplist integer encoding");
                }
                break;
        }
        last_start = start;
        prev_len = pos - start;
    }
    if (tail != last_start) {
        corrupt("ziplist tail offset does not match its last entry");
    }
    if (declared != 0xffff && declared != out.size()) {
        corrupt("ziplist count does not match its entries");
    }
    return out;
}

// --- intset ----------------------------------------------------------------

[[nodiscard]] inline auto intset_members(std::string_view b) -> std::vector<std::string> {
    if (b.size() < 8) {
        corrupt("intset shorter than its header");
    }
    const std::uint64_t width = get_le(b, 0, 4);
    if (width != 2 && width != 4 && width != 8) {
        corrupt("invalid intset encoding");
    }
    const std::uint64_t count = get_le(b, 4, 4);
    if (count == 0 || (b.size() - 8) / width != count || (b.size() - 8) % width != 0) {
        corrupt("intset length does not match its bytes");
    }
    std::vector<std::string> out;
    out.reserve(static_cast<std::size_t>(count));
    std::optional<std::int64_t> prev;
    for (std::uint64_t i = 0; i < count; ++i) {
        const auto v =
            sign_extend(get_le(b, static_cast<std::size_t>(8 + i * width), static_cast<int>(width)),
                        static_cast<unsigned>(width * 8));
        if (prev && v <= *prev) {
            corrupt("intset members are not strictly ascending");
        }
        prev = v;
        out.push_back(std::to_string(v));
    }
    return out;
}

[[nodiscard]] inline auto make_intset(std::vector<std::int64_t> values) -> std::string {
    std::ranges::sort(values);
    std::uint64_t width = 2;
    for (const auto v : values) {
        if (v < std::numeric_limits<std::int32_t>::min() ||
            v > std::numeric_limits<std::int32_t>::max()) {
            width = 8;
        } else if ((v < std::numeric_limits<std::int16_t>::min() ||
                    v > std::numeric_limits<std::int16_t>::max()) &&
                   width < 4) {
            width = 4;
        }
    }
    std::string out;
    rdb_detail::put_le(out, width, 4);
    rdb_detail::put_le(out, values.size(), 4);
    for (const auto v : values) {
        rdb_detail::put_le(out, static_cast<std::uint64_t>(v), static_cast<int>(width));
    }
    return out;
}

// --- zipmap (read only: Redis 2.4 and earlier) ------------------------------

[[nodiscard]] inline auto zipmap_fields(std::string_view b) -> std::vector<rdb_hash_field> {
    if (b.size() < 2) {
        corrupt("zipmap shorter than its header");
    }
    const std::uint8_t declared = u8(b, 0);
    std::size_t pos = 1;
    const auto need = [&](std::size_t n) {
        if (n > b.size() - pos) {
            corrupt("zipmap entry runs past its end");
        }
    };
    const auto length = [&]() -> std::size_t {
        need(1);
        const std::uint8_t l = u8(b, pos);
        if (l < 254) {
            pos += 1;
            return l;
        }
        if (l == 254) {
            need(5);
            const auto v = static_cast<std::size_t>(get_le(b, pos + 1, 4));
            pos += 5;
            return v;
        }
        corrupt("invalid zipmap length");
    };
    const auto bytes = [&](std::size_t n) {
        need(n);
        std::string s(b.substr(pos, n));
        pos += n;
        return s;
    };
    std::vector<rdb_hash_field> out;
    for (;;) {
        need(1);
        if (u8(b, pos) == 0xff) {
            if (pos != b.size() - 1) {
                corrupt("bytes after the zipmap terminator");
            }
            break;
        }
        rdb_hash_field f;
        f._field = bytes(length());
        const std::size_t vlen = length();
        need(1);
        const std::size_t free = u8(b, pos);
        pos += 1;
        f._value = bytes(vlen);
        need(free);
        pos += free;
        out.push_back(std::move(f));
    }
    if (declared < 254 && declared != out.size()) {
        corrupt("zipmap count does not match its entries");
    }
    return out;
}

// --- shared checks ---------------------------------------------------------

inline void refuse_duplicate_members(const std::vector<std::string>& members) {
    std::set<std::string_view> seen;
    for (const auto& m : members) {
        if (!seen.insert(m).second) {
            corrupt("set holds the same member twice");
        }
    }
}

inline void refuse_duplicate_fields(const std::vector<rdb_hash_field>& fields) {
    std::set<std::string_view> seen;
    for (const auto& f : fields) {
        if (!seen.insert(f._field).second) {
            corrupt("hash holds the same field twice");
        }
    }
}

inline void refuse_duplicate_scored(const std::vector<rdb_zset_member>& members) {
    std::vector<std::string_view> names;
    names.reserve(members.size());
    for (const auto& m : members) {
        names.emplace_back(m._member);
    }
    std::ranges::sort(names);
    if (std::ranges::adjacent_find(names) != names.end()) {
        corrupt("duplicate sorted set member");
    }
}

/// A score Redis wrote as text (a listpack or ziplist entry, or type 3):
/// all of it a `strtod` number, never NaN.
[[nodiscard]] inline auto text_score(std::string_view text) -> double {
    const std::string s(text);
    char* end = nullptr;
    const double v = std::strtod(s.c_str(), &end);
    if (s.empty() || end != s.c_str() + s.size() || std::isnan(v)) {
        corrupt("sorted set score is not a number");
    }
    return v;
}

/// Alternating member and score entries (a listpack or ziplist zset).
[[nodiscard]] inline auto pairs_to_scored(std::vector<std::string> flat)
    -> std::vector<rdb_zset_member> {
    if (flat.size() % 2 != 0) {
        corrupt("sorted set blob with an odd number of entries");
    }
    std::vector<rdb_zset_member> out;
    out.reserve(flat.size() / 2);
    for (std::size_t i = 0; i < flat.size(); i += 2) {
        out.push_back({std::move(flat[i]), text_score(flat[i + 1])});
    }
    return out;
}

[[nodiscard]] inline auto pairs_to_fields(std::vector<std::string> flat)
    -> std::vector<rdb_hash_field> {
    if (flat.size() % 2 != 0) {
        corrupt("hash blob holds an odd number of entries");
    }
    std::vector<rdb_hash_field> out;
    out.reserve(flat.size() / 2);
    for (std::size_t i = 0; i < flat.size(); i += 2) {
        out.push_back({std::move(flat[i]), std::move(flat[i + 1]), 0});
    }
    return out;
}

/// An RDB string from the cursor, within the payload's own bound.
[[nodiscard]] inline auto read_string(rdb_detail::cursor& c, std::uint64_t max) -> std::string {
    return c.string(max);
}

/// A count that cannot claim more items than there are bytes left.
[[nodiscard]] inline auto read_count(rdb_detail::cursor& c, std::size_t payload_size,
                                     std::uint64_t per_item_min) -> std::uint64_t {
    const std::uint64_t n = c.length();
    const std::uint64_t left = payload_size - c.offset();
    if (per_item_min > 0 && n > left / per_item_min) {
        c.fail(rdb_error_kind::corrupt, "count larger than the payload can hold");
    }
    return n;
}

// --- streams -----------------------------------------------------------------

inline constexpr std::int64_t stream_flag_deleted = 1;
inline constexpr std::int64_t stream_flag_samefields = 2;

/// A stream ID from a radix-tree node key: 16 bytes, ms then seq, each big
/// endian (streamDecodeID).
[[nodiscard]] inline auto stream_node_id(std::string_view key) -> redis_stream_id {
    if (key.size() != 16) {
        corrupt("stream node key is not the size of a stream ID");
    }
    redis_stream_id id;
    for (std::size_t i = 0; i < 8; ++i) {
        id._ms = (id._ms << 8U) | u8(key, i);
        id._seq = (id._seq << 8U) | u8(key, 8 + i);
    }
    return id;
}

/// The node key for `id` (streamEncodeID).
[[nodiscard]] inline auto stream_node_key(redis_stream_id id) -> std::string {
    std::string key(16, '\0');
    for (std::size_t i = 0; i < 8; ++i) {
        const auto shift = 8U * static_cast<unsigned>(7 - i);
        key[i] = static_cast<char>((id._ms >> shift) & 0xffU);
        key[8 + i] = static_cast<char>((id._seq >> shift) & 0xffU);
    }
    return key;
}

/// What Redis counts as a group's entries-read when a type 15 stream,
/// which does not carry it, loads (streamEstimateDistanceFromFirstEverEntry).
[[nodiscard]] inline auto stream_estimated_entries_read(const rdb_stream& st, redis_stream_id id)
    -> std::int64_t {
    const auto added = static_cast<std::int64_t>(st._entries_added);
    const auto length = static_cast<std::int64_t>(st._entries.size());
    if (st._entries_added == 0) {
        return 0;
    }
    if (length == 0 && id <= st._last_id) {
        return added;
    }
    if (!id.zero() && id < st._max_deleted_id) {
        return redis_stream_group::k_invalid_entries_read;
    }
    if (id == st._last_id) {
        return added;
    }
    if (id > st._last_id) {
        return redis_stream_group::k_invalid_entries_read;
    }
    if (st._max_deleted_id.zero() || st._max_deleted_id < st._first_id) {
        if (id < st._first_id) {
            return added - length;
        }
        if (id == st._first_id) {
            return added - length + 1;
        }
    }
    return redis_stream_group::k_invalid_entries_read;
}

/// A stream's consumer groups as rdbLoadObject reads them: per group its
/// name, last ID, entries-read (from type 19), the group's pending
/// entries (the raw ID, delivery time and count), then its consumers
/// (name, seen time, active time from type 21, and the raw IDs of the
/// pending entries it owns). Every pending entry must have one owner, as
/// Redis's deep integrity check requires.
inline void read_stream_groups(rdb_detail::cursor& c, std::size_t payload_size, std::uint64_t max,
                               std::uint8_t type, rdb_stream& st) {
    const auto raw_id = [&] {
        std::string raw;
        c.bytes(16, &raw);
        return stream_node_id(raw);
    };
    const auto millis = [&] { return static_cast<std::int64_t>(c.le(8)); };
    for (auto groups = read_count(c, payload_size, 3); groups > 0; --groups) {
        auto name = read_string(c, max);
        redis_stream_group g;
        g._last_id._ms = c.length();
        g._last_id._seq = c.length();
        g._entries_read = type == rdb_type::stream_listpacks
                              ? stream_estimated_entries_read(st, g._last_id)
                              : static_cast<std::int64_t>(c.length());
        for (auto n = read_count(c, payload_size, 18); n > 0; --n) {
            const auto id = raw_id();
            redis_stream_nack nack;
            nack._delivery_time = millis();
            nack._delivery_count = c.length();
            if (!g._pel.emplace(id, std::move(nack)).second) {
                corrupt("duplicate pending entry in a stream consumer group");
            }
        }
        for (auto n = read_count(c, payload_size, 10); n > 0; --n) {
            auto consumer = read_string(c, max);
            redis_stream_consumer k;
            k._seen_time = millis();
            k._active_time = type == rdb_type::stream_listpacks_3 ? millis() : k._seen_time;
            for (auto owned = read_count(c, payload_size, 16); owned > 0; --owned) {
                const auto it = g._pel.find(raw_id());
                if (it == g._pel.end()) {
                    corrupt("consumer entry not found in the group's pending entries");
                }
                if (!it->second._consumer.empty()) {
                    corrupt("pending entry owned by two consumers");
                }
                it->second._consumer = consumer;
            }
            if (!g._consumers.emplace(std::move(consumer), k).second) {
                corrupt("duplicate stream consumer");
            }
        }
        for (const auto& [id, nack] : g._pel) {
            if (nack._consumer.empty()) {
                corrupt("pending entry without a consumer");
            }
        }
        if (!st._groups.emplace(std::move(name), std::move(g)).second) {
            corrupt("duplicate stream consumer group name");
        }
    }
}

/// Appends the live entries of one stream node (a listpack whose master
/// entry ID is `master`) to `out`, checking the node as Redis's
/// `streamValidateListpackIntegrity` does in deep mode, and further that
/// the count of live entries is right and every ID rises.
inline void stream_node_entries(std::string_view blob, redis_stream_id master,
                                std::vector<rdb_stream_entry>& out) {
    const auto lp = listpack_entries(blob);
    if (lp.empty()) {
        corrupt("empty listpack inside stream");
    }
    std::size_t at = 0;
    const auto next = [&]() -> const std::string& {
        if (at >= lp.size()) {
            corrupt("stream listpack ends inside an entry");
        }
        return lp[at++];
    };
    const auto integer = [&](std::int64_t least) {
        const auto v = canonical_int64(next());
        if (!v || *v < least) {
            corrupt("stream listpack holds an invalid integer");
        }
        return *v;
    };
    const auto count = integer(0);
    const auto deleted = integer(0);
    const auto master_fields = integer(0);
    std::vector<std::string> names;
    for (std::int64_t i = 0; i < master_fields; ++i) {
        names.push_back(next());
    }
    if (integer(0) != 0) {
        corrupt("stream master entry lacks its zero terminator");
    }
    std::int64_t live = 0;
    for (std::int64_t k = 0; k < count + deleted; ++k) {
        const auto flags = integer(0);
        if (flags > (stream_flag_deleted | stream_flag_samefields)) {
            corrupt("stream entry has unknown flags");
        }
        // Deltas are signed in the listpack and wrap like Redis's uint64
        // arithmetic.
        const redis_stream_id id{
            master._ms +
                static_cast<std::uint64_t>(integer(std::numeric_limits<std::int64_t>::min())),
            master._seq +
                static_cast<std::uint64_t>(integer(std::numeric_limits<std::int64_t>::min()))};
        rdb_stream_entry e;
        e._id = id;
        std::int64_t fields = master_fields;
        std::int64_t extra = 3;
        if ((flags & stream_flag_samefields) != 0) {
            for (const auto& name : names) {
                e._fields.push_back(name);
                e._fields.push_back(next());
            }
        } else {
            fields = integer(0);
            for (std::int64_t i = 0; i < 2 * fields; ++i) {
                e._fields.push_back(next());
            }
            extra += fields + 1;
        }
        if (integer(0) != fields + extra) {
            corrupt("stream entry lp-count does not match its entry");
        }
        if ((flags & stream_flag_deleted) != 0) {
            continue;
        }
        if (e._fields.empty()) {
            corrupt("stream entry without fields");
        }
        if (!out.empty() && out.back()._id >= id) {
            corrupt("stream entries out of ID order");
        }
        ++live;
        out.push_back(std::move(e));
    }
    if (at != lp.size()) {
        corrupt("bytes after the stream node's entries");
    }
    if (live != count) {
        corrupt("stream node count does not match its live entries");
    }
}

/// Bytes one element adds to a listpack (its encoding and back-length).
[[nodiscard]] inline auto listpack_element_bytes(std::string_view s) -> std::size_t {
    listpack_builder one;
    one.append(s);
    return one.size() - lp_header - 1;
}

}  // namespace rdb_value_detail

// ---------------------------------------------------------------------------
// Decoding
// ---------------------------------------------------------------------------

/// Limits on a decoded value (an import job or `RESTORE` passes its own).
struct rdb_value_limits {
    /// Longest single string (a string value, element, member, field or
    /// value, or a blob before it is parsed).
    std::uint64_t _max_string_bytes = 512ULL * 1024ULL * 1024ULL;
};

/// The value a payload of `type` in format `f` holds. Throws `rdb_error`:
/// `unsupported_type` for a type the format does not define or Kythira does
/// not hold (the message names it), `corrupt` for anything malformed,
/// including bytes after the value.
[[nodiscard]] inline auto rdb_decode_value(rdb_format f, std::uint8_t type,
                                           std::string_view payload, rdb_value_limits limits = {})
    -> rdb_value {
    using namespace rdb_type;
    using namespace rdb_value_detail;
    if (!rdb_type_known(f, type)) {
        throw rdb_error(rdb_error_kind::unsupported_type, 0,
                        "type " + std::to_string(type) + " is not defined in RDB version " +
                            std::to_string(f._version));
    }
    const bool valkey = f._magic == rdb_magic::valkey;
    rdb_memory_source src(payload);
    rdb_detail::cursor c(src, 0);
    const std::uint64_t max = limits._max_string_bytes;
    rdb_value v;
    const auto refuse = [&] {
        throw rdb_error(rdb_error_kind::unsupported_type, 0,
                        "Kythira does not hold " + std::string(rdb_type_name(f, type)) +
                            " values (type " + std::to_string(type) + ")");
    };
    switch (type) {
        case string:
            v = rdb_value::make_string(read_string(c, max));
            break;
        case list:
        case set: {
            std::vector<std::string> items;
            for (auto n = read_count(c, payload.size(), 1); n > 0; --n) {
                items.push_back(read_string(c, max));
            }
            if (type == set) {
                if (items.empty()) {
                    corrupt("empty set");
                }
                refuse_duplicate_members(items);
                v = rdb_value::make_set(std::move(items));
            } else {
                v = rdb_value::make_list(std::move(items));
            }
            break;
        }
        case hash: {
            std::vector<rdb_hash_field> fields;
            for (auto n = read_count(c, payload.size(), 2); n > 0; --n) {
                rdb_hash_field fld;
                fld._field = read_string(c, max);
                fld._value = read_string(c, max);
                fields.push_back(std::move(fld));
            }
            v = rdb_value::make_hash(std::move(fields));
            break;
        }
        case zset:
        case zset_2: {
            std::vector<rdb_zset_member> members;
            for (auto n = read_count(c, payload.size(), 2); n > 0; --n) {
                rdb_zset_member m;
                m._member = read_string(c, max);
                if (type == zset_2) {
                    m._score = std::bit_cast<double>(c.le(8));
                    if (std::isnan(m._score)) {
                        corrupt("sorted set score is NaN");
                    }
                } else {
                    // rdbLoadDoubleValue: a length byte, 253-255 for NaN
                    // and the infinities.
                    const auto len = c.byte();
                    if (len == 253) {
                        corrupt("sorted set score is NaN");
                    }
                    if (len == 254 || len == 255) {
                        m._score = len == 254 ? std::numeric_limits<double>::infinity()
                                              : -std::numeric_limits<double>::infinity();
                    } else {
                        std::string text;
                        for (unsigned i = 0; i < len; ++i) {
                            text.push_back(static_cast<char>(c.byte()));
                        }
                        m._score = text_score(text);
                    }
                }
                members.push_back(std::move(m));
            }
            v = rdb_value::make_zset(std::move(members));
            break;
        }
        case zset_ziplist:
            v = rdb_value::make_zset(pairs_to_scored(ziplist_entries(read_string(c, max))));
            break;
        case zset_listpack:
            v = rdb_value::make_zset(pairs_to_scored(listpack_entries(read_string(c, max))));
            break;
        case hash_zipmap:
            v = rdb_value::make_hash(zipmap_fields(read_string(c, max)));
            break;
        case list_ziplist:
            v = rdb_value::make_list(ziplist_entries(read_string(c, max)));
            break;
        case set_intset:
            v = rdb_value::make_set(intset_members(read_string(c, max)));
            break;
        case hash_ziplist:
            v = rdb_value::make_hash(pairs_to_fields(ziplist_entries(read_string(c, max))));
            break;
        case hash_listpack:
            v = rdb_value::make_hash(pairs_to_fields(listpack_entries(read_string(c, max))));
            break;
        case set_listpack: {
            auto members = listpack_entries(read_string(c, max));
            if (members.empty()) {
                corrupt("empty set listpack");
            }
            refuse_duplicate_members(members);
            v = rdb_value::make_set(std::move(members));
            break;
        }
        case list_quicklist: {
            std::vector<std::string> items;
            for (auto n = read_count(c, payload.size(), 1); n > 0; --n) {
                auto node = ziplist_entries(read_string(c, max));
                if (node.empty()) {
                    corrupt("empty quicklist node");
                }
                std::ranges::move(node, std::back_inserter(items));
            }
            v = rdb_value::make_list(std::move(items));
            break;
        }
        case list_quicklist_2: {
            std::vector<std::string> items;
            for (auto n = read_count(c, payload.size(), 2); n > 0; --n) {
                const std::uint64_t container = c.length();
                if (container == 1) {  // plain: the element itself
                    items.push_back(read_string(c, max));
                } else if (container == 2) {  // packed: a listpack
                    auto node = listpack_entries(read_string(c, max));
                    if (node.empty()) {
                        corrupt("empty quicklist node");
                    }
                    std::ranges::move(node, std::back_inserter(items));
                } else {
                    corrupt("invalid quicklist container");
                }
            }
            v = rdb_value::make_list(std::move(items));
            break;
        }
        default:
            break;
    }
    if (valkey && type == valkey_hash_2) {
        // Count, then field, value and an 8-byte little-endian expiry in Unix
        // ms (-1: none) per field.
        std::vector<rdb_hash_field> fields;
        for (auto n = read_count(c, payload.size(), 10); n > 0; --n) {
            rdb_hash_field fld;
            fld._field = read_string(c, max);
            fld._value = read_string(c, max);
            const auto exp = static_cast<std::int64_t>(c.le(8));
            if (exp < -1 || exp == 0) {
                corrupt("invalid hash field expiry");
            }
            fld._expire_ms = exp == -1 ? 0 : exp;
            fields.push_back(std::move(fld));
        }
        v = rdb_value::make_hash(std::move(fields));
    } else if (!valkey && type == redis_hash_listpack_ex) {
        // Minimum expiry, then a listpack of (field, value, ttl) with ttl the
        // absolute expiry in ms or 0 (HASH_LP_NO_TTL).
        (void)c.le(8);
        auto flat = listpack_entries(read_string(c, max));
        if (flat.size() % 3 != 0 || flat.empty()) {
            corrupt("hash listpack with field expiry is not field/value/ttl triples");
        }
        std::vector<rdb_hash_field> fields;
        for (std::size_t i = 0; i < flat.size(); i += 3) {
            const auto ttl = canonical_int64(flat[i + 2]);
            if (!ttl || *ttl < 0) {
                corrupt("invalid hash field expiry");
            }
            fields.push_back({std::move(flat[i]), std::move(flat[i + 1]), *ttl});
        }
        v = rdb_value::make_hash(std::move(fields));
    } else if (!valkey && type == redis_hash_metadata) {
        // Minimum expiry, count, then per field its expiry relative to the
        // minimum plus one (0: none), field and value.
        const auto min_expire = static_cast<std::int64_t>(c.le(8));
        std::vector<rdb_hash_field> fields;
        for (auto n = read_count(c, payload.size(), 3); n > 0; --n) {
            const std::uint64_t ttl = c.length();
            rdb_hash_field fld;
            fld._field = read_string(c, max);
            fld._value = read_string(c, max);
            if (ttl != 0) {
                if (min_expire <= 0 ||
                    ttl - 1 > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max() -
                                                         min_expire)) {
                    corrupt("invalid hash field expiry");
                }
                fld._expire_ms = min_expire + static_cast<std::int64_t>(ttl - 1);
            }
            fields.push_back(std::move(fld));
        }
        v = rdb_value::make_hash(std::move(fields));
    } else if (type == stream_listpacks || type == stream_listpacks_2 ||
               type == stream_listpacks_3) {
        // rdbLoadObject: the radix tree's nodes (key, listpack), then the
        // length, the last ID and, from type 19, the first ID, the largest
        // deleted ID and entries-added, then the consumer groups.
        rdb_stream st;
        std::optional<redis_stream_id> prev_node;
        for (auto n = read_count(c, payload.size(), 2); n > 0; --n) {
            const auto master = stream_node_id(read_string(c, max));
            if (prev_node && *prev_node >= master) {
                corrupt("stream nodes out of ID order");
            }
            prev_node = master;
            stream_node_entries(read_string(c, max), master, st._entries);
        }
        const std::uint64_t length = c.length();
        st._last_id._ms = c.length();
        st._last_id._seq = c.length();
        if (type != stream_listpacks) {
            st._first_id._ms = c.length();
            st._first_id._seq = c.length();
            st._max_deleted_id._ms = c.length();
            st._max_deleted_id._seq = c.length();
            st._entries_added = c.length();
        } else {
            // What Redis sets when it loads the first stream type.
            st._entries_added = length;
            if (!st._entries.empty()) {
                st._first_id = st._entries.front()._id;
            }
        }
        if (length != st._entries.size()) {
            corrupt("stream length does not match its entries");
        }
        if (!st._entries.empty() && st._entries.back()._id > st._last_id) {
            corrupt("stream entry above the stream's last ID");
        }
        read_stream_groups(c, payload.size(), max, type, st);
        v = rdb_value::make_stream(std::move(st));
    } else if (type == module_2) {
        // RedisJSON saves a document as one string field, its JSON text,
        // under module id `ReJSON-RL` encoding version 3; every other
        // module type (and RedisJSON's older encodings) is refused.
        const auto id = c.length();
        if (id != rdb_json_module_id) {
            throw rdb_error(rdb_error_kind::unsupported_type, 0,
                            "Kythira does not hold " + std::string(rdb_type_name(f, type)) +
                                " values of module type " + rdb_module_type_name(id) +
                                " (encoding version " +
                                std::to_string(rdb_module_encoding_version(id)) + ")");
        }
        if (c.length() != rdb_module_opcode::string) {
            corrupt("a ReJSON-RL value is one string field");
        }
        v = rdb_value::make_json(read_string(c, max));
        if (c.length() != rdb_module_opcode::eof) {
            corrupt("a ReJSON-RL value is one string field");
        }
    } else if (type == module_pre_ga || (!valkey && (type == redis_hash_metadata_pre_ga ||
                                                     type == redis_hash_listpack_ex_pre_ga))) {
        refuse();
    }
    if (c.offset() != payload.size()) {
        throw rdb_error(rdb_error_kind::corrupt, c.offset(), "bytes after the value");
    }
    if (v._kind == rdb_value_kind::hash) {
        if (v._fields.empty()) {
            corrupt("empty hash");
        }
        refuse_duplicate_fields(v._fields);
    }
    if (v._kind == rdb_value_kind::list && v._elements.empty()) {
        corrupt("empty list");
    }
    if (v._kind == rdb_value_kind::zset) {
        if (v._scored.empty()) {
            corrupt("empty sorted set");
        }
        refuse_duplicate_scored(v._scored);
        // Redis writes ZSET_2 highest score first and a listpack lowest
        // first, and a damaged blob may hold any order: the decoded value
        // is always in (score, member) order, the order the encoder
        // writes, so a value survives an encode and decode unchanged.
        std::ranges::sort(v._scored, [](const rdb_zset_member& a, const rdb_zset_member& b) {
            return a._score != b._score ? a._score < b._score : a._member < b._member;
        });
    }
    return v;
}

// ---------------------------------------------------------------------------
// Encoding
// ---------------------------------------------------------------------------

/// Encoding thresholds: the reference servers' defaults.
struct rdb_encode_options {
    /// `list-max-listpack-size -2`: bytes per quicklist node; an element
    /// larger than this goes in a plain node of its own.
    std::size_t _list_node_bytes = 8192;
    std::size_t _set_max_intset_entries = 512;
    std::size_t _set_max_listpack_entries = 128;
    std::size_t _set_max_listpack_value = 64;
    std::size_t _hash_max_listpack_entries = 512;
    std::size_t _hash_max_listpack_value = 64;
    std::size_t _zset_max_listpack_entries = 128;
    std::size_t _zset_max_listpack_value = 64;
    /// `stream-node-max-bytes` and `stream-node-max-entries`.
    std::size_t _stream_node_max_bytes = 4096;
    std::size_t _stream_node_max_entries = 100;
    /// LZF-compress strings and blobs longer than 20 bytes when it pays
    /// (`rdbcompression yes`).
    bool _compress = true;
};

namespace rdb_value_detail {

/// A stream as `rdbSaveObject` writes it, its nodes split as a stream
/// built by `XADD` alone would be (streamAppendItem): a node closes once
/// its listpack bytes plus the next entry's field and value bytes reach
/// `stream-node-max-bytes`, or it holds `stream-node-max-entries`, and
/// an entry whose field names match the node's first entry's writes only
/// its values (`SAMEFIELDS`). Kythira keeps no deleted entries, so no
/// node carries one. Type 19 for RDB 10 (Redis 7.0), 21 for later ones;
/// with no consumer groups the two differ only in their type byte.
[[nodiscard]] inline auto encode_stream(const rdb_stream& st, rdb_format target,
                                        const rdb_encode_options& opt) -> rdb_encoded_value {
    for (std::size_t i = 0; i < st._entries.size(); ++i) {
        const auto& e = st._entries[i];
        if (e._fields.empty() || e._fields.size() % 2 != 0) {
            corrupt("stream entry without field/value pairs");
        }
        if (i > 0 && st._entries[i - 1]._id >= e._id) {
            corrupt("stream entries out of ID order");
        }
    }
    if (!st._entries.empty() && st._entries.back()._id > st._last_id) {
        corrupt("stream entry above the stream's last ID");
    }
    rdb_encoded_value out;
    out._type = target._magic == rdb_magic::redis && target._version < 11
                    ? rdb_type::stream_listpacks_2
                    : rdb_type::stream_listpacks_3;
    constexpr std::size_t max_size = std::size_t{1} << 30U;  // STREAM_LISTPACK_MAX_SIZE
    const std::size_t max_bytes =
        opt._stream_node_max_bytes == 0 || opt._stream_node_max_bytes > max_size
            ? max_size
            : opt._stream_node_max_bytes;
    struct node {
        redis_stream_id _master;
        std::vector<std::string> _names;
        std::vector<std::string> _elements;
        std::size_t _bytes = lp_header + 1;
        std::int64_t _count = 0;
        void add(std::string s) {
            _bytes += listpack_element_bytes(s);
            _elements.push_back(std::move(s));
        }
    };
    std::string nodes;
    std::size_t node_count = 0;
    std::optional<node> cur;
    const auto flush = [&] {
        if (cur) {
            listpack_builder lp;
            for (const auto& e : cur->_elements) {
                lp.append(e);
            }
            rdb_detail::put_string(nodes, stream_node_key(cur->_master), opt._compress);
            rdb_detail::put_string(nodes, std::move(lp).finish(), opt._compress);
            ++node_count;
            cur.reset();
        }
    };
    for (const auto& e : st._entries) {
        const std::size_t pairs = e._fields.size() / 2;
        std::size_t total = 0;
        for (const auto& f : e._fields) {
            total += f.size();
        }
        if (cur && (cur->_bytes + total >= max_bytes ||
                    (opt._stream_node_max_entries != 0 &&
                     std::cmp_greater_equal(cur->_count, opt._stream_node_max_entries)))) {
            flush();
        }
        bool same = true;
        if (!cur) {
            cur.emplace();
            cur->_master = e._id;
            cur->_count = 1;
            cur->add("1");
            cur->add("0");
            cur->add(std::to_string(pairs));
            for (std::size_t i = 0; i < pairs; ++i) {
                cur->_names.push_back(e._fields[2 * i]);
                cur->add(e._fields[2 * i]);
            }
            cur->add("0");
        } else {
            cur->_bytes -= listpack_element_bytes(cur->_elements.front());
            cur->_elements.front() = std::to_string(++cur->_count);
            cur->_bytes += listpack_element_bytes(cur->_elements.front());
            same = cur->_names.size() == pairs;
            for (std::size_t i = 0; same && i < pairs; ++i) {
                same = cur->_names[i] == e._fields[2 * i];
            }
        }
        cur->add(std::to_string(same ? stream_flag_samefields : 0));
        cur->add(std::to_string(static_cast<std::int64_t>(e._id._ms - cur->_master._ms)));
        cur->add(std::to_string(static_cast<std::int64_t>(e._id._seq - cur->_master._seq)));
        if (same) {
            for (std::size_t i = 0; i < pairs; ++i) {
                cur->add(e._fields[2 * i + 1]);
            }
        } else {
            cur->add(std::to_string(pairs));
            for (const auto& f : e._fields) {
                cur->add(f);
            }
        }
        cur->add(std::to_string(same ? pairs + 3 : 2 * pairs + 4));
    }
    flush();
    rdb_detail::put_length(out._payload, node_count);
    out._payload.append(nodes);
    for (const std::uint64_t n :
         {std::uint64_t{st._entries.size()}, st._last_id._ms, st._last_id._seq, st._first_id._ms,
          st._first_id._seq, st._max_deleted_id._ms, st._max_deleted_id._seq, st._entries_added,
          std::uint64_t{st._groups.size()}}) {
        rdb_detail::put_length(out._payload, n);
    }
    // The consumer groups (rdbSaveObject): in name order, as the radix
    // tree keeps them, and their pending entries in ID order.
    const bool active_times = out._type == rdb_type::stream_listpacks_3;
    const auto millis = [&](std::int64_t t) {
        rdb_detail::put_le(out._payload, static_cast<std::uint64_t>(t), 8);
    };
    for (const auto& [name, g] : st._groups) {
        rdb_detail::put_string(out._payload, name, opt._compress);
        rdb_detail::put_length(out._payload, g._last_id._ms);
        rdb_detail::put_length(out._payload, g._last_id._seq);
        rdb_detail::put_length(out._payload, static_cast<std::uint64_t>(g._entries_read));
        rdb_detail::put_length(out._payload, g._pel.size());
        for (const auto& [id, nack] : g._pel) {
            out._payload += stream_node_key(id);
            millis(nack._delivery_time);
            rdb_detail::put_length(out._payload, nack._delivery_count);
        }
        rdb_detail::put_length(out._payload, g._consumers.size());
        for (const auto& [consumer, k] : g._consumers) {
            rdb_detail::put_string(out._payload, consumer, opt._compress);
            millis(k._seen_time);
            if (active_times) {
                millis(k._active_time);
            }
            rdb_detail::put_length(out._payload, g.pending_of(consumer));
            for (const auto& [id, nack] : g._pel) {
                if (nack._consumer == consumer) {
                    out._payload += stream_node_key(id);
                }
            }
        }
    }
    return out;
}

}  // namespace rdb_value_detail

/// `value` as format `target` writes it. Throws `rdb_error`
/// (`unsupported_type`) when the format cannot express it (hash field
/// expirations before Redis 7.4 / Valkey 9) and (`corrupt`) for a
/// collection that Redis cannot hold (empty, or a set or hash with a
/// repeated member or field).
[[nodiscard]] inline auto rdb_encode_value(const rdb_value& value, rdb_format target,
                                           rdb_encode_options opt = {}) -> rdb_encoded_value {
    using namespace rdb_value_detail;
    if (!rdb_format_supported(target) ||
        (target._magic == rdb_magic::redis && target._version < 10)) {
        throw rdb_error(rdb_error_kind::unsupported_version, 0,
                        "Kythira writes RDB 10 to 12 and Valkey's 80");
    }
    rdb_encoded_value out;
    const auto put = [&](std::string_view s) {
        rdb_detail::put_string(out._payload, s, opt._compress);
    };
    switch (value._kind) {
        case rdb_value_kind::string:
            out._type = rdb_type::string;
            put(value._string);
            return out;
        case rdb_value_kind::list: {
            if (value._elements.empty()) {
                corrupt("empty list");
            }
            out._type = rdb_type::list_quicklist_2;
            std::string nodes;
            std::size_t node_count = 0;
            std::optional<listpack_builder> lp;
            const auto flush = [&] {
                if (lp && lp->count() > 0) {
                    rdb_detail::put_length(nodes, 2);
                    rdb_detail::put_string(nodes, std::move(*lp).finish(), opt._compress);
                    ++node_count;
                }
                lp.reset();
            };
            for (const auto& e : value._elements) {
                if (e.size() > opt._list_node_bytes) {
                    flush();
                    rdb_detail::put_length(nodes, 1);
                    rdb_detail::put_string(nodes, e, opt._compress);
                    ++node_count;
                    continue;
                }
                // Room for the entry: its bytes plus at most 11 of header and
                // back-length.
                if (lp && lp->size() + e.size() + 11 > opt._list_node_bytes) {
                    flush();
                }
                if (!lp) {
                    lp.emplace();
                }
                lp->append(e);
            }
            flush();
            rdb_detail::put_length(out._payload, node_count);
            out._payload.append(nodes);
            return out;
        }
        case rdb_value_kind::set: {
            if (value._elements.empty()) {
                corrupt("empty set");
            }
            refuse_duplicate_members(value._elements);
            const auto& m = value._elements;
            if (m.size() <= opt._set_max_intset_entries) {
                std::vector<std::int64_t> ints;
                ints.reserve(m.size());
                for (const auto& s : m) {
                    const auto iv = canonical_int64(s);
                    if (!iv) {
                        break;
                    }
                    ints.push_back(*iv);
                }
                if (ints.size() == m.size()) {
                    out._type = rdb_type::set_intset;
                    put(make_intset(std::move(ints)));
                    return out;
                }
            }
            const bool listpack_ok =
                (target._magic == rdb_magic::valkey || target._version >= 11) &&
                m.size() <= opt._set_max_listpack_entries &&
                std::ranges::all_of(m, [&](const std::string& s) {
                    return s.size() <= opt._set_max_listpack_value;
                });
            if (listpack_ok) {
                listpack_builder lp;
                for (const auto& s : m) {
                    lp.append(s);
                }
                out._type = rdb_type::set_listpack;
                put(std::move(lp).finish());
                return out;
            }
            out._type = rdb_type::set;
            rdb_detail::put_length(out._payload, m.size());
            for (const auto& s : m) {
                put(s);
            }
            return out;
        }
        case rdb_value_kind::hash: {
            if (value._fields.empty()) {
                corrupt("empty hash");
            }
            refuse_duplicate_fields(value._fields);
            const auto& fs = value._fields;
            const bool small = fs.size() <= opt._hash_max_listpack_entries &&
                               std::ranges::all_of(fs, [&](const rdb_hash_field& f) {
                                   return f._field.size() <= opt._hash_max_listpack_value &&
                                          f._value.size() <= opt._hash_max_listpack_value;
                               });
            if (value.has_field_expiry()) {
                std::int64_t min_expire = std::numeric_limits<std::int64_t>::max();
                for (const auto& f : fs) {
                    if (f._expire_ms < 0) {
                        corrupt("invalid hash field expiry");
                    }
                    if (f._expire_ms != 0) {
                        min_expire = std::min(min_expire, f._expire_ms);
                    }
                }
                if (target._magic == rdb_magic::valkey) {
                    out._type = rdb_type::valkey_hash_2;
                    rdb_detail::put_length(out._payload, fs.size());
                    for (const auto& f : fs) {
                        put(f._field);
                        put(f._value);
                        rdb_detail::put_le(out._payload,
                                           f._expire_ms == 0
                                               ? ~std::uint64_t{0}
                                               : static_cast<std::uint64_t>(f._expire_ms),
                                           8);
                    }
                    return out;
                }
                if (target._version < 12) {
                    throw rdb_error(rdb_error_kind::unsupported_type, 0,
                                    "hash field expirations need Redis 7.4 (RDB 12) or Valkey 9");
                }
                if (small) {
                    out._type = rdb_type::redis_hash_listpack_ex;
                    rdb_detail::put_le(out._payload, static_cast<std::uint64_t>(min_expire), 8);
                    listpack_builder lp;
                    for (const auto& f : fs) {
                        lp.append(f._field);
                        lp.append(f._value);
                        lp.append(std::to_string(f._expire_ms));
                    }
                    put(std::move(lp).finish());
                    return out;
                }
                out._type = rdb_type::redis_hash_metadata;
                rdb_detail::put_le(out._payload, static_cast<std::uint64_t>(min_expire), 8);
                rdb_detail::put_length(out._payload, fs.size());
                for (const auto& f : fs) {
                    rdb_detail::put_length(
                        out._payload,
                        f._expire_ms == 0
                            ? 0
                            : static_cast<std::uint64_t>(f._expire_ms - min_expire) + 1);
                    put(f._field);
                    put(f._value);
                }
                return out;
            }
            if (small) {
                listpack_builder lp;
                for (const auto& f : fs) {
                    lp.append(f._field);
                    lp.append(f._value);
                }
                out._type = rdb_type::hash_listpack;
                put(std::move(lp).finish());
                return out;
            }
            out._type = rdb_type::hash;
            rdb_detail::put_length(out._payload, fs.size());
            for (const auto& f : fs) {
                put(f._field);
                put(f._value);
            }
            return out;
        }
        case rdb_value_kind::zset: {
            if (value._scored.empty()) {
                corrupt("empty sorted set");
            }
            refuse_duplicate_scored(value._scored);
            std::vector<const rdb_zset_member*> order;
            order.reserve(value._scored.size());
            for (const auto& m : value._scored) {
                if (std::isnan(m._score)) {
                    corrupt("sorted set score is NaN");
                }
                order.push_back(&m);
            }
            std::ranges::sort(order, [](const rdb_zset_member* a, const rdb_zset_member* b) {
                return a->_score != b->_score ? a->_score < b->_score : a->_member < b->_member;
            });
            const bool small = order.size() <= opt._zset_max_listpack_entries &&
                               std::ranges::all_of(order, [&](const rdb_zset_member* m) {
                                   return m->_member.size() <= opt._zset_max_listpack_value;
                               });
            if (small) {
                listpack_builder lp;
                for (const auto* m : order) {
                    lp.append(m->_member);
                    // zzlInsertAt: an integral score within +-2^62 is an
                    // integer entry (so -0 is 0), any other its d2string.
                    lp.append(m->_score == 0 ? std::string("0") : redis_double_text(m->_score));
                }
                out._type = rdb_type::zset_listpack;
                put(std::move(lp).finish());
                return out;
            }
            out._type = rdb_type::zset_2;
            rdb_detail::put_length(out._payload, order.size());
            for (const auto* m : std::ranges::reverse_view(order)) {
                put(m->_member);
                rdb_detail::put_le(out._payload, std::bit_cast<std::uint64_t>(m->_score), 8);
            }
            return out;
        }
        case rdb_value_kind::stream:
            return encode_stream(value._stream, target, opt);
        case rdb_value_kind::json:
            // What RedisJSON's rdb_save writes: the document's JSON text
            // as one string field.
            out._type = rdb_type::module_2;
            rdb_detail::put_length(out._payload, rdb_json_module_id);
            rdb_detail::put_length(out._payload, rdb_module_opcode::string);
            put(value._string);
            rdb_detail::put_length(out._payload, rdb_module_opcode::eof);
            return out;
    }
    corrupt("unknown value kind");
}

// ---------------------------------------------------------------------------
// The DUMP envelope
// ---------------------------------------------------------------------------

/// The format a `DUMP` footer's version names: 9-12 Redis's, 80 Valkey's.
[[nodiscard]] constexpr auto rdb_dump_format_of_version(std::uint16_t version) noexcept
    -> std::optional<rdb_format> {
    if (version == rdb_valkey_version) {
        return rdb_format{rdb_magic::valkey, version};
    }
    if (version >= rdb_min_read_version && version <= rdb_max_redis_version) {
        return rdb_format{rdb_magic::redis, version};
    }
    return std::nullopt;
}

/// A `DUMP` reply for a type byte and payload at `format`.
[[nodiscard]] inline auto rdb_dump_wrap(std::uint8_t type, std::string_view payload,
                                        rdb_format format = rdb_dump_default_format)
    -> std::string {
    std::string out;
    out.reserve(payload.size() + 11);
    out.push_back(static_cast<char>(type));
    out.append(payload);
    rdb_detail::put_le(out, format._version, 2);
    rdb_detail::put_le(out, rdb_crc64(0, std::string_view(out)), 8);
    return out;
}

/// A `DUMP` body split into its parts.
struct rdb_dump_parts {
    rdb_format _format;
    std::uint8_t _type = rdb_type::string;
    std::string_view _payload;
};

/// Check a `DUMP` body's footer and split it. Throws `rdb_error`:
/// `truncated` when it is shorter than a type byte plus the footer,
/// `checksum_mismatch` when the CRC64 is wrong, `unsupported_version` when
/// the version is not one Kythira reads. `_payload` views `dump`.
[[nodiscard]] inline auto rdb_dump_unwrap(std::string_view dump) -> rdb_dump_parts {
    if (dump.size() < 11) {
        throw rdb_error(rdb_error_kind::truncated, dump.size(),
                        "a DUMP payload is a type byte, the value and a 10-byte footer");
    }
    const std::size_t body = dump.size() - 10;
    const auto version = static_cast<std::uint16_t>(rdb_value_detail::get_le(dump, body, 2));
    const std::uint64_t crc = rdb_value_detail::get_le(dump, body + 2, 8);
    if (crc != rdb_crc64(0, dump.substr(0, body + 2))) {
        throw rdb_error(rdb_error_kind::checksum_mismatch, body + 2,
                        "DUMP payload checksum does not match");
    }
    const auto format = rdb_dump_format_of_version(version);
    if (!format) {
        throw rdb_error(rdb_error_kind::unsupported_version, body,
                        "DUMP payload RDB version " + std::to_string(version) +
                            " is not one Kythira reads (9 to 12, or Valkey's 80)");
    }
    return {*format, static_cast<std::uint8_t>(dump[0]), dump.substr(1, body - 1)};
}

/// `DUMP`: `value` serialized at `format` with its footer.
[[nodiscard]] inline auto rdb_dump_value(const rdb_value& value,
                                         rdb_format format = rdb_dump_default_format,
                                         rdb_encode_options opt = {}) -> std::string {
    const auto enc = rdb_encode_value(value, format, opt);
    return rdb_dump_wrap(enc._type, enc._payload, format);
}

/// `RESTORE`: the value a `DUMP` body holds, checked and decoded.
[[nodiscard]] inline auto rdb_restore_value(std::string_view dump, rdb_value_limits limits = {})
    -> rdb_value {
    const auto parts = rdb_dump_unwrap(dump);
    return rdb_decode_value(parts._format, parts._type, parts._payload, limits);
}

}  // namespace kythira
