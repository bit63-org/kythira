// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_bitmap.hpp
/// The bit commands on string values (.kiro/specs/redis-general-data-types/
/// task 41, Requirement 41.1, design Component 17): a bitmap stays a
/// `string` value, bit 0 the most significant bit of its first byte, as in
/// Redis.
///
/// The writes are `exec` records, decided in `apply()` against the state
/// every replica has at that point in the log:
///
/// | command id | arguments after the name      | reply                   |
/// |------------|-------------------------------|-------------------------|
/// | `SETBIT`   | key offset bit                | the bit's old value     |
/// | `BITOP`    | dst AND\|OR\|XOR\|NOT src...  | the result's byte count |
/// | `BITFIELD` | key op...                     | one answer per op       |
///
/// A `BITFIELD` op in the record is `GET type offset`, `SET type offset
/// value`, `INCRBY type offset increment` or `OVERFLOW WRAP|SAT|FAIL`,
/// the words in capitals and every offset absolute (the `#` form already
/// multiplied out), so `apply()` reads the record with the same parser.
///
/// The front end checks the arguments (`write_args`, in Redis's order and
/// wording, from `bitops.c` of Redis 7.4) and writes them in that normal
/// form, the operation name in capitals. `BITOP`'s destination comes first
/// so it is key 0 of the immutable-value rule's bitmap; its sources follow.
/// An offset is refused when its byte is at or past the front end's value
/// limit, as Redis refuses one past `proto-max-bulk-len`; a record carries
/// no limit because neither write grows a value past the larger of that
/// offset and its sources.
///
/// The reads (`GETBIT`, `BITCOUNT`, `BITPOS`, `BITFIELD_RO`) are
/// `evaluate_redis_bit_read` on
/// the value's bytes, which redis_string_read.hpp calls, so they work
/// wherever a string read does: on a data node, in `MULTI` and in scripts.
/// Each checks its arguments before it looks at the key, as Redis does, so
/// a bad argument on a key of another type answers the argument's error
/// rather than `WRONGTYPE`.
///
/// `BITOP` writes its destination the way Redis's `setKey` does: any type
/// is replaced and the deadline cleared, and an empty result deletes it.

#include <kythira/redis/redis_command_ids.hpp>
#include <kythira/redis/redis_kv_commands.hpp>
#include <kythira/redis/redis_reply.hpp>
#include <kythira/redis/redis_string_exec.hpp>
#include <kythira/redis/redis_value.hpp>

#include <algorithm>
#include <bit>
#include <iterator>
#include <limits>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace kythira {

namespace redis_bitmap_detail {

inline constexpr std::string_view k_bad_offset = "ERR bit offset is not an integer or out of range";
inline constexpr std::string_view k_bad_bit = "ERR bit is not an integer or out of range";
inline constexpr std::string_view k_bitpos_bit = "ERR The bit argument must be 1 or 0.";
inline constexpr std::string_view k_bitop_not =
    "ERR BITOP NOT must be called with a single source key.";

[[nodiscard]] constexpr auto is_bit_write(redis_command_id id) noexcept -> bool {
    return id == redis_command_id::setbit || id == redis_command_id::bitop ||
           id == redis_command_id::bitfield;
}

[[nodiscard]] constexpr auto is_bit_read(redis_command_id id) noexcept -> bool {
    return id == redis_command_id::getbit || id == redis_command_id::bitcount ||
           id == redis_command_id::bitpos || id == redis_command_id::bitfield_ro;
}

/// ASCII case-insensitive equality with an upper-case `word`.
[[nodiscard]] inline auto is_word(std::string_view s, std::string_view word) noexcept -> bool {
    return s.size() == word.size() &&
           std::equal(s.begin(), s.end(), word.begin(), [](char a, char b) {
               return (a >= 'a' && a <= 'z' ? static_cast<char>(a - 'a' + 'A') : a) == b;
           });
}

/// Redis's `getBitOffsetFromArgument` without the `#` form: a
/// non-negative integer whose byte is below `limit_bytes`.
[[nodiscard]] inline auto parse_offset(std::string_view s, std::uint64_t limit_bytes)
    -> std::optional<std::uint64_t> {
    const auto v = redis_string_detail::parse_int64(s);
    if (!v || *v < 0 || (static_cast<std::uint64_t>(*v) >> 3U) >= limit_bytes) {
        return std::nullopt;
    }
    return static_cast<std::uint64_t>(*v);
}

/// The bitwise operation names `BITOP` takes in Redis 7.4.
[[nodiscard]] inline auto bitop_name(std::string_view s) -> std::optional<std::string_view> {
    for (const std::string_view op : {"AND", "OR", "XOR", "NOT"}) {
        if (is_word(s, op)) {
            return op;
        }
    }
    return std::nullopt;
}

inline constexpr std::string_view k_bitfield_type =
    "ERR Invalid bitfield type. Use something like i16 u8. Note that u64 is not supported but "
    "i64 is.";
inline constexpr std::string_view k_bitfield_overflow = "ERR Invalid OVERFLOW type specified";
inline constexpr std::string_view k_bitfield_ro =
    "ERR BITFIELD_RO only supports the GET subcommand";

/// One `BITFIELD` operation, as bitfieldGeneric parses it.
struct bitfield_op {
    enum class code : std::uint8_t {
        get,
        set,
        incrby
    };
    enum class overflow : std::uint8_t {
        wrap,
        sat,
        fail
    };
    code _code = code::get;
    overflow _overflow = overflow::wrap;
    bool _signed = false;
    unsigned _bits = 0;
    std::uint64_t _offset = 0;
    std::int64_t _value = 0;
};

/// `BITFIELD`'s operations after the key, in Redis's order and wording:
/// each op's name, then its type, offset (`#n` is n times the type's
/// width) and value. `limit_bytes` bounds the offsets as parse_offset
/// does.
[[nodiscard]] inline auto parse_bitfield(std::span<const std::string> args,
                                         std::uint64_t limit_bytes)
    -> std::variant<redis_reply, std::vector<bitfield_op>> {
    const auto error = [](std::string_view text) { return redis_reply::error(std::string(text)); };
    std::vector<bitfield_op> ops;
    auto overflow = bitfield_op::overflow::wrap;
    for (std::size_t j = 0; j < args.size(); ++j) {
        const auto left = args.size() - j - 1;
        const auto& name = args[j];
        bitfield_op op;
        if (is_word(name, "GET") && left >= 2) {
            op._code = bitfield_op::code::get;
        } else if (is_word(name, "SET") && left >= 3) {
            op._code = bitfield_op::code::set;
        } else if (is_word(name, "INCRBY") && left >= 3) {
            op._code = bitfield_op::code::incrby;
        } else if (is_word(name, "OVERFLOW") && left >= 1) {
            const auto& how = args[++j];
            if (is_word(how, "WRAP")) {
                overflow = bitfield_op::overflow::wrap;
            } else if (is_word(how, "SAT")) {
                overflow = bitfield_op::overflow::sat;
            } else if (is_word(how, "FAIL")) {
                overflow = bitfield_op::overflow::fail;
            } else {
                return error(k_bitfield_overflow);
            }
            continue;
        } else {
            return error(redis_string_detail::k_syntax);
        }
        // The type: `i` or `u` (lower case only, as Redis checks), then a
        // width; u64 cannot be answered in a RESP integer.
        const auto& type = args[j + 1];
        if (type.empty() || (type[0] != 'i' && type[0] != 'u')) {
            return error(k_bitfield_type);
        }
        op._signed = type[0] == 'i';
        const auto width = redis_string_detail::parse_int64(std::string_view(type).substr(1));
        if (!width || *width < 1 || *width > (op._signed ? 64 : 63)) {
            return error(k_bitfield_type);
        }
        op._bits = static_cast<unsigned>(*width);
        std::string_view where = args[j + 2];
        const bool scaled = !where.empty() && where[0] == '#';
        const auto n = redis_string_detail::parse_int64(scaled ? where.substr(1) : where);
        if (!n) {
            return error(k_bad_offset);
        }
        // Redis multiplies in a long long; a wrap past its range makes a
        // negative or huge offset, refused below like any other.
        const auto offset =
            scaled ? static_cast<std::int64_t>(static_cast<std::uint64_t>(*n) * op._bits) : *n;
        if (offset < 0 || (static_cast<std::uint64_t>(offset) >> 3U) >= limit_bytes) {
            return error(k_bad_offset);
        }
        op._offset = static_cast<std::uint64_t>(offset);
        if (op._code != bitfield_op::code::get) {
            const auto v = redis_string_detail::parse_int64(args[j + 3]);
            if (!v) {
                return error(redis_string_detail::k_not_integer);
            }
            op._value = *v;
        }
        op._overflow = overflow;
        ops.push_back(op);
        j += op._code == bitfield_op::code::get ? 2 : 3;
    }
    return ops;
}

/// The normal form of parsed ops (see the file comment).
[[nodiscard]] inline auto bitfield_words(const std::vector<bitfield_op>& ops)
    -> std::vector<std::string> {
    std::vector<std::string> out;
    auto overflow = bitfield_op::overflow::wrap;
    for (const auto& op : ops) {
        if (op._overflow != overflow) {
            overflow = op._overflow;
            out.emplace_back("OVERFLOW");
            out.emplace_back(overflow == bitfield_op::overflow::wrap  ? "WRAP"
                             : overflow == bitfield_op::overflow::sat ? "SAT"
                                                                      : "FAIL");
        }
        out.emplace_back(op._code == bitfield_op::code::get   ? "GET"
                         : op._code == bitfield_op::code::set ? "SET"
                                                              : "INCRBY");
        out.push_back((op._signed ? "i" : "u") + std::to_string(op._bits));
        out.push_back(std::to_string(op._offset));
        if (op._code != bitfield_op::code::get) {
            out.push_back(std::to_string(op._value));
        }
    }
    return out;
}

/// Bits `offset` .. `offset + bits - 1` of `p` (`n` bytes, zero beyond),
/// the first the most significant.
[[nodiscard]] inline auto get_bits(const unsigned char* p, std::size_t n, std::uint64_t offset,
                                   unsigned bits) noexcept -> std::uint64_t {
    std::uint64_t v = 0;
    for (unsigned j = 0; j < bits; ++j, ++offset) {
        const auto byte = offset >> 3U;
        const auto bit = byte < n ? (p[byte] >> (7U - (offset & 7U))) & 1U : 0U;
        v = (v << 1U) | bit;
    }
    return v;
}

inline void set_bits(unsigned char* p, std::uint64_t offset, unsigned bits,
                     std::uint64_t value) noexcept {
    for (unsigned j = 0; j < bits; ++j, ++offset) {
        const auto bit = static_cast<unsigned>((value >> (bits - 1 - j)) & 1U);
        const auto shift = 7U - static_cast<unsigned>(offset & 7U);
        auto& byte = p[offset >> 3U];
        byte = static_cast<unsigned char>((byte & ~(1U << shift)) | (bit << shift));
    }
}

/// Redis's checkUnsignedBitfieldOverflow: 0 when `value + incr` fits in
/// `bits`, else 1 (over) or -1 (under) with `limit` the value to store
/// when wrapping or saturating.
[[nodiscard]] inline auto unsigned_overflow(std::uint64_t value, std::int64_t incr, unsigned bits,
                                            bitfield_op::overflow how,
                                            std::uint64_t& limit) noexcept -> int {
    const std::uint64_t max = (std::uint64_t{1} << bits) - 1;
    const auto maxincr = static_cast<std::int64_t>(max - value);
    const auto minincr = static_cast<std::int64_t>(std::uint64_t{0} - value);
    const auto wrap = [&] { limit = (value + static_cast<std::uint64_t>(incr)) & max; };
    if (value > max || (incr > 0 && incr > maxincr)) {
        if (how == bitfield_op::overflow::wrap) {
            wrap();
        } else if (how == bitfield_op::overflow::sat) {
            limit = max;
        }
        return 1;
    }
    if (incr < 0 && incr < minincr) {
        if (how == bitfield_op::overflow::wrap) {
            wrap();
        } else if (how == bitfield_op::overflow::sat) {
            limit = 0;
        }
        return -1;
    }
    return 0;
}

/// Redis's checkSignedBitfieldOverflow, with its wrapping arithmetic done
/// unsigned.
[[nodiscard]] inline auto signed_overflow(std::int64_t value, std::int64_t incr, unsigned bits,
                                          bitfield_op::overflow how, std::int64_t& limit) noexcept
    -> int {
    const std::int64_t max =
        bits == 64 ? std::numeric_limits<std::int64_t>::max() : (std::int64_t{1} << (bits - 1)) - 1;
    const std::int64_t min = -max - 1;
    const auto maxincr = static_cast<std::int64_t>(static_cast<std::uint64_t>(max) -
                                                   static_cast<std::uint64_t>(value));
    const auto minincr = static_cast<std::int64_t>(static_cast<std::uint64_t>(min) -
                                                   static_cast<std::uint64_t>(value));
    const auto wrap = [&] {
        auto c = static_cast<std::uint64_t>(value) + static_cast<std::uint64_t>(incr);
        if (bits < 64) {
            const std::uint64_t mask = ~std::uint64_t{0} << bits;
            const std::uint64_t msb = std::uint64_t{1} << (bits - 1);
            c = (c & msb) != 0 ? c | mask : c & ~mask;
        }
        limit = static_cast<std::int64_t>(c);
    };
    if (value > max || (bits != 64 && incr > maxincr) ||
        (value >= 0 && incr > 0 && incr > maxincr)) {
        if (how == bitfield_op::overflow::wrap) {
            wrap();
        } else if (how == bitfield_op::overflow::sat) {
            limit = max;
        }
        return 1;
    }
    if (value < min || (bits != 64 && incr < minincr) ||
        (value < 0 && incr < 0 && incr < minincr)) {
        if (how == bitfield_op::overflow::wrap) {
            wrap();
        } else if (how == bitfield_op::overflow::sat) {
            limit = min;
        }
        return -1;
    }
    return 0;
}

/// Runs `ops` in order on `value` (the string's bytes, already grown to
/// the farthest bit a write reaches; `nullptr`: no key, reads only).
/// Returns the reply and whether any write changed a bit.
[[nodiscard]] inline auto run_bitfield(std::vector<std::byte>* value,
                                       std::optional<std::string_view> read_only,
                                       const std::vector<bitfield_op>& ops)
    -> std::pair<redis_reply, bool> {
    std::vector<redis_reply> out;
    out.reserve(ops.size());
    bool changed = false;
    const auto* rp = value != nullptr ? reinterpret_cast<const unsigned char*>(value->data())
                     : read_only      ? reinterpret_cast<const unsigned char*>(read_only->data())
                                      : nullptr;
    const std::size_t n = value != nullptr ? value->size() : read_only ? read_only->size() : 0;
    for (const auto& op : ops) {
        const auto raw = get_bits(rp, n, op._offset, op._bits);
        const auto as_signed = [&](std::uint64_t u) {
            if (op._bits < 64 && (u & (std::uint64_t{1} << (op._bits - 1))) != 0) {
                u |= ~std::uint64_t{0} << op._bits;
            }
            return static_cast<std::int64_t>(u);
        };
        if (op._code == bitfield_op::code::get || value == nullptr) {
            out.push_back(
                redis_reply::integer(op._signed ? as_signed(raw) : static_cast<std::int64_t>(raw)));
            continue;
        }
        std::uint64_t store = 0;
        std::int64_t answer = 0;
        int overflow = 0;
        if (op._signed) {
            const auto old = as_signed(raw);
            std::int64_t next = 0;
            std::int64_t wrapped = 0;
            if (op._code == bitfield_op::code::incrby) {
                overflow = signed_overflow(old, op._value, op._bits, op._overflow, wrapped);
                next = overflow != 0
                           ? wrapped
                           : static_cast<std::int64_t>(static_cast<std::uint64_t>(old) +
                                                       static_cast<std::uint64_t>(op._value));
                answer = next;
            } else {
                next = op._value;
                overflow = signed_overflow(next, 0, op._bits, op._overflow, wrapped);
                if (overflow != 0) {
                    next = wrapped;
                }
                answer = old;
            }
            changed = changed || ((overflow == 0 || op._overflow != bitfield_op::overflow::fail) &&
                                  next != old);
            store = static_cast<std::uint64_t>(next);
        } else {
            std::uint64_t next = 0;
            std::uint64_t wrapped = 0;
            if (op._code == bitfield_op::code::incrby) {
                next = raw + static_cast<std::uint64_t>(op._value);
                overflow = unsigned_overflow(raw, op._value, op._bits, op._overflow, wrapped);
                if (overflow != 0) {
                    next = wrapped;
                }
                answer = static_cast<std::int64_t>(next);
            } else {
                next = static_cast<std::uint64_t>(op._value);
                overflow = unsigned_overflow(next, 0, op._bits, op._overflow, wrapped);
                if (overflow != 0) {
                    next = wrapped;
                }
                answer = static_cast<std::int64_t>(raw);
            }
            changed = changed || ((overflow == 0 || op._overflow != bitfield_op::overflow::fail) &&
                                  next != raw);
            store = next;
        }
        // FAIL: an overflow writes nothing and answers nil.
        if (overflow != 0 && op._overflow == bitfield_op::overflow::fail) {
            out.push_back(redis_reply::null());
            continue;
        }
        out.push_back(redis_reply::integer(answer));
        set_bits(reinterpret_cast<unsigned char*>(value->data()), op._offset, op._bits, store);
        rp = reinterpret_cast<const unsigned char*>(value->data());
    }
    return {redis_reply::array(std::move(out)), changed};
}

/// A write's record arguments from its command line `argv` (the name
/// first), or the reply that refuses it. `max_value_bytes` is the front
/// end's value limit.
[[nodiscard]] inline auto write_args(redis_command_id id, std::span<const std::string> argv,
                                     std::uint64_t max_value_bytes)
    -> std::variant<redis_reply, std::vector<std::string>> {
    const auto error = [](std::string_view text) { return redis_reply::error(std::string(text)); };
    const auto limit = std::min<std::uint64_t>(max_value_bytes, k_redis_max_string_bytes);
    switch (id) {
        case redis_command_id::setbit: {
            if (argv.size() != 4) {
                return error(redis_string_detail::k_syntax);
            }
            const auto offset = parse_offset(argv[2], limit);
            if (!offset) {
                return error(k_bad_offset);
            }
            // Redis reads the bit as a long and refuses all but 0 and 1
            // with one message.
            const auto bit = redis_string_detail::parse_int64(argv[3]);
            if (!bit || (*bit != 0 && *bit != 1)) {
                return error(k_bad_bit);
            }
            return std::vector<std::string>{argv[1], std::to_string(*offset), std::to_string(*bit)};
        }
        case redis_command_id::bitop: {
            if (argv.size() < 4) {
                return error(redis_string_detail::k_syntax);
            }
            const auto op = bitop_name(argv[1]);
            if (!op) {
                return error(redis_string_detail::k_syntax);
            }
            if (*op == "NOT" && argv.size() != 4) {
                return error(k_bitop_not);
            }
            std::vector<std::string> out{argv[2], std::string(*op)};
            out.insert(out.end(), argv.begin() + 3, argv.end());
            return out;
        }
        case redis_command_id::bitfield: {
            if (argv.size() < 2) {
                return error(redis_string_detail::k_syntax);
            }
            auto parsed = parse_bitfield(argv.subspan(2), limit);
            if (auto* refusal = std::get_if<redis_reply>(&parsed)) {
                return std::move(*refusal);
            }
            std::vector<std::string> out{argv[1]};
            auto words = bitfield_words(std::get<std::vector<bitfield_op>>(parsed));
            out.insert(out.end(), std::make_move_iterator(words.begin()),
                       std::make_move_iterator(words.end()));
            return out;
        }
        default:
            return error("ERR unknown command id " +
                         std::to_string(static_cast<std::uint16_t>(id)));
    }
}

/// Redis's `redisBitpos` over `count` bytes at `p`: the first bit equal to
/// `bit`, counting from the most significant bit of the first byte. With
/// none: `count * 8` when looking for a clear bit (the string is taken as
/// zero-padded), else -1.
[[nodiscard]] inline auto first_bit(const unsigned char* p, std::int64_t count, int bit) noexcept
    -> std::int64_t {
    const unsigned skip = bit != 0 ? 0U : 0xFFU;
    for (std::int64_t i = 0; i < count; ++i) {
        if (p[i] == skip) {
            continue;
        }
        for (int b = 7; b >= 0; --b) {
            if ((((p[i] >> b) & 1U) != 0) == (bit != 0)) {
                return i * 8 + (7 - b);
            }
        }
    }
    return bit != 0 ? -1 : count * 8;
}

[[nodiscard]] inline auto popcount(const unsigned char* p, std::int64_t n) noexcept
    -> std::int64_t {
    std::int64_t total = 0;
    for (std::int64_t i = 0; i < n; ++i) {
        total += std::popcount(static_cast<unsigned>(p[i]));
    }
    return total;
}

/// The `BIT|BYTE` unit word: true for `BIT`; `nullopt` for neither.
[[nodiscard]] inline auto unit_is_bit(std::string_view s) -> std::optional<bool> {
    if (is_word(s, "BIT")) {
        return true;
    }
    if (is_word(s, "BYTE")) {
        return false;
    }
    return std::nullopt;
}

/// A range's bounds after Redis's conversion: negative indexes count from
/// the end, then both clamp into the value. In bits, the edge masks are
/// those of `bitcountCommand`/`bitposCommand` and the bounds become bytes.
struct bit_range {
    std::int64_t _start = 0;
    std::int64_t _end = 0;
    unsigned char _first_mask = 0;
    unsigned char _last_mask = 0;
};

[[nodiscard]] inline auto clamp_range(std::int64_t start, std::int64_t end, std::int64_t len,
                                      bool in_bits) noexcept -> bit_range {
    auto total = len;
    if (in_bits) {
        total <<= 3;
    }
    if (start < 0) {
        start = total + start;
    }
    if (end < 0) {
        end = total + end;
    }
    start = std::max<std::int64_t>(start, 0);
    end = std::max<std::int64_t>(end, 0);
    if (end >= total) {
        end = total - 1;
    }
    bit_range r{start, end, 0, 0};
    if (in_bits && start <= end) {
        r._first_mask = static_cast<unsigned char>(~((1U << (8U - (start & 7))) - 1U) & 0xFFU);
        r._last_mask = static_cast<unsigned char>((1U << (7U - (end & 7))) - 1U);
        r._start = start >> 3;
        r._end = end >> 3;
    }
    return r;
}

/// `BITCOUNT`'s arguments after the key, then the count of `bytes`
/// (`nullopt`: no such key).
[[nodiscard]] inline auto bitcount(std::optional<std::string_view> bytes,
                                   std::span<const std::string> args) -> redis_reply {
    const auto syntax = [] {
        return redis_reply::error(std::string(redis_string_detail::k_syntax));
    };
    std::int64_t start = 0;
    std::int64_t end = 0;
    bool in_bits = false;
    const bool ranged = args.size() == 2 || args.size() == 3;
    if (ranged) {
        const auto s = redis_string_detail::parse_int64(args[0]);
        if (!s) {
            return redis_reply::error(std::string(redis_string_detail::k_not_integer));
        }
        const auto e = redis_string_detail::parse_int64(args[1]);
        if (!e) {
            return redis_reply::error(std::string(redis_string_detail::k_not_integer));
        }
        start = *s;
        end = *e;
        if (args.size() == 3) {
            const auto unit = unit_is_bit(args[2]);
            if (!unit) {
                return syntax();
            }
            in_bits = *unit;
        }
    } else if (!args.empty()) {
        return syntax();
    }
    if (!bytes) {
        return redis_reply::integer(0);
    }
    const auto* p = reinterpret_cast<const unsigned char*>(bytes->data());
    const auto len = static_cast<std::int64_t>(bytes->size());
    bit_range r{0, len - 1, 0, 0};
    if (ranged) {
        if (start < 0 && end < 0 && start > end) {
            return redis_reply::integer(0);
        }
        r = clamp_range(start, end, len, in_bits);
    }
    if (r._start > r._end) {
        return redis_reply::integer(0);
    }
    auto count = popcount(p + r._start, r._end - r._start + 1);
    if (r._first_mask != 0 || r._last_mask != 0) {
        // The edge bytes' bits outside the range, counted above.
        unsigned char edges[2] = {0, 0};
        if (r._first_mask != 0) {
            edges[0] = p[r._start] & r._first_mask;
        }
        if (r._last_mask != 0) {
            edges[1] = p[r._end] & r._last_mask;
        }
        count -= popcount(edges, 2);
    }
    return redis_reply::integer(count);
}

/// `BITPOS`'s arguments after the key, then the position in `bytes`.
[[nodiscard]] inline auto bitpos(std::optional<std::string_view> bytes,
                                 std::span<const std::string> args) -> redis_reply {
    const auto not_integer = [] {
        return redis_reply::error(std::string(redis_string_detail::k_not_integer));
    };
    if (args.empty()) {
        return redis_reply::error(std::string(redis_string_detail::k_syntax));
    }
    const auto bit_arg = redis_string_detail::parse_int64(args[0]);
    if (!bit_arg) {
        return not_integer();
    }
    if (*bit_arg != 0 && *bit_arg != 1) {
        return redis_reply::error(std::string(k_bitpos_bit));
    }
    const int bit = static_cast<int>(*bit_arg);
    std::int64_t start = 0;
    std::int64_t end = 0;
    bool in_bits = false;
    bool end_given = false;
    const bool ranged = args.size() >= 2 && args.size() <= 4;
    if (ranged) {
        const auto s = redis_string_detail::parse_int64(args[1]);
        if (!s) {
            return not_integer();
        }
        start = *s;
        // Redis reads the unit before the end.
        if (args.size() == 4) {
            const auto unit = unit_is_bit(args[3]);
            if (!unit) {
                return redis_reply::error(std::string(redis_string_detail::k_syntax));
            }
            in_bits = *unit;
        }
        if (args.size() >= 3) {
            const auto e = redis_string_detail::parse_int64(args[2]);
            if (!e) {
                return not_integer();
            }
            end = *e;
            end_given = true;
        }
    } else if (args.size() != 1) {
        return redis_reply::error(std::string(redis_string_detail::k_syntax));
    }
    // No key: an endless run of clear bits.
    if (!bytes) {
        return redis_reply::integer(bit != 0 ? -1 : 0);
    }
    const auto* p = reinterpret_cast<const unsigned char*>(bytes->data());
    const auto len = static_cast<std::int64_t>(bytes->size());
    bit_range r{0, len - 1, 0, 0};
    if (ranged) {
        if (!end_given) {
            end = in_bits ? (len << 3) + 7 : len - 1;
        }
        r = clamp_range(start, end, len, in_bits);
    }
    if (r._start > r._end) {
        return redis_reply::integer(-1);
    }
    // bitposCommand's walk: the first byte under its mask, the whole bytes
    // between, then the last byte under its mask, each stopping at a find.
    auto at = r._start;
    auto bytes_left = r._end - r._start + 1;
    std::int64_t pos = 0;
    const auto masked = [&](unsigned char c, unsigned char mask) -> unsigned char {
        return bit != 0 ? static_cast<unsigned char>(c & ~mask)
                        : static_cast<unsigned char>(c | mask);
    };
    const auto finish = [&]() -> redis_reply {
        // With an explicit end a clear bit past the range is no find.
        if (end_given && bit == 0 && pos == bytes_left << 3) {
            return redis_reply::integer(-1);
        }
        if (pos != -1) {
            pos += at << 3;
        }
        return redis_reply::integer(pos);
    };
    if (r._first_mask != 0) {
        auto c = masked(p[at], r._first_mask);
        if (r._last_mask != 0 && bytes_left == 1) {
            c = masked(c, r._last_mask);
        }
        pos = first_bit(&c, 1, bit);
        if (bytes_left == 1 || (pos != -1 && pos != 8)) {
            return finish();
        }
        ++at;
        --bytes_left;
    }
    const auto whole = bytes_left - (r._last_mask != 0 ? 1 : 0);
    if (whole > 0) {
        pos = first_bit(p + at, whole, bit);
        if (bytes_left == whole || (pos != -1 && pos != whole << 3)) {
            return finish();
        }
        at += whole;
        bytes_left -= whole;
    }
    const auto c = masked(p[r._end], r._last_mask);
    pos = first_bit(&c, 1, bit);
    return finish();
}

/// `GETBIT`'s offset, then the bit of `bytes`.
[[nodiscard]] inline auto getbit(std::optional<std::string_view> bytes,
                                 std::span<const std::string> args) -> redis_reply {
    if (args.size() != 1) {
        return redis_reply::error(std::string(redis_string_detail::k_syntax));
    }
    const auto offset = parse_offset(args[0], k_redis_max_string_bytes);
    if (!offset) {
        return redis_reply::error(std::string(k_bad_offset));
    }
    const auto byte = *offset >> 3U;
    if (!bytes || byte >= bytes->size()) {
        return redis_reply::integer(0);
    }
    const auto c = static_cast<unsigned char>((*bytes)[byte]);
    return redis_reply::integer((c >> (7U - (*offset & 7U))) & 1U);
}

/// `BITFIELD_RO`'s ops, then their answers on `bytes`. A write op is
/// refused once every op has parsed, as Redis checks.
[[nodiscard]] inline auto bitfield_ro(std::optional<std::string_view> bytes,
                                      std::span<const std::string> args) -> redis_reply {
    auto parsed = parse_bitfield(args, k_redis_max_string_bytes);
    if (auto* refusal = std::get_if<redis_reply>(&parsed)) {
        return std::move(*refusal);
    }
    const auto& ops = std::get<std::vector<bitfield_op>>(parsed);
    for (const auto& op : ops) {
        if (op._code != bitfield_op::code::get) {
            return redis_reply::error(std::string(k_bitfield_ro));
        }
    }
    return run_bitfield(nullptr, bytes, ops).first;
}

}  // namespace redis_bitmap_detail

/// The bit read `id` of a string value's `bytes` (`nullopt`: no such key),
/// with `args` the arguments after the key; `nullopt` for another id.
[[nodiscard]] inline auto evaluate_redis_bit_read(std::optional<std::string_view> bytes,
                                                  redis_command_id id,
                                                  std::span<const std::string> args)
    -> std::optional<redis_reply> {
    switch (id) {
        case redis_command_id::getbit:
            return redis_bitmap_detail::getbit(bytes, args);
        case redis_command_id::bitcount:
            return redis_bitmap_detail::bitcount(bytes, args);
        case redis_command_id::bitpos:
            return redis_bitmap_detail::bitpos(bytes, args);
        case redis_command_id::bitfield_ro:
            return redis_bitmap_detail::bitfield_ro(bytes, args);
        default:
            return std::nullopt;
    }
}

/// Applies one bit-command `exec` record at command time `t`. `Store` is
/// the interface `apply_redis_string_exec` takes. Returns `nullopt` for a
/// command id this file does not apply.
template<typename Store>
auto apply_redis_bitmap_exec(Store& store, const redis_kv_exec_command& c, std::uint64_t t)
    -> std::optional<redis_reply> {
    using namespace redis_string_detail;
    const auto id = static_cast<redis_command_id>(c._command_id);
    if (!redis_bitmap_detail::is_bit_write(id)) {
        return std::nullopt;
    }
    const auto& a = c._args;
    const auto syntax = [] { return redis_reply::error(std::string(k_syntax)); };
    const auto live = [&](const std::string& key) {
        auto e = store.find(key);
        if (e && e->_expire_at_ms != 0 && e->_expire_at_ms <= t) {
            e = nullptr;
        }
        return e;
    };

    if (id == redis_command_id::setbit) {
        if (a.size() != 3) {
            return syntax();
        }
        const auto offset = parse_u64(a[1]);
        if (!offset || (a[2] != "0" && a[2] != "1")) {
            return syntax();
        }
        const auto e = live(a[0]);
        if (e && redis_entry_type(*e) != redis_value_type::string) {
            return redis_reply::error(std::string(k_redis_wrongtype));
        }
        const auto byte = static_cast<std::size_t>(*offset >> 3U);
        const auto shift = 7U - static_cast<unsigned>(*offset & 7U);
        std::vector<std::byte> next = e ? e->_value : std::vector<std::byte>{};
        const bool grows = !e || next.size() < byte + 1;
        if (next.size() < byte + 1) {
            next.resize(byte + 1, std::byte{0});
        }
        const auto old = (std::to_integer<unsigned>(next[byte]) >> shift) & 1U;
        const unsigned on = a[2] == "1" ? 1U : 0U;
        if (!grows && old == on) {
            return redis_reply::integer(old);
        }
        if (e && !may_mutate_key(c, 0)) {
            return redis_reply::error(std::string(k_conflict));
        }
        next[byte] = static_cast<std::byte>(
            (std::to_integer<unsigned>(next[byte]) & ~(1U << shift)) | (on << shift));
        store.put(a[0], std::move(next), e ? e->_expire_at_ms : 0);
        return redis_reply::integer(old);
    }

    if (id == redis_command_id::bitfield) {
        if (a.empty()) {
            return syntax();
        }
        auto parsed =
            redis_bitmap_detail::parse_bitfield(std::span(a).subspan(1), k_redis_max_string_bytes);
        if (auto* refusal = std::get_if<redis_reply>(&parsed)) {
            return std::move(*refusal);
        }
        const auto& ops = std::get<std::vector<redis_bitmap_detail::bitfield_op>>(parsed);
        const auto e = live(a[0]);
        // Only GETs: a read, which leaves an absent key absent.
        std::optional<std::uint64_t> last_bit;
        for (const auto& op : ops) {
            if (op._code != redis_bitmap_detail::bitfield_op::code::get) {
                last_bit = std::max(last_bit.value_or(0), op._offset + op._bits - 1);
            }
        }
        if (e && redis_entry_type(*e) != redis_value_type::string) {
            return redis_reply::error(std::string(k_redis_wrongtype));
        }
        if (!last_bit) {
            std::optional<std::string_view> bytes;
            if (e) {
                bytes = std::string_view(reinterpret_cast<const char*>(e->_value.data()),
                                         e->_value.size());
            }
            return redis_bitmap_detail::run_bitfield(nullptr, bytes, ops).first;
        }
        std::vector<std::byte> next = e ? e->_value : std::vector<std::byte>{};
        const auto need = static_cast<std::size_t>(*last_bit >> 3U) + 1;
        const bool grows = !e || next.size() < need;
        if (next.size() < need) {
            next.resize(need, std::byte{0});
        }
        auto [reply, changed] = redis_bitmap_detail::run_bitfield(&next, std::nullopt, ops);
        if (!grows && !changed) {
            return std::move(reply);
        }
        if (e && !may_mutate_key(c, 0)) {
            return redis_reply::error(std::string(k_conflict));
        }
        store.put(a[0], std::move(next), e ? e->_expire_at_ms : 0);
        return std::move(reply);
    }

    // BITOP dst OP src...
    if (a.size() < 3) {
        return syntax();
    }
    const auto& op = a[1];
    if (op != "AND" && op != "OR" && op != "XOR" && op != "NOT") {
        return syntax();
    }
    std::vector<std::vector<std::byte>> src;
    src.reserve(a.size() - 2);
    std::size_t max_len = 0;
    for (std::size_t i = 2; i < a.size(); ++i) {
        const auto e = live(a[i]);
        if (!e) {
            src.emplace_back();
            continue;
        }
        if (redis_entry_type(*e) != redis_value_type::string) {
            return redis_reply::error(std::string(k_redis_wrongtype));
        }
        src.push_back(e->_value);
        max_len = std::max(max_len, src.back().size());
    }
    const auto dst = live(a[0]);
    if (max_len == 0) {
        if (dst) {
            if (!may_mutate_key(c, 0)) {
                return redis_reply::error(std::string(k_conflict));
            }
            (void)store.erase(a[0]);
        }
        return redis_reply::integer(0);
    }
    std::vector<std::byte> out(max_len);
    const auto at = [](const std::vector<std::byte>& v, std::size_t j) {
        return j < v.size() ? std::to_integer<unsigned>(v[j]) : 0U;
    };
    for (std::size_t j = 0; j < max_len; ++j) {
        unsigned v = at(src[0], j);
        if (op == "NOT") {
            v = ~v;
        }
        for (std::size_t i = 1; i < src.size(); ++i) {
            const auto b = at(src[i], j);
            if (op == "AND") {
                v &= b;
            } else if (op == "OR") {
                v |= b;
            } else {
                v ^= b;
            }
        }
        out[j] = static_cast<std::byte>(v & 0xFFU);
    }
    if (dst && !may_mutate_key(c, 0) &&
        (redis_entry_type(*dst) != redis_value_type::string || dst->_value != out ||
         dst->_expire_at_ms != 0)) {
        return redis_reply::error(std::string(k_conflict));
    }
    store.put(a[0], std::move(out), 0);
    return redis_reply::integer(static_cast<std::int64_t>(max_len));
}

}  // namespace kythira
