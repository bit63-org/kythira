// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_hyperloglog.hpp
/// The HyperLogLog commands (.kiro/specs/redis-general-data-types/ task 41,
/// Requirements 41.2 and 41.3): `PFADD`, `PFCOUNT` and `PFMERGE` on the
/// `HYLL` string values of Redis, byte for byte.
///
/// A HyperLogLog stays a `string` value holding Redis's own layout: the
/// 16-byte header (`HYLL`, the encoding, three reserved bytes, the cached
/// cardinality in little endian with its top bit set when stale) and
/// 16384 six-bit registers, sparse (ZERO, XZERO and VAL opcodes) or dense
/// (12288 bytes). The hash is Redis's MurmurHash64A with seed
/// `0xadc83b19`, a sparse value turns dense at a register above 32 or past
/// 3000 bytes (Redis's default `hll-sparse-max-bytes`, which this gateway
/// does not make configurable), and the estimate is Ertl's, as in Redis
/// 7.4.12's hyperloglog.c, which this file ports by algorithm. So a value
/// moved with `DUMP`/`RESTORE`, `GET`/`SET` or an RDB file reads the same
/// on both sides.
///
/// The writes are `exec` records, decided in `apply()`:
///
/// | command id | arguments after the name | reply                      |
/// |------------|--------------------------|----------------------------|
/// | `PFADD`    | key element...           | 1 if a register changed    |
/// | `PFMERGE`  | dst src...               | `OK`                       |
///
/// `PFMERGE`'s destination is also its first source, as in Redis, where
/// `argv[1]` is merged with the rest.
///
/// `PFCOUNT` is a read (`evaluate_redis_pfcount`): it answers a valid
/// cached cardinality and otherwise computes one, but never writes the
/// cache back (deviation D14). Redis stores the count in the value, which
/// makes a read a write that every replica would have to apply; here the
/// cache stays stale, so the value's bytes 8-15 can differ from a Redis
/// that counted the same key, and nothing else does.

#include <kythira/redis/redis_command_ids.hpp>
#include <kythira/redis/redis_kv_commands.hpp>
#include <kythira/redis/redis_reply.hpp>
#include <kythira/redis/redis_string_exec.hpp>
#include <kythira/redis/redis_value.hpp>

#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira {

namespace redis_hll_detail {

inline constexpr std::string_view k_not_hll =
    "WRONGTYPE Key is not a valid HyperLogLog string value.";
inline constexpr std::string_view k_invalid = "INVALIDOBJ Corrupted HLL object detected";

inline constexpr unsigned k_p = 14;
inline constexpr unsigned k_q = 64 - k_p;
inline constexpr std::size_t k_registers = std::size_t{1} << k_p;
inline constexpr unsigned k_bits = 6;
inline constexpr unsigned k_register_max = (1U << k_bits) - 1;
inline constexpr std::size_t k_header = 16;
inline constexpr std::size_t k_dense_size = k_header + (k_registers * k_bits + 7) / 8;
inline constexpr std::uint8_t k_dense = 0;
inline constexpr std::uint8_t k_sparse = 1;
inline constexpr unsigned k_sparse_val_max_value = 32;
inline constexpr unsigned k_sparse_val_max_len = 4;
inline constexpr unsigned k_sparse_zero_max_len = 64;
inline constexpr unsigned k_sparse_xzero_max_len = 16384;
/// Redis's default `hll-sparse-max-bytes`.
inline constexpr std::size_t k_sparse_max_bytes = 3000;
inline constexpr double k_alpha_inf = 0.721347520444481703680;

[[nodiscard]] inline auto is_hll_write(redis_command_id id) noexcept -> bool {
    return id == redis_command_id::pfadd || id == redis_command_id::pfmerge;
}

/// Redis's MurmurHash64A, endian neutral.
[[nodiscard]] inline auto murmur64a(std::string_view key, std::uint64_t seed) noexcept
    -> std::uint64_t {
    constexpr std::uint64_t m = 0xc6a4a7935bd1e995ULL;
    constexpr unsigned r = 47;
    const auto len = key.size();
    std::uint64_t h = seed ^ (static_cast<std::uint64_t>(len) * m);
    const auto* data = reinterpret_cast<const unsigned char*>(key.data());
    const std::size_t blocks = len - (len & 7U);
    for (std::size_t i = 0; i < blocks; i += 8) {
        std::uint64_t k = 0;
        for (unsigned b = 0; b < 8; ++b) {
            k |= std::uint64_t{data[i + b]} << (8U * b);
        }
        k *= m;
        k ^= k >> r;
        k *= m;
        h ^= k;
        h *= m;
    }
    const auto* tail = data + blocks;
    const auto rest = len & 7U;
    if (rest != 0) {
        for (auto b = rest; b > 0; --b) {
            h ^= std::uint64_t{tail[b - 1]} << (8U * (b - 1));
        }
        h *= m;
    }
    h ^= h >> r;
    h *= m;
    h ^= h >> r;
    return h;
}

/// hllPatLen: the register `element` hashes to and its run length.
[[nodiscard]] inline auto pattern(std::string_view element) noexcept
    -> std::pair<std::size_t, std::uint8_t> {
    auto hash = murmur64a(element, 0xadc83b19ULL);
    const auto index = static_cast<std::size_t>(hash & (k_registers - 1));
    hash >>= k_p;
    hash |= std::uint64_t{1} << k_q;
    std::uint64_t bit = 1;
    std::uint8_t count = 1;
    while ((hash & bit) == 0) {
        ++count;
        bit <<= 1U;
    }
    return {index, count};
}

/// The byte at `i`, or the zero an sds string's terminator reads as.
[[nodiscard]] inline auto at(std::string_view s, std::size_t i) noexcept -> unsigned {
    return i < s.size() ? static_cast<unsigned char>(s[i]) : 0U;
}

[[nodiscard]] inline auto dense_get(std::string_view regs, std::size_t n) noexcept -> unsigned {
    const auto byte = n * k_bits / 8;
    const auto fb = (n * k_bits) & 7U;
    const auto b0 = at(regs, byte);
    const auto b1 = at(regs, byte + 1);
    return ((b0 >> fb) | (b1 << (8 - fb))) & k_register_max;
}

inline void dense_put(std::string& s, std::size_t n, unsigned v) noexcept {
    const auto off = k_header;
    const auto byte = off + n * k_bits / 8;
    const auto fb = (n * k_bits) & 7U;
    const auto fb8 = 8 - fb;
    auto b = static_cast<unsigned char>(s[byte]);
    b = static_cast<unsigned char>((b & ~(k_register_max << fb)) | (v << fb));
    s[byte] = static_cast<char>(b);
    // The last register's high byte is the sds terminator, always left 0.
    if (byte + 1 < s.size()) {
        auto c = static_cast<unsigned char>(s[byte + 1]);
        c = static_cast<unsigned char>((c & ~(k_register_max >> fb8)) | (v >> fb8));
        s[byte + 1] = static_cast<char>(c);
    }
}

[[nodiscard]] inline auto registers(std::string_view s) noexcept -> std::string_view {
    return s.substr(k_header);
}

/// hllDenseSet: 1 when the register grew.
inline auto dense_set(std::string& s, std::size_t n, std::uint8_t count) noexcept -> int {
    if (count > dense_get(registers(s), n)) {
        dense_put(s, n, count);
        return 1;
    }
    return 0;
}

inline void invalidate_cache(std::string& s) noexcept {
    s[15] = static_cast<char>(static_cast<unsigned char>(s[15]) | 0x80U);
}

// The sparse opcodes.
[[nodiscard]] inline auto is_zero(unsigned b) noexcept -> bool {
    return (b & 0xc0U) == 0;
}
[[nodiscard]] inline auto is_xzero(unsigned b) noexcept -> bool {
    return (b & 0xc0U) == 0x40U;
}
[[nodiscard]] inline auto is_val(unsigned b) noexcept -> bool {
    return (b & 0x80U) != 0;
}
[[nodiscard]] inline auto zero_len(unsigned b) noexcept -> unsigned {
    return (b & 0x3fU) + 1;
}
[[nodiscard]] inline auto xzero_len(unsigned b, unsigned next) noexcept -> unsigned {
    return (((b & 0x3fU) << 8U) | next) + 1;
}
[[nodiscard]] inline auto val_value(unsigned b) noexcept -> unsigned {
    return ((b >> 2U) & 0x1fU) + 1;
}
[[nodiscard]] inline auto val_len(unsigned b) noexcept -> unsigned {
    return (b & 0x3U) + 1;
}
[[nodiscard]] inline auto val_op(unsigned value, unsigned len) noexcept -> char {
    return static_cast<char>((((value - 1) << 2U) | (len - 1)) | 0x80U);
}
[[nodiscard]] inline auto zero_op(unsigned len) noexcept -> char {
    return static_cast<char>(len - 1);
}
inline void xzero_ops(std::string& out, unsigned len) {
    const auto l = len - 1;
    out.push_back(static_cast<char>((l >> 8U) | 0x40U));
    out.push_back(static_cast<char>(l & 0xffU));
}

/// Walks a sparse value's opcodes, calling `run(first, length, value)` for
/// each (value 0 for ZERO and XZERO), and returns how many registers they
/// cover. An opcode that would run past the last register stops the walk
/// with `ok` false: Redis 7.4.12 refuses such a value wherever it reads
/// one, where earlier 7.4 releases only refused an overlong VAL.
template<typename Run> auto walk_sparse(std::string_view s, bool& ok, Run&& run) -> std::size_t {
    std::size_t idx = 0;
    std::size_t p = k_header;
    while (p < s.size()) {
        const auto b = at(s, p);
        std::size_t len = 0;
        unsigned value = 0;
        std::size_t oplen = 1;
        if (is_zero(b)) {
            len = zero_len(b);
        } else if (is_xzero(b)) {
            len = xzero_len(b, at(s, p + 1));
            oplen = 2;
        } else {
            len = val_len(b);
            value = val_value(b);
        }
        if (len + idx > k_registers) {
            ok = false;
            return idx;
        }
        run(idx, len, value);
        idx += len;
        p += oplen;
    }
    return idx;
}

/// createHLLObject: an empty sparse value.
[[nodiscard]] inline auto create() -> std::string {
    std::string s(k_header, '\0');
    s[0] = 'H';
    s[1] = 'Y';
    s[2] = 'L';
    s[3] = 'L';
    s[4] = static_cast<char>(k_sparse);
    auto left = k_registers;
    while (left != 0) {
        const auto n = std::min<std::size_t>(left, k_sparse_xzero_max_len);
        xzero_ops(s, static_cast<unsigned>(n));
        left -= n;
    }
    return s;
}

/// isHLLObjectOrReply's checks past the type: `HYLL`, a known encoding,
/// and a dense value's exact size.
[[nodiscard]] inline auto valid(std::string_view s) noexcept -> bool {
    if (s.size() < k_header || s.substr(0, 4) != "HYLL") {
        return false;
    }
    const auto encoding = at(s, 4);
    if (encoding > k_sparse) {
        return false;
    }
    return encoding != k_dense || s.size() == k_dense_size;
}

/// hllSparseToDense; false when the sparse value is corrupt (then `s` is
/// left as it was).
inline auto sparse_to_dense(std::string& s) -> bool {
    if (at(s, 4) == k_dense) {
        return true;
    }
    std::string dense(k_dense_size, '\0');
    std::memcpy(dense.data(), s.data(), k_header);
    dense[4] = static_cast<char>(k_dense);
    bool ok = true;
    const auto idx = walk_sparse(s, ok, [&](std::size_t first, std::size_t run, unsigned v) {
        for (std::size_t i = 0; i < run; ++i) {
            dense_put(dense, first + i, v);
        }
    });
    if (!ok || idx != k_registers) {
        return false;
    }
    s = std::move(dense);
    return true;
}

/// hllSparseSet: 1 when the register grew, 0 when it did not, -1 for a
/// corrupt value. May turn `s` dense.
inline auto sparse_set(std::string& s, std::size_t index, std::uint8_t count) -> int {
    const auto promote = [&]() -> int {
        if (!sparse_to_dense(s)) {
            return -1;
        }
        (void)dense_set(s, index, count);
        return 1;
    };
    if (count > k_sparse_val_max_value) {
        return promote();
    }

    // Step 1: the opcode covering `index`.
    const std::size_t sparse = k_header;
    std::size_t end = s.size();
    std::size_t p = sparse;
    std::size_t first = 0;
    std::optional<std::size_t> prev;
    std::size_t span = 0;
    while (p < end) {
        std::size_t oplen = 1;
        const auto b = at(s, p);
        if (is_zero(b)) {
            span = zero_len(b);
        } else if (is_val(b)) {
            span = val_len(b);
        } else {
            span = xzero_len(b, at(s, p + 1));
            oplen = 2;
        }
        if (index <= first + span - 1) {
            break;
        }
        prev = p;
        p += oplen;
        first += span;
    }
    if (span == 0 || p >= end) {
        return -1;
    }
    const auto op = at(s, p);
    std::optional<std::size_t> next = is_xzero(op) ? p + 2 : p + 1;
    if (*next >= end) {
        next.reset();
    }
    const bool zero = is_zero(op);
    const bool xzero = is_xzero(op);
    const bool val = !zero && !xzero;
    const std::size_t runlen = zero    ? zero_len(op)
                               : xzero ? xzero_len(op, at(s, p + 1))
                                       : val_len(op);

    bool updated = false;
    if (val) {
        if (val_value(op) >= count) {
            return 0;  // Case A.
        }
        if (runlen == 1) {
            s[p] = val_op(count, 1);  // Case B.
            updated = true;
        }
    }
    if (!updated && zero && runlen == 1) {
        s[p] = val_op(count, 1);  // Case C.
        updated = true;
    }
    if (!updated) {
        // Case D: split the opcode into up to three.
        std::string seq;
        const auto last = first + span - 1;
        if (zero || xzero) {
            const auto put_zeros = [&](std::size_t len) {
                if (len > k_sparse_zero_max_len) {
                    xzero_ops(seq, static_cast<unsigned>(len));
                } else {
                    seq.push_back(zero_op(static_cast<unsigned>(len)));
                }
            };
            if (index != first) {
                put_zeros(index - first);
            }
            seq.push_back(val_op(count, 1));
            if (index != last) {
                put_zeros(last - index);
            }
        } else {
            const auto cur = val_value(op);
            if (index != first) {
                seq.push_back(val_op(cur, static_cast<unsigned>(index - first)));
            }
            seq.push_back(val_op(count, 1));
            if (index != last) {
                seq.push_back(val_op(cur, static_cast<unsigned>(last - index)));
            }
        }
        // Step 3: the new sequence in place of the old opcode.
        const std::size_t oldlen = xzero ? 2 : 1;
        const auto delta =
            static_cast<std::ptrdiff_t>(seq.size()) - static_cast<std::ptrdiff_t>(oldlen);
        if (delta > 0 && s.size() + static_cast<std::size_t>(delta) > k_sparse_max_bytes) {
            return promote();
        }
        const auto new_size =
            static_cast<std::size_t>(static_cast<std::ptrdiff_t>(s.size()) + delta);
        if (next) {
            s.replace(p, oldlen, seq);
        } else {
            s.resize(std::max(new_size, p + seq.size()), '\0');
            std::memcpy(s.data() + p, seq.data(), seq.size());
            s.resize(new_size);
        }
        end = s.size();
    }

    // Step 4: merge adjacent VAL opcodes of one value.
    p = prev.value_or(sparse);
    int scan = 5;
    while (p < end) {
        if (scan-- == 0) {
            break;
        }
        const auto b = at(s, p);
        if (is_xzero(b)) {
            p += 2;
            continue;
        }
        if (is_zero(b)) {
            ++p;
            continue;
        }
        if (p + 1 < end && is_val(at(s, p + 1))) {
            const auto v1 = val_value(b);
            const auto v2 = val_value(at(s, p + 1));
            if (v1 == v2) {
                const auto len = val_len(b) + val_len(at(s, p + 1));
                if (len <= k_sparse_val_max_len) {
                    s[p + 1] = val_op(v1, len);
                    s.erase(p, 1);
                    --end;
                    continue;
                }
            }
        }
        ++p;
    }
    invalidate_cache(s);
    return 1;
}

/// hllAdd: 1 when a register grew, 0 when none did, -1 for a corrupt value.
inline auto add(std::string& s, std::string_view element) -> int {
    const auto [index, count] = pattern(element);
    switch (at(s, 4)) {
        case k_dense:
            return dense_set(s, index, count);
        case k_sparse:
            return sparse_set(s, index, count);
        default:
            return -1;
    }
}

using raw_registers = std::array<std::uint8_t, k_registers>;

/// hllMerge: `max[i] = MAX(max[i], s[i])`; false for a corrupt sparse value.
inline auto merge(raw_registers& max, std::string_view s) noexcept -> bool {
    if (at(s, 4) == k_dense) {
        const auto regs = registers(s);
        for (std::size_t i = 0; i < k_registers; ++i) {
            const auto v = static_cast<std::uint8_t>(dense_get(regs, i));
            max[i] = std::max(max[i], v);
        }
        return true;
    }
    bool ok = true;
    const auto n = walk_sparse(s, ok, [&](std::size_t first, std::size_t run, unsigned v) {
        for (std::size_t i = 0; i < run; ++i) {
            max[first + i] = std::max(max[first + i], static_cast<std::uint8_t>(v));
        }
    });
    return ok && n == k_registers;
}

[[nodiscard]] inline auto sigma(double x) -> double {
    if (x == 1.) {
        return std::numeric_limits<double>::infinity();
    }
    double z_prime = 0;
    double y = 1;
    double z = x;
    do {
        x *= x;
        z_prime = z;
        z += x * y;
        y += y;
    } while (z_prime != z);
    return z;
}

[[nodiscard]] inline auto tau(double x) -> double {
    if (x == 0. || x == 1.) {
        return 0.;
    }
    double z_prime = 0;
    double y = 1.0;
    double z = 1 - x;
    do {
        x = std::sqrt(x);
        z_prime = z;
        y *= 0.5;
        z -= std::pow(1 - x, 2) * y;
    } while (z_prime != z);
    return z / 3;
}

/// hllCount's estimate from a register histogram.
[[nodiscard]] inline auto estimate(const std::array<int, 64>& histo) -> std::uint64_t {
    const double m = k_registers;
    double z = m * tau((m - histo[k_q + 1]) / m);
    for (auto j = k_q; j >= 1; --j) {
        z += histo[j];
        z *= 0.5;
    }
    z += m * sigma(histo[0] / m);
    return static_cast<std::uint64_t>(std::llround(k_alpha_inf * m * m / z));
}

/// hllCount of a value; `nullopt` for a corrupt sparse value.
[[nodiscard]] inline auto count(std::string_view s) -> std::optional<std::uint64_t> {
    std::array<int, 64> histo{};
    if (at(s, 4) == k_dense) {
        const auto regs = registers(s);
        for (std::size_t i = 0; i < k_registers; ++i) {
            ++histo[dense_get(regs, i)];
        }
        return estimate(histo);
    }
    bool ok = true;
    const auto idx = walk_sparse(s, ok, [&](std::size_t, std::size_t run, unsigned v) {
        histo[v] += static_cast<int>(run);
    });
    if (!ok || idx != k_registers) {
        return std::nullopt;
    }
    return estimate(histo);
}

[[nodiscard]] inline auto count_raw(const raw_registers& regs) -> std::uint64_t {
    std::array<int, 64> histo{};
    for (const auto r : regs) {
        ++histo[r & 63U];
    }
    return estimate(histo);
}

/// The cached cardinality, when its stale bit is clear.
[[nodiscard]] inline auto cached(std::string_view s) noexcept -> std::optional<std::uint64_t> {
    if ((at(s, 15) & 0x80U) != 0) {
        return std::nullopt;
    }
    std::uint64_t card = 0;
    for (unsigned i = 0; i < 8; ++i) {
        card |= std::uint64_t{at(s, 8 + i)} << (8U * i);
    }
    return card;
}

[[nodiscard]] inline auto text_of(const std::vector<std::byte>& v) -> std::string {
    return {reinterpret_cast<const char*>(v.data()), v.size()};
}

[[nodiscard]] inline auto bytes_of(std::string_view s) -> std::vector<std::byte> {
    const auto* p = reinterpret_cast<const std::byte*>(s.data());
    return {p, p + s.size()};
}

}  // namespace redis_hll_detail

/// One key's value as `PFCOUNT` sees it: `nullopt` for no key, otherwise
/// the string's bytes or, for another type, `is_string` false.
struct redis_pfcount_operand {
    bool _is_string = true;
    std::string_view _bytes;
};

/// `PFCOUNT key [key ...]` over the keys' values, in Redis's order: a
/// non-string key answers `WRONGTYPE`, a string that is no HyperLogLog
/// the HyperLogLog `WRONGTYPE`, and a corrupt sparse value `INVALIDOBJ`.
/// One key answers its valid cache or its computed count, never storing
/// it (deviation D14); several answer the count of their union.
[[nodiscard]] inline auto evaluate_redis_pfcount(
    std::span<const std::optional<redis_pfcount_operand>> keys) -> redis_reply {
    using namespace redis_hll_detail;
    const auto check = [](const redis_pfcount_operand& o) -> std::optional<redis_reply> {
        if (!o._is_string) {
            return redis_reply::error(std::string(k_redis_wrongtype));
        }
        if (!valid(o._bytes)) {
            return redis_reply::error(std::string(k_not_hll));
        }
        return std::nullopt;
    };
    if (keys.size() == 1) {
        if (!keys[0]) {
            return redis_reply::integer(0);
        }
        if (auto e = check(*keys[0])) {
            return std::move(*e);
        }
        if (auto c = cached(keys[0]->_bytes)) {
            return redis_reply::integer(static_cast<std::int64_t>(*c));
        }
        const auto c = count(keys[0]->_bytes);
        if (!c) {
            return redis_reply::error(std::string(k_invalid));
        }
        return redis_reply::integer(static_cast<std::int64_t>(*c));
    }
    raw_registers max{};
    for (const auto& k : keys) {
        if (!k) {
            continue;
        }
        if (auto e = check(*k)) {
            return std::move(*e);
        }
        if (!merge(max, k->_bytes)) {
            return redis_reply::error(std::string(k_invalid));
        }
    }
    return redis_reply::integer(static_cast<std::int64_t>(count_raw(max)));
}

/// Applies one `PFADD` or `PFMERGE` record at command time `t`. `Store`
/// is the interface `apply_redis_string_exec` takes. Returns `nullopt` for
/// a command id this file does not apply.
template<typename Store>
auto apply_redis_hll_exec(Store& store, const redis_kv_exec_command& c, std::uint64_t t)
    -> std::optional<redis_reply> {
    using namespace redis_hll_detail;
    using redis_string_detail::k_conflict;
    using redis_string_detail::may_mutate_key;
    const auto id = static_cast<redis_command_id>(c._command_id);
    if (!is_hll_write(id)) {
        return std::nullopt;
    }
    const auto& a = c._args;
    if (a.empty()) {
        return redis_reply::error(std::string(redis_string_detail::k_syntax));
    }
    const auto live = [&](const std::string& key) {
        auto e = store.find(key);
        if (e && e->_expire_at_ms != 0 && e->_expire_at_ms <= t) {
            e = nullptr;
        }
        return e;
    };
    // isHLLObjectOrReply.
    const auto refusal = [](const auto& e) -> std::optional<redis_reply> {
        if (redis_entry_type(*e) != redis_value_type::string) {
            return redis_reply::error(std::string(k_redis_wrongtype));
        }
        if (!valid(text_of(e->_value))) {
            return redis_reply::error(std::string(k_not_hll));
        }
        return std::nullopt;
    };

    if (id == redis_command_id::pfadd) {
        const auto e = live(a[0]);
        std::string value;
        bool updated = false;
        if (!e) {
            value = create();
            updated = true;
        } else {
            if (auto r = refusal(e)) {
                return r;
            }
            value = text_of(e->_value);
        }
        const auto store_value = [&] {
            store.put(a[0], bytes_of(value), e ? e->_expire_at_ms : 0);
        };
        for (std::size_t i = 1; i < a.size(); ++i) {
            const auto r = add(value, a[i]);
            if (r == 1) {
                updated = true;
            } else if (r == -1) {
                // Redis keeps what the earlier elements changed in place,
                // and answers the error.
                if (e && value != text_of(e->_value) && may_mutate_key(c, 0)) {
                    store_value();
                }
                return redis_reply::error(std::string(k_invalid));
            }
        }
        if (!updated) {
            return redis_reply::integer(0);
        }
        invalidate_cache(value);
        if (e && value != text_of(e->_value) && !may_mutate_key(c, 0)) {
            return redis_reply::error(std::string(k_conflict));
        }
        store_value();
        return redis_reply::integer(1);
    }

    // PFMERGE dst src...: the destination is the first source.
    raw_registers max{};
    bool use_dense = false;
    for (const auto& key : a) {
        const auto e = live(key);
        if (!e) {
            continue;
        }
        if (auto r = refusal(e)) {
            return r;
        }
        const auto text = text_of(e->_value);
        if (at(text, 4) == k_dense) {
            use_dense = true;
        }
        if (!merge(max, text)) {
            return redis_reply::error(std::string(k_invalid));
        }
    }
    const auto dst = live(a[0]);
    std::string value = dst ? text_of(dst->_value) : create();
    if (use_dense && !sparse_to_dense(value)) {
        return redis_reply::error(std::string(k_invalid));
    }
    for (std::size_t j = 0; j < k_registers; ++j) {
        if (max[j] == 0) {
            continue;
        }
        if (at(value, 4) == k_dense) {
            (void)dense_set(value, j, max[j]);
        } else {
            (void)sparse_set(value, j, max[j]);
        }
    }
    invalidate_cache(value);
    if (dst && value != text_of(dst->_value) && !may_mutate_key(c, 0)) {
        return redis_reply::error(std::string(k_conflict));
    }
    store.put(a[0], bytes_of(value), dst ? dst->_expire_at_ms : 0);
    return redis_reply::simple("OK");
}

}  // namespace kythira
