// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// Redis 8's cuckoo filters (redis-general-data-types task 50,
/// Requirement 48.2), laid out, hashed and kicked as RedisBloom 8.0 does,
/// so the same items land in the same slots and `CF.SCANDUMP` answers the
/// same bytes:
///
/// - An item's hash `h` is MurmurHash64A of its bytes with seed 0; its
///   fingerprint is `h % 255 + 1` (a slot holding 0 is empty), its first
///   bucket `h` and its other `h ^ (fingerprint * 0x5bd1e995)`, each taken
///   modulo a filter's bucket count.
/// - A filter has `nextpow2(capacity / bucket size)` buckets of `bucket
///   size` one-byte slots. When neither bucket of any filter has a free
///   slot, the item kicks fingerprints through the newest filter, up to
///   `max iterations` times, and puts every one back if that fails; then
///   a new filter of `expansion ^ filters` times the first's buckets is
///   added, unless the expansion is 0. A filter has at most 32.
/// - A delete clears the newest filter's copy; when more than a tenth of
///   the items have been deleted and there are several filters, the
///   newer filters' fingerprints move down into older ones, and a newest
///   filter left empty goes.
///
/// The value is immutable: a write copies the pages of slots it changes
/// and shares the rest (redis_bloom::bitmap). The binary form used in
/// snapshots, engine rows and `KYTHIRA.INSTALL` is `CF.SCANDUMP`'s: its
/// header, then each filter's slots in order.

#include <kythira/redis/redis_bloom.hpp>

#include <algorithm>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace kythira::redis_cuckoo {

using redis_bloom::bitmap;

/// What the module creates a filter with when a write names a missing key
/// (its `cf-initial-size`), and its other defaults and bounds.
inline constexpr std::uint64_t k_default_capacity = 1024;
inline constexpr std::uint64_t k_default_bucket_size = 2;
inline constexpr std::uint64_t k_default_iterations = 20;
inline constexpr std::uint64_t k_default_expansion = 1;
inline constexpr std::uint64_t k_max_capacity = 1ULL << 30U;
inline constexpr std::uint64_t k_max_bucket_size = 255;
inline constexpr std::uint64_t k_max_iterations = 65535;
inline constexpr std::uint64_t k_max_expansion = 32768;
/// A filter that holds this many filters takes no more items.
inline constexpr std::size_t k_max_filters = 32;
/// The most bytes one `CF.SCANDUMP` chunk carries.
inline constexpr std::uint64_t k_max_chunk = 16ULL * 1024 * 1024;
/// `CF.SCANDUMP`'s header: items, buckets, deletes and filters (8 bytes
/// each), then bucket size, iterations and expansion (2 bytes each).
inline constexpr std::size_t k_header_bytes = 38;
/// The sizes `CF.INFO`'s Size counts for the filter and for each of its
/// filters (the module's structs), beside the slots.
inline constexpr std::uint64_t k_overhead = 40;
inline constexpr std::uint64_t k_filter_overhead = 16;

/// The least power of two at or above `n` (0 for 0).
[[nodiscard]] constexpr auto next_pow2(std::uint64_t n) noexcept -> std::uint64_t {
    return n <= 1 ? n : std::bit_ceil(n);
}

/// The first filter's bucket count for `capacity` items.
[[nodiscard]] constexpr auto buckets_for(std::uint64_t capacity, std::uint64_t bucket_size) noexcept
    -> std::uint64_t {
    const auto n = next_pow2(capacity / bucket_size);
    return n == 0 ? 1 : n;
}

/// `base * expansion^power`, or `nullopt` past 2^62.
[[nodiscard]] constexpr auto grown(std::uint64_t base, std::uint64_t expansion,
                                   std::size_t power) noexcept -> std::optional<std::uint64_t> {
    constexpr std::uint64_t limit = 1ULL << 62U;
    std::uint64_t n = base;
    for (std::size_t i = 0; i < power; ++i) {
        if (expansion != 0 && n > limit / expansion) {
            return std::nullopt;
        }
        n *= expansion;
    }
    return n;
}

/// An item's place: its fingerprint and its two bucket hashes.
struct lookup {
    std::uint64_t _i1 = 0;
    std::uint64_t _i2 = 0;
    std::uint8_t _fp = 0;
};

[[nodiscard]] constexpr auto alt_hash(std::uint8_t fp, std::uint64_t index) noexcept
    -> std::uint64_t {
    return index ^ (static_cast<std::uint64_t>(fp) * 0x5bd1e995ULL);
}

[[nodiscard]] inline auto lookup_of(std::string_view item) noexcept -> lookup {
    const auto h = redis_bloom::murmur64a(item, 0);
    lookup l;
    l._fp = static_cast<std::uint8_t>((h % 255) + 1);
    l._i1 = h;
    l._i2 = alt_hash(l._fp, h);
    return l;
}

/// One filter's slots (the module's `SubCF`).
struct sub {
    std::uint64_t _buckets = 0;
    bitmap _slots;
};

/// A cuckoo filter (the module's `CuckooFilter`).
class filter {
public:
    filter() = default;

    /// A new empty filter; the caller has checked the values' ranges.
    [[nodiscard]] static auto make(std::uint64_t capacity, std::uint64_t bucket_size,
                                   std::uint64_t iterations, std::uint64_t expansion) -> filter {
        filter f;
        f._bucket_size = static_cast<std::uint16_t>(bucket_size);
        f._iterations = static_cast<std::uint16_t>(iterations);
        f._expansion = static_cast<std::uint16_t>(next_pow2(expansion));
        f._buckets = buckets_for(capacity, bucket_size);
        f.add_sub(f._buckets);
        return f;
    }

    /// The bytes `make` would give the filter, before it is made.
    [[nodiscard]] static constexpr auto made_bytes(std::uint64_t capacity,
                                                   std::uint64_t bucket_size) noexcept
        -> std::uint64_t {
        return k_overhead + k_filter_overhead + (buckets_for(capacity, bucket_size) * bucket_size);
    }

    [[nodiscard]] auto buckets() const noexcept -> std::uint64_t { return _buckets; }
    [[nodiscard]] auto filters() const noexcept -> std::size_t { return _subs.size(); }
    [[nodiscard]] auto items() const noexcept -> std::uint64_t { return _items; }
    [[nodiscard]] auto deletes() const noexcept -> std::uint64_t { return _deletes; }
    [[nodiscard]] auto bucket_size() const noexcept -> std::uint16_t { return _bucket_size; }
    [[nodiscard]] auto iterations() const noexcept -> std::uint16_t { return _iterations; }
    [[nodiscard]] auto expansion() const noexcept -> std::uint16_t { return _expansion; }

    [[nodiscard]] auto slot_bytes() const noexcept -> std::uint64_t {
        std::uint64_t n = 0;
        for (const auto& s : _subs) {
            n += s._slots.size();
        }
        return n;
    }

    /// `CF.INFO`'s Size: the module's structs and the slots.
    [[nodiscard]] auto info_size() const noexcept -> std::uint64_t {
        return k_overhead + (k_filter_overhead * _subs.size()) + slot_bytes();
    }

    /// What Kythira counts for the value.
    [[nodiscard]] auto bytes() const noexcept -> std::uint64_t { return info_size(); }

    [[nodiscard]] auto contains(std::string_view item) const -> bool {
        const auto l = lookup_of(item);
        for (const auto& s : _subs) {
            if (find(s, index(s, l._i1), l._fp) || find(s, index(s, l._i2), l._fp)) {
                return true;
            }
        }
        return false;
    }

    /// `CF.COUNT`: the fingerprint's copies in both buckets of every
    /// filter (twice when the buckets are one).
    [[nodiscard]] auto count(std::string_view item) const -> std::uint64_t {
        const auto l = lookup_of(item);
        std::uint64_t n = 0;
        for (const auto& s : _subs) {
            for (const auto at : {index(s, l._i1), index(s, l._i2)}) {
                for (std::uint64_t k = 0; k < _bucket_size; ++k) {
                    n += s._slots.get(at + k) == l._fp ? 1 : 0;
                }
            }
        }
        return n;
    }

    /// The outcome of one insert.
    enum class inserted : std::uint8_t {
        yes,
        exists,
        full,
        too_big
    };

    /// Inserts `item` (the module's CuckooFilter_Insert, or with `unique`
    /// its InsertUnique). `too_big`: a new filter would take the value
    /// past `max_bytes`, so nothing changed.
    auto insert(std::string_view item, bool unique, std::uint64_t max_bytes) -> inserted {
        if (unique && contains(item)) {
            return inserted::exists;
        }
        return insert_fp(lookup_of(item), max_bytes);
    }

    /// Deletes one copy of `item`, newest filter first; whether one was.
    auto remove(std::string_view item) -> bool {
        const auto l = lookup_of(item);
        for (std::size_t i = _subs.size(); i > 0; --i) {
            auto& s = _subs[i - 1];
            if (clear(s, index(s, l._i1), l._fp) || clear(s, index(s, l._i2), l._fp)) {
                --_items;
                ++_deletes;
                if (_subs.size() > 1 &&
                    static_cast<double>(_deletes) > static_cast<double>(_items) * 0.10) {
                    compact(false);
                }
                return true;
            }
        }
        return false;
    }

    /// Moves fingerprints from newer filters into older ones, newest
    /// first, dropping a newest filter it empties. `keep_going`: go on to
    /// older filters after one that could not be emptied (`CF.COMPACT`);
    /// otherwise stop there (a delete's).
    auto compact(bool keep_going) -> void {
        for (std::size_t i = _subs.size(); i > 1; --i) {
            if (!compact_one(i - 1) && !keep_going) {
                break;
            }
        }
        _deletes = 0;
    }

    /// `CF.DEBUG`'s line.
    [[nodiscard]] auto debug_line() const -> std::string {
        return "bktsize:" + std::to_string(_bucket_size) + " buckets:" + std::to_string(_buckets) +
               " items:" + std::to_string(_items) + " deletes:" + std::to_string(_deletes) +
               " filters:" + std::to_string(_subs.size()) +
               " max_iterations:" + std::to_string(_iterations) +
               " expansion:" + std::to_string(_expansion);
    }

    /// `CF.SCANDUMP`'s header.
    [[nodiscard]] auto header() const -> std::string {
        std::string out;
        put(out, _items, 8);
        put(out, _buckets, 8);
        put(out, _deletes, 8);
        put(out, _subs.size(), 8);
        put(out, _bucket_size, 2);
        put(out, _iterations, 2);
        put(out, _expansion, 2);
        return out;
    }

    /// One `CF.SCANDUMP` step: the cursor after it (0 at the end) and the
    /// bytes. A filter with no items answers the end at once. Cursor 0
    /// answers the header; cursor `c` falls in a filter at byte `c - 1`
    /// of the filters laid end to end. A filter of at most 16 MiB answers
    /// all of its slots, from its start whatever the cursor; a larger one
    /// up to 16 MiB from that byte. The cursor moves on by the bytes
    /// answered.
    [[nodiscard]] auto scandump(std::int64_t cursor) const -> std::pair<std::int64_t, std::string> {
        if (_items == 0 || cursor < 0) {
            return {0, {}};
        }
        if (cursor == 0) {
            return {1, header()};
        }
        std::uint64_t seek = static_cast<std::uint64_t>(cursor) - 1;
        for (const auto& s : _subs) {
            const auto size = s._slots.size();
            if (seek < size) {
                if (size <= k_max_chunk) {
                    return {cursor + static_cast<std::int64_t>(size), s._slots.read(0, size)};
                }
                const auto n = std::min<std::uint64_t>(k_max_chunk, size - seek);
                return {cursor + static_cast<std::int64_t>(n), s._slots.read(seek, n)};
            }
            seek -= size;
        }
        return {0, {}};
    }

    /// Why a header was refused.
    enum class header_error : std::uint8_t {
        bad_length,
        bad_values,
        too_big
    };

    /// A filter from a header `scandump(0)` gave, its slots all empty, or
    /// why not. The module takes the counts as they are and refuses no
    /// bucket size of 0 or over 255, no iterations of 0, no filters, or a
    /// bucket count that is not a power of two; Kythira also refuses an
    /// expansion of 0 with several filters (filters of no buckets) and a
    /// filter past `max_bytes`, allocating nothing.
    [[nodiscard]] static auto from_header(std::string_view in,
                                          std::uint64_t max_bytes = ~std::uint64_t{0})
        -> std::variant<filter, header_error> {
        if (in.size() != k_header_bytes) {
            return header_error::bad_length;
        }
        const auto take = [&](std::size_t at, std::size_t n) {
            std::uint64_t v = 0;
            for (std::size_t i = n; i-- > 0;) {
                v = (v << 8U) | static_cast<unsigned char>(in[at + i]);
            }
            return v;
        };
        filter f;
        f._items = take(0, 8);
        f._buckets = take(8, 8);
        f._deletes = take(16, 8);
        const auto n = take(24, 8);
        const auto bs = take(32, 2);
        f._iterations = static_cast<std::uint16_t>(take(34, 2));
        f._expansion = static_cast<std::uint16_t>(take(36, 2));
        if (bs == 0 || bs > k_max_bucket_size || f._iterations == 0 || n == 0 || n > 0xFFFFU ||
            f._buckets == 0 || !std::has_single_bit(f._buckets) || (f._expansion == 0 && n > 1)) {
            return header_error::bad_values;
        }
        f._bucket_size = static_cast<std::uint16_t>(bs);
        std::uint64_t total = k_overhead;
        std::vector<std::uint64_t> sizes;
        for (std::size_t i = 0; i < n; ++i) {
            const auto b = grown(f._buckets, f._expansion, i);
            if (!b || *b > (max_bytes / bs)) {
                return header_error::too_big;
            }
            total += k_filter_overhead + (*b * bs);
            if (total > max_bytes) {
                return header_error::too_big;
            }
            sizes.push_back(*b);
        }
        for (const auto b : sizes) {
            f.add_sub(b);
        }
        return f;
    }

    /// Writes one `CF.LOADCHUNK` data chunk, `cursor` being what
    /// `scandump` answered after it; whether it fits inside one filter.
    auto load_chunk(std::int64_t cursor, std::string_view data) -> bool {
        if (data.empty() || cursor <= 0 || static_cast<std::uint64_t>(cursor) <= data.size()) {
            return false;
        }
        std::uint64_t seek = static_cast<std::uint64_t>(cursor) - data.size() - 1;
        for (auto& s : _subs) {
            const auto size = s._slots.size();
            if (seek < size) {
                if (data.size() > size - seek) {
                    return false;
                }
                s._slots.write(seek, data);
                return true;
            }
            seek -= size;
        }
        return false;
    }

    /// The binary form: the header, then every filter's slots.
    [[nodiscard]] auto encode() const -> std::string {
        auto out = header();
        for (const auto& s : _subs) {
            s._slots.append_to(out);
        }
        return out;
    }

    /// A filter `encode` wrote, or `nullopt` for any damage.
    [[nodiscard]] static auto decode(std::string_view in) -> std::optional<filter> {
        if (in.size() < k_header_bytes) {
            return std::nullopt;
        }
        auto made =
            from_header(in.substr(0, k_header_bytes),
                        in.size() - k_header_bytes + k_overhead + (k_filter_overhead * 0xFFFFU));
        auto* f = std::get_if<filter>(&made);
        if (f == nullptr || f->slot_bytes() != in.size() - k_header_bytes) {
            return std::nullopt;
        }
        std::size_t at = k_header_bytes;
        for (auto& s : f->_subs) {
            s._slots = bitmap::of(in.substr(at, s._slots.size()));
            at += s._slots.size();
        }
        return std::move(*f);
    }

    /// The bytes this version holds that `newer` (null: none) does not
    /// share, for the MVCC store's accounting.
    [[nodiscard]] auto unshared_bytes(const filter* newer) const noexcept -> std::uint64_t {
        std::uint64_t n = k_overhead + (k_filter_overhead * _subs.size());
        for (std::size_t i = 0; i < _subs.size(); ++i) {
            n += _subs[i]._slots.unshared_bytes(
                newer != nullptr && i < newer->_subs.size() ? &newer->_subs[i]._slots : nullptr);
        }
        return n;
    }

    friend auto operator==(const filter& a, const filter& b) -> bool {
        return a.encode() == b.encode();
    }

private:
    static auto put(std::string& out, std::uint64_t v, std::size_t n) -> void {
        for (std::size_t i = 0; i < n; ++i) {
            out.push_back(static_cast<char>((v >> (8U * i)) & 0xFFU));
        }
    }

    auto add_sub(std::uint64_t buckets) -> void {
        sub s;
        s._buckets = buckets;
        s._slots = bitmap::zeros(buckets * _bucket_size);
        _subs.push_back(std::move(s));
    }

    /// The first slot of the bucket `hash` names in `s`, in the module's
    /// 32-bit arithmetic (its SubCF_GetIndex).
    [[nodiscard]] auto index(const sub& s, std::uint64_t hash) const noexcept -> std::uint64_t {
        return static_cast<std::uint32_t>((hash % s._buckets) * _bucket_size);
    }

    [[nodiscard]] auto find(const sub& s, std::uint64_t at, std::uint8_t fp) const -> bool {
        for (std::uint64_t k = 0; k < _bucket_size; ++k) {
            if (s._slots.get(at + k) == fp) {
                return true;
            }
        }
        return false;
    }

    auto clear(sub& s, std::uint64_t at, std::uint8_t fp) -> bool {
        for (std::uint64_t k = 0; k < _bucket_size; ++k) {
            if (s._slots.get(at + k) == fp) {
                s._slots.put(at + k, 0);
                return true;
            }
        }
        return false;
    }

    /// The first empty slot of either bucket of `l` in `s`.
    [[nodiscard]] auto available(const sub& s, const lookup& l) const
        -> std::optional<std::uint64_t> {
        for (const auto at : {index(s, l._i1), index(s, l._i2)}) {
            for (std::uint64_t k = 0; k < _bucket_size; ++k) {
                if (s._slots.get(at + k) == 0) {
                    return at + k;
                }
            }
        }
        return std::nullopt;
    }

    auto insert_fp(const lookup& l, std::uint64_t max_bytes) -> inserted {
        for (std::size_t i = _subs.size(); i > 0; --i) {
            auto& s = _subs[i - 1];
            if (const auto at = available(s, l)) {
                s._slots.put(*at, l._fp);
                ++_items;
                return inserted::yes;
            }
        }
        if (kick(l)) {
            ++_items;
            return inserted::yes;
        }
        if (_expansion == 0) {
            return inserted::full;
        }
        const auto b = grown(_buckets, _expansion, _subs.size());
        if (!b || *b > max_bytes / _bucket_size ||
            info_size() + k_filter_overhead + (*b * _bucket_size) > max_bytes) {
            return inserted::too_big;
        }
        add_sub(*b);
        return insert_fp(l, max_bytes);
    }

    /// The module's Filter_KOInsert on the newest filter: swap the item's
    /// fingerprint into a slot of its bucket, move the one it displaced to
    /// that one's other bucket, and so on; if no displaced fingerprint
    /// finds an empty slot in time, walk the chain back so every one is
    /// where it was.
    auto kick(const lookup& l) -> bool {
        auto& s = _subs.back();
        const auto buckets = static_cast<std::uint32_t>(s._buckets);
        const std::uint32_t size = _bucket_size;
        std::uint8_t fp = l._fp;
        std::uint32_t victim = 0;
        auto ii = static_cast<std::uint32_t>(l._i1 % buckets);
        const auto swap_at = [&](std::uint32_t bucket) {
            const std::uint64_t at = (static_cast<std::uint64_t>(bucket) * size) + victim;
            const auto old = s._slots.get(at);
            s._slots.put(at, fp);
            fp = old;
        };
        for (std::uint32_t n = 0; n < _iterations; ++n) {
            swap_at(ii);
            ii = static_cast<std::uint32_t>(alt_hash(fp, ii) % buckets);
            const std::uint64_t base = static_cast<std::uint64_t>(ii) * size;
            for (std::uint32_t k = 0; k < size; ++k) {
                if (s._slots.get(base + k) == 0) {
                    s._slots.put(base + k, fp);
                    return true;
                }
            }
            victim = (victim + 1) % size;
        }
        for (std::uint32_t n = 0; n < _iterations; ++n) {
            victim = (victim + size - 1) % size;
            ii = static_cast<std::uint32_t>(alt_hash(fp, ii) % buckets);
            swap_at(ii);
        }
        return false;
    }

    /// Moves filter `i`'s fingerprints into older filters; whether all
    /// moved (the filter goes when it is the newest).
    auto compact_one(std::size_t i) -> bool {
        bool all = true;
        auto& s = _subs[i];
        for (std::uint64_t bucket = 0; bucket < s._buckets; ++bucket) {
            for (std::uint64_t k = 0; k < _bucket_size; ++k) {
                const auto at = (bucket * _bucket_size) + k;
                const auto fp = s._slots.get(at);
                if (fp == 0) {
                    continue;
                }
                // The module looks the fingerprint up by the bucket it is
                // in, not by the item's hash.
                const lookup l{bucket, alt_hash(fp, bucket), fp};
                bool moved = false;
                for (std::size_t j = 0; j < i && !moved; ++j) {
                    if (const auto to = available(_subs[j], l)) {
                        _subs[j]._slots.put(*to, fp);
                        s._slots.put(at, 0);
                        moved = true;
                    }
                }
                all = all && moved;
            }
        }
        if (all && i == _subs.size() - 1) {
            _subs.pop_back();
        }
        return all;
    }

    std::uint64_t _items = 0;
    std::uint64_t _deletes = 0;
    std::uint64_t _buckets = 0;  ///< the first filter's
    std::uint16_t _bucket_size = 0;
    std::uint16_t _iterations = 0;
    std::uint16_t _expansion = 0;
    std::vector<sub> _subs;
};

}  // namespace kythira::redis_cuckoo
