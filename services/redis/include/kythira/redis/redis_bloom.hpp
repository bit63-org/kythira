// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// Redis 8's scalable Bloom filters (redis-general-data-types task 50,
/// Requirement 48.2), laid out and hashed as RedisBloom 8.0 does, so the
/// same items set the same bits and `BF.SCANDUMP` answers the same bytes:
///
/// - An item's hashes are MurmurHash64A of its bytes with seed
///   0xc6a4a7935bd1e995 (`a`) and then with seed `a` (`b`); hash `i` sets
///   bit `(a + i * b) mod 2^64 mod bits`, byte `bit / 8`, mask
///   `1 << (bit % 8)`.
/// - A filter of `capacity` items and error rate `e` has `bpe = -ln(e) /
///   ln(2)^2` bits per entry, `bits = floor(capacity * bpe)` rounded up to
///   whole 64-bit words, and `ceil(ln(2) * bpe)` hashes (the module's
///   NOROUND and FORCE64 options, which every new filter has).
/// - A chain starts with one filter at half the asked error rate; when the
///   newest filter holds its capacity, the next has `expansion` times its
///   capacity and half its error rate, unless the chain does not scale.
///   An item is added only if no filter of the chain already reports it.
///
/// The value is immutable: a write copies the one filter whose bits it
/// changes and shares the rest. The binary form used in snapshots, engine
/// rows and `KYTHIRA.INSTALL` is `BF.SCANDUMP`'s: its header, then each
/// filter's bits in order.

#include <kythira/redis/redis_reply.hpp>

#include <algorithm>
#include <bit>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::redis_bloom {

/// The module's option bits (its `BLOOM_OPT_*`), as `BF.SCANDUMP` carries.
namespace option {
inline constexpr std::uint32_t noround = 1;
inline constexpr std::uint32_t entries_are_bits = 2;
inline constexpr std::uint32_t force64 = 4;
inline constexpr std::uint32_t no_scaling = 8;
}  // namespace option

/// What the module creates a filter with when a write names a missing key
/// (its `bf-error-rate`, `bf-initial-size` and `bf-expansion-factor`).
inline constexpr double k_default_error = 0.01;
inline constexpr std::uint64_t k_default_capacity = 100;
inline constexpr std::uint32_t k_default_expansion = 2;
inline constexpr std::uint64_t k_max_capacity = 1ULL << 30U;
inline constexpr std::uint32_t k_max_expansion = 32768;
/// The most bytes one `BF.SCANDUMP` chunk carries.
inline constexpr std::uint64_t k_max_chunk = 16ULL * 1024 * 1024;

/// The module's constants: ln(2)^2 and ln(2), as it writes them.
inline constexpr double k_ln2_squared = 0.480453013918201;
inline constexpr double k_ln2 = 0.693147180559945;

/// The sizes `BF.INFO`'s Size counts for the chain and for each filter
/// (the module's structs), beside the bits themselves.
inline constexpr std::uint64_t k_chain_overhead = 32;
/// The loosest rate a chain is made with: a rate above it is taken as
/// 0.25 (probed on RedisBloom 8.0: BF.RESERVE k 0.26 .. 0.99 all answer
/// BF.DEBUG ratio:0.125, halved, and NONSCALING ratio:0.25).
inline constexpr double k_max_error = 0.25;

/// The first filter's rate for a chain of rate `error`: halved when the
/// chain scales (the module's ERROR_TIGHTENING_RATIO), so that the rates
/// of all its filters add up to at most `error`.
[[nodiscard]] constexpr auto first_error(double error, bool no_scaling) noexcept -> double {
    const double e = error < k_max_error ? error : k_max_error;
    return no_scaling ? e : e * 0.5;
}
inline constexpr std::uint64_t k_link_overhead = 64;

/// Austin Appleby's MurmurHash64A over `data` with `seed`, little-endian
/// 8-byte blocks, as RedisBloom hashes items.
[[nodiscard]] inline auto murmur64a(std::string_view data, std::uint64_t seed) noexcept
    -> std::uint64_t {
    constexpr std::uint64_t m = 0xc6a4a7935bd1e995ULL;
    constexpr int r = 47;
    std::uint64_t h = seed ^ (static_cast<std::uint64_t>(data.size()) * m);
    const std::size_t blocks = data.size() / 8;
    const auto* p = reinterpret_cast<const unsigned char*>(data.data());
    for (std::size_t i = 0; i < blocks; ++i) {
        std::uint64_t k = 0;
        for (int j = 7; j >= 0; --j) {
            k = (k << 8U) | p[(i * 8) + static_cast<std::size_t>(j)];
        }
        k *= m;
        k ^= k >> r;
        k *= m;
        h ^= k;
        h *= m;
    }
    const std::size_t tail = data.size() & 7U;
    if (tail != 0) {
        const auto* t = p + (blocks * 8);
        for (std::size_t j = tail; j-- > 0;) {
            h ^= static_cast<std::uint64_t>(t[j]) << (8U * j);
        }
        h *= m;
    }
    h ^= h >> r;
    h *= m;
    h ^= h >> r;
    return h;
}

/// An item's two hashes.
struct hashes {
    std::uint64_t _a = 0;
    std::uint64_t _b = 0;
};

[[nodiscard]] inline auto hash_of(std::string_view item) noexcept -> hashes {
    const auto a = murmur64a(item, 0xc6a4a7935bd1e995ULL);
    return {a, murmur64a(item, a)};
}

/// A filter's bits in pages of 4 KiB, each shared between the versions
/// of a key until a write touches it: an add copies the few pages its
/// bits fall in, not the whole filter (up to 2^40 bytes).
class bitmap {
public:
    static constexpr std::size_t k_page = 4096;

    bitmap() = default;

    [[nodiscard]] static auto zeros(std::uint64_t bytes) -> bitmap {
        bitmap b;
        b._bytes = bytes;
        // One all-zero page, shared by every page but a shorter last one.
        const auto zero = std::make_shared<std::string>(k_page, '\0');
        for (std::uint64_t at = 0; at < bytes; at += k_page) {
            const auto n = std::min<std::uint64_t>(k_page, bytes - at);
            b._pages.push_back(n == k_page ? zero : std::make_shared<std::string>(n, '\0'));
        }
        return b;
    }

    [[nodiscard]] static auto of(std::string_view bytes) -> bitmap {
        bitmap b;
        b._bytes = bytes.size();
        for (std::size_t at = 0; at < bytes.size(); at += k_page) {
            b._pages.push_back(std::make_shared<std::string>(
                bytes.substr(at, std::min(k_page, bytes.size() - at))));
        }
        return b;
    }

    [[nodiscard]] auto size() const noexcept -> std::uint64_t { return _bytes; }

    [[nodiscard]] auto test(std::uint64_t bit) const noexcept -> bool {
        const auto byte = bit >> 3U;
        const auto& page = *_pages[byte / k_page];
        return (static_cast<unsigned char>(page[byte % k_page]) & (1U << (bit & 7U))) != 0;
    }

    /// Sets `bit`; whether it was clear. Copies its page first if shared.
    auto set(std::uint64_t bit) -> bool {
        if (test(bit)) {
            return false;
        }
        const auto byte = bit >> 3U;
        auto& c = own(byte / k_page)[byte % k_page];
        c = static_cast<char>(static_cast<unsigned char>(c) | (1U << (bit & 7U)));
        return true;
    }

    /// Byte `at`.
    [[nodiscard]] auto get(std::uint64_t at) const noexcept -> std::uint8_t {
        return static_cast<std::uint8_t>((*_pages[at / k_page])[at % k_page]);
    }

    /// Sets byte `at` to `v`, copying its page first if shared.
    auto put(std::uint64_t at, std::uint8_t v) -> void {
        if (get(at) != v) {
            own(at / k_page)[at % k_page] = static_cast<char>(v);
        }
    }

    [[nodiscard]] auto read(std::uint64_t at, std::uint64_t n) const -> std::string {
        std::string out;
        out.reserve(n);
        while (n > 0) {
            const auto& page = *_pages[at / k_page];
            const auto off = at % k_page;
            const auto take = std::min<std::uint64_t>(n, page.size() - off);
            out.append(page, off, take);
            at += take;
            n -= take;
        }
        return out;
    }

    auto write(std::uint64_t at, std::string_view data) -> void {
        while (!data.empty()) {
            auto& page = _pages[at / k_page];
            const auto off = at % k_page;
            const auto take = std::min<std::uint64_t>(data.size(), page->size() - off);
            std::memcpy(own(at / k_page).data() + off, data.data(), take);
            at += take;
            data.remove_prefix(take);
        }
    }

    auto append_to(std::string& out) const -> void {
        for (const auto& p : _pages) {
            out += *p;
        }
    }

    /// The bytes no other version shares with `newer` (null: all).
    [[nodiscard]] auto unshared_bytes(const bitmap* newer) const noexcept -> std::uint64_t {
        std::uint64_t n = 0;
        for (std::size_t i = 0; i < _pages.size(); ++i) {
            if (newer == nullptr || i >= newer->_pages.size() || newer->_pages[i] != _pages[i]) {
                n += _pages[i]->size();
            }
        }
        return n;
    }

private:
    /// Page `i`, copied first unless this bitmap is its only holder. A
    /// published version is never written: a write works on a copy of
    /// the value, whose pages all have a second holder until copied here.
    auto own(std::size_t i) -> std::string& {
        auto& page = _pages[i];
        if (page.use_count() > 1) {
            page = std::make_shared<std::string>(*page);
        }
        return *page;
    }

    std::uint64_t _bytes = 0;
    std::vector<std::shared_ptr<std::string>> _pages;
};

/// One filter of a chain (the module's `SBLink` and its `struct bloom`).
struct link {
    std::uint64_t _entries = 0;  ///< capacity
    double _error = 0;
    double _bpe = 0;
    std::uint32_t _hashes = 0;
    std::uint64_t _bits = 0;
    std::uint64_t _bytes = 0;
    std::uint8_t _n2 = 0;
    std::uint64_t _size = 0;  ///< items added to this filter
    bool _force64 = true;
    bitmap _bf;

    /// Bit `i`'s position for `h`.
    [[nodiscard]] auto position(const hashes& h, std::uint32_t i) const noexcept -> std::uint64_t {
        const std::uint64_t mod = _n2 != 0 ? (std::uint64_t{1} << _n2) : _bits;
        if (_force64 || _n2 > 31 || _bits > 0xFFFFFFFFULL) {
            return (h._a + (static_cast<std::uint64_t>(i) * h._b)) % mod;
        }
        // A 32-bit filter (an old dump's): the module's 32-bit arithmetic.
        const auto a = static_cast<std::uint32_t>(h._a);
        const auto b = static_cast<std::uint32_t>(h._b);
        return static_cast<std::uint32_t>(a + (i * b)) % mod;
    }

    [[nodiscard]] auto contains(const hashes& h) const noexcept -> bool {
        for (std::uint32_t i = 0; i < _hashes; ++i) {
            if (!_bf.test(position(h, i))) {
                return false;
            }
        }
        return true;
    }

    /// Sets `h`'s bits; whether any was clear.
    auto set(const hashes& h) -> bool {
        bool changed = false;
        for (std::uint32_t i = 0; i < _hashes; ++i) {
            changed = _bf.set(position(h, i)) || changed;
        }
        return changed;
    }
};

/// A filter's layout for `entries` items at error rate `error` under
/// `options`, as the module's bloom_init works it out; `nullopt` for
/// values it refuses.
[[nodiscard]] inline auto make_link(std::uint64_t entries, double error, std::uint32_t options)
    -> std::optional<link> {
    if (entries < 1 || error <= 0 || error >= 1.0) {
        return std::nullopt;
    }
    link l;
    l._error = error;
    l._entries = entries;
    l._bpe = -(std::log(error) / k_ln2_squared);
    if (l._bpe < 0) {
        l._bpe = -l._bpe;
    }
    std::uint64_t bits = 0;
    if ((options & option::entries_are_bits) != 0) {
        if (entries > 64) {
            return std::nullopt;
        }
        l._n2 = static_cast<std::uint8_t>(entries);
        bits = std::uint64_t{1} << l._n2;
        l._entries = static_cast<std::uint64_t>(static_cast<double>(bits) / l._bpe);
    } else if ((options & option::noround) != 0) {
        bits = static_cast<std::uint64_t>(static_cast<double>(entries) * l._bpe);
        l._n2 = 0;
    } else {
        const double want = static_cast<double>(entries) * l._bpe;
        const double bn2 = std::logb(want);
        if (bn2 > 63 || std::isinf(bn2)) {
            return std::nullopt;
        }
        l._n2 = static_cast<std::uint8_t>(bn2 + 1);
        bits = std::uint64_t{1} << l._n2;
        const auto bit_diff = static_cast<std::uint64_t>(static_cast<double>(bits) - want);
        l._entries += static_cast<std::uint64_t>(static_cast<double>(bit_diff) / l._bpe);
    }
    l._bytes = (bits % 64) != 0 ? ((bits / 64) + 1) * 8 : bits / 8;
    l._bits = l._bytes * 8;
    l._force64 = (options & option::force64) != 0;
    l._hashes = static_cast<std::uint32_t>(std::ceil(k_ln2 * l._bpe));
    return l;
}

/// A scalable chain of filters (the module's `SBChain`).
class chain {
public:
    chain() = default;

    /// A new chain, or `nullopt` when the module would refuse the values.
    [[nodiscard]] static auto make(std::uint64_t capacity, double error, std::uint32_t expansion,
                                   bool no_scaling) -> std::optional<chain> {
        chain c;
        c._options = option::noround | option::force64 | (no_scaling ? option::no_scaling : 0);
        c._growth = expansion;
        if (!c.add_link(capacity, first_error(error, no_scaling))) {
            return std::nullopt;
        }
        return c;
    }

    [[nodiscard]] auto links() const noexcept -> const std::vector<link>& { return _links; }
    [[nodiscard]] auto size() const noexcept -> std::uint64_t { return _size; }
    [[nodiscard]] auto options() const noexcept -> std::uint32_t { return _options; }
    [[nodiscard]] auto growth() const noexcept -> std::uint32_t { return _growth; }
    [[nodiscard]] auto scales() const noexcept -> bool {
        return (_options & option::no_scaling) == 0;
    }

    /// The bits of every filter: what the chain's memory holds.
    [[nodiscard]] auto bits_bytes() const noexcept -> std::uint64_t {
        std::uint64_t n = 0;
        for (const auto& l : _links) {
            n += l._bytes;
        }
        return n;
    }

    /// `BF.INFO`'s Size: the module's structs and the bits.
    [[nodiscard]] auto info_size() const noexcept -> std::uint64_t {
        return k_chain_overhead + (k_link_overhead * _links.size()) + bits_bytes();
    }

    /// `BF.INFO`'s Capacity: every filter's.
    [[nodiscard]] auto capacity() const noexcept -> std::uint64_t {
        std::uint64_t n = 0;
        for (const auto& l : _links) {
            n += l._entries;
        }
        return n;
    }

    /// What Kythira counts for the value: the bits and the layouts.
    [[nodiscard]] auto bytes() const noexcept -> std::uint64_t { return info_size(); }

    [[nodiscard]] auto contains(std::string_view item) const noexcept -> bool {
        const auto h = hash_of(item);
        for (const auto& l : _links) {
            if (l.contains(h)) {
                return true;
            }
        }
        return false;
    }

    /// The outcome of one add.
    enum class added : std::uint8_t {
        yes,
        already,
        full
    };

    /// Adds `item` (the module's SBChain_Add): already there in some
    /// filter, or the newest filter is full and the chain does not scale,
    /// or added (to a new filter when the newest is full).
    auto add(std::string_view item) -> added {
        const auto h = hash_of(item);
        for (const auto& l : _links) {
            if (l.contains(h)) {
                return added::already;
            }
        }
        if (_links.back()._size >= _links.back()._entries) {
            if (!scales()) {
                return added::full;
            }
            const auto& last = _links.back();
            if (!add_link(last._entries * _growth, last._error * 0.5)) {
                return added::full;
            }
        }
        auto& cur = _links.back();
        cur.set(h);
        ++cur._size;
        ++_size;
        return added::yes;
    }

    /// `BF.DEBUG`'s lines.
    [[nodiscard]] auto debug_lines() const -> std::vector<std::string> {
        std::vector<std::string> out;
        out.push_back("size:" + std::to_string(_size));
        for (const auto& l : _links) {
            std::array<char, 64> ratio{};
            std::snprintf(ratio.data(), ratio.size(), "%g", l._error);
            out.push_back("bytes:" + std::to_string(l._bytes) + " bits:" + std::to_string(l._bits) +
                          " hashes:" + std::to_string(l._hashes) + " hashwidth:" +
                          (l._force64 ? "64" : "32") + " capacity:" + std::to_string(l._entries) +
                          " size:" + std::to_string(l._size) + " ratio:" + ratio.data());
        }
        return out;
    }

    /// `BF.SCANDUMP`'s header: the chain and each filter's layout.
    [[nodiscard]] auto header() const -> std::string {
        std::string out;
        put(out, _size, 8);
        put(out, _links.size(), 4);
        put(out, _options, 4);
        put(out, _growth, 4);
        for (const auto& l : _links) {
            put(out, l._bytes, 8);
            put(out, l._bits, 8);
            put(out, l._size, 8);
            put(out, std::bit_cast<std::uint64_t>(l._error), 8);
            put(out, std::bit_cast<std::uint64_t>(l._bpe), 8);
            put(out, l._hashes, 4);
            put(out, l._entries, 8);
            out.push_back(static_cast<char>(l._n2));
        }
        return out;
    }

    /// One `BF.SCANDUMP` step: the cursor after it (0 at the end) and the
    /// bytes. Cursor 0 answers the header; cursor `c` the bits from byte
    /// `c - 1` of the filters laid end to end, to the end of that filter.
    [[nodiscard]] auto scandump(std::int64_t cursor) const -> std::pair<std::int64_t, std::string> {
        if (cursor == 0) {
            return {1, header()};
        }
        if (cursor < 0) {
            return {0, {}};
        }
        std::uint64_t seek = static_cast<std::uint64_t>(cursor) - 1;
        for (const auto& l : _links) {
            if (seek < l._bytes) {
                const auto n = std::min<std::uint64_t>(k_max_chunk, l._bytes - seek);
                return {cursor + static_cast<std::int64_t>(n), l._bf.read(seek, n)};
            }
            seek -= l._bytes;
        }
        return {0, {}};
    }

    /// A chain from a header `scandump(0)` gave, its bits all clear; or
    /// `nullopt` for bytes that are not one. Stricter than the module:
    /// every filter's layout must be one it makes.
    /// `max_bytes` bounds the filters' bytes; `too_big`, when given, says
    /// whether a sound header was refused for it (nothing is allocated).
    [[nodiscard]] static auto from_header(std::string_view in,
                                          std::uint64_t max_bytes = ~std::uint64_t{0},
                                          bool* too_big = nullptr) -> std::optional<chain> {
        std::size_t at = 0;
        const auto take = [&](std::size_t n) -> std::optional<std::uint64_t> {
            if (in.size() - at < n) {
                return std::nullopt;
            }
            std::uint64_t v = 0;
            for (std::size_t i = n; i-- > 0;) {
                v = (v << 8U) | static_cast<unsigned char>(in[at + i]);
            }
            at += n;
            return v;
        };
        chain c;
        const auto size = take(8);
        const auto n = take(4);
        const auto opts = take(4);
        const auto growth = take(4);
        if (!size || !n || !opts || !growth || *n == 0 || *n > 64 || in.size() != 20 + (*n * 53) ||
            (*opts & ~std::uint64_t{15}) != 0 || *growth > k_max_expansion) {
            return std::nullopt;
        }
        c._size = *size;
        c._options = static_cast<std::uint32_t>(*opts);
        c._growth = static_cast<std::uint32_t>(*growth);
        std::uint64_t total = 0;
        for (std::uint64_t i = 0; i < *n; ++i) {
            link l;
            const auto bytes = take(8);
            const auto bits = take(8);
            const auto lsize = take(8);
            const auto error = take(8);
            const auto bpe = take(8);
            const auto hashes = take(4);
            const auto entries = take(8);
            const auto n2 = take(1);
            if (!bytes || !bits || !lsize || !error || !bpe || !hashes || !entries || !n2) {
                return std::nullopt;
            }
            l._bytes = *bytes;
            l._bits = *bits;
            l._size = *lsize;
            l._error = std::bit_cast<double>(*error);
            l._bpe = std::bit_cast<double>(*bpe);
            l._hashes = static_cast<std::uint32_t>(*hashes);
            l._entries = *entries;
            l._n2 = static_cast<std::uint8_t>(*n2);
            l._force64 = (c._options & option::force64) != 0;
            // A sane layout: whole words, the bits the bytes hold, at
            // least one hash, a rate in (0, 1), and a power of two that
            // fits the bits when there is one.
            if (l._bytes == 0 || (l._bytes % 8) != 0 || l._bits != l._bytes * 8 ||
                l._bytes > (std::uint64_t{1} << 40U) || l._hashes == 0 || l._hashes > 1000 ||
                std::isnan(l._error) || l._error <= 0 || l._error >= 1 || std::isnan(l._bpe) ||
                l._bpe <= 0 || std::isinf(l._bpe) || l._entries == 0 || l._n2 > 63 ||
                (l._n2 != 0 && (std::uint64_t{1} << l._n2) > l._bits)) {
                return std::nullopt;
            }
            total += l._size;
            c._links.push_back(std::move(l));
        }
        if (total != c._size) {
            return std::nullopt;
        }
        if (c.info_size() > max_bytes) {
            if (too_big != nullptr) {
                *too_big = true;
            }
            return std::nullopt;
        }
        for (auto& l : c._links) {
            l._bf = bitmap::zeros(l._bytes);
        }
        return c;
    }

    /// Writes one `BF.LOADCHUNK` data chunk, `cursor` being what
    /// `scandump` answered after it; an error text if it does not fit.
    auto load_chunk(std::int64_t cursor, std::string_view data) -> std::optional<std::string> {
        // An empty chunk writes nothing, but its offset is still checked.
        if (cursor <= 0 || static_cast<std::uint64_t>(cursor) <= data.size()) {
            return std::string("ERR received bad data");
        }
        std::uint64_t seek = static_cast<std::uint64_t>(cursor) - data.size() - 1;
        for (auto& l : _links) {
            if (seek < l._bytes) {
                if (data.size() > l._bytes - seek) {
                    return std::string("ERR invalid chunk - Too big for current filter");
                }
                l._bf.write(seek, data);
                return std::nullopt;
            }
            seek -= l._bytes;
        }
        return std::string("ERR invalid offset - no link found");
    }

    /// The binary form: the header, then every filter's bits.
    [[nodiscard]] auto encode() const -> std::string {
        auto out = header();
        for (const auto& l : _links) {
            l._bf.append_to(out);
        }
        return out;
    }

    /// A chain `encode` wrote, or `nullopt` for any damage.
    [[nodiscard]] static auto decode(std::string_view in) -> std::optional<chain> {
        if (in.size() < 20) {
            return std::nullopt;
        }
        std::uint32_t n = 0;
        for (std::size_t i = 4; i-- > 0;) {
            n = (n << 8U) | static_cast<unsigned char>(in[8 + i]);
        }
        if (n == 0 || n > 64) {
            return std::nullopt;
        }
        const std::size_t head = 20 + (static_cast<std::size_t>(n) * 53);
        if (in.size() < head) {
            return std::nullopt;
        }
        auto c = from_header(in.substr(0, head));
        if (!c) {
            return std::nullopt;
        }
        std::size_t at = head;
        for (auto& l : c->_links) {
            if (in.size() - at < l._bytes) {
                return std::nullopt;
            }
            l._bf = bitmap::of(in.substr(at, l._bytes));
            at += l._bytes;
        }
        if (at != in.size()) {
            return std::nullopt;
        }
        return c;
    }

    /// The bytes this version holds that `newer` (null: none) does not
    /// share, for the MVCC store's accounting.
    [[nodiscard]] auto unshared_bytes(const chain* newer) const noexcept -> std::uint64_t {
        std::uint64_t n = k_chain_overhead + (k_link_overhead * _links.size());
        for (std::size_t i = 0; i < _links.size(); ++i) {
            n += _links[i]._bf.unshared_bytes(
                newer != nullptr && i < newer->_links.size() ? &newer->_links[i]._bf : nullptr);
        }
        return n;
    }

    friend auto operator==(const chain& a, const chain& b) -> bool {
        return a.encode() == b.encode();
    }

private:
    static auto put(std::string& out, std::uint64_t v, std::size_t n) -> void {
        for (std::size_t i = 0; i < n; ++i) {
            out.push_back(static_cast<char>((v >> (8U * i)) & 0xFFU));
        }
    }

    auto add_link(std::uint64_t entries, double error) -> bool {
        auto l = make_link(entries, error, _options);
        if (!l) {
            return false;
        }
        l->_bf = bitmap::zeros(l->_bytes);
        _links.push_back(std::move(*l));
        return true;
    }

    std::uint64_t _size = 0;
    std::uint32_t _options = 0;
    std::uint32_t _growth = k_default_expansion;
    std::vector<link> _links;
};

}  // namespace kythira::redis_bloom
