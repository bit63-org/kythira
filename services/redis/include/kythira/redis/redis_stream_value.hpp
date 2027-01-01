// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_stream_value.hpp
/// The stream value type (.kiro/specs/redis-general-data-types/ task 39,
/// design Component 17, Requirement 40.1).
///
/// A stream holds entries in ID order, each an ID and its field/value
/// pairs, in chunks shared copy-on-write like the other collections
/// (redis_value.hpp), plus the metadata Redis keeps beside its radix tree:
/// the last generated ID, the entries ever added, the largest deleted ID
/// and the recorded first ID.
///
/// **Chunks are a function of the entries.** Every entry carries an
/// ordinal, the count of entries appended before it (a counter no command
/// can set, unlike `entries-added`), and chunk `k` holds the live entries
/// whose ordinal divided by 128 is `k`. So the chunking depends on what was
/// appended and deleted, never on how the stream was loaded: a replica that
/// restored a snapshot, one that rebuilt the stream from engine rows and
/// one that applied every entry hold the same chunks, and approximate
/// trimming (`~`), which removes whole chunks, removes the same entries on
/// each (design D13). `XDEL` removes an entry from its chunk instead of
/// leaving Redis's tombstone; a chunk that empties goes.
///
/// **Consumer groups** (task 40) sit beside the entries, by name in byte
/// order as Redis's radix tree keeps them. Each holds its last delivered
/// ID, its `entries-read` counter (-1 when unknown), its pending entries
/// list (PEL) in ID order, each pending entry naming its consumer with
/// its delivery time and count, and its consumers with their seen and
/// active times. Redis also keeps a PEL per consumer; here a consumer's
/// pending entries are the group PEL's entries naming it, found by a walk
/// of the group PEL, so there is one copy to keep consistent, snapshot
/// and replicate. Times are command times (Requirement 40.4). A group is
/// shared copy-on-write: a write that changes one group copies that
/// group, never the entries or the other groups.

#include <algorithm>
#include <charconv>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira {

/// A stream entry ID: milliseconds and sequence, ordered as a pair.
struct redis_stream_id {
    std::uint64_t _ms = 0;
    std::uint64_t _seq = 0;

    friend auto operator<=>(const redis_stream_id&, const redis_stream_id&) = default;

    [[nodiscard]] static constexpr auto max() noexcept -> redis_stream_id {
        return {std::numeric_limits<std::uint64_t>::max(),
                std::numeric_limits<std::uint64_t>::max()};
    }

    [[nodiscard]] auto zero() const noexcept -> bool { return _ms == 0 && _seq == 0; }

    /// `ms-seq`, as Redis prints it.
    [[nodiscard]] auto text() const -> std::string {
        return std::to_string(_ms) + "-" + std::to_string(_seq);
    }

    /// The next ID up (Redis's streamIncrID); false, leaving 0-0, past the
    /// last possible one.
    auto increment() noexcept -> bool {
        if (_seq == std::numeric_limits<std::uint64_t>::max()) {
            if (_ms == std::numeric_limits<std::uint64_t>::max()) {
                _ms = 0;
                _seq = 0;
                return false;
            }
            ++_ms;
            _seq = 0;
            return true;
        }
        ++_seq;
        return true;
    }

    /// The next ID down (streamDecrID); false, leaving the maximum, below
    /// 0-0.
    auto decrement() noexcept -> bool {
        if (_seq == 0) {
            if (_ms == 0) {
                *this = max();
                return false;
            }
            --_ms;
            _seq = std::numeric_limits<std::uint64_t>::max();
            return true;
        }
        --_seq;
        return true;
    }
};

/// One entry: its ID, its ordinal (see the file comment) and its fields
/// and values, alternating, in the order `XADD` gave them.
struct redis_stream_entry {
    redis_stream_id _id;
    std::uint64_t _ordinal = 0;
    std::vector<std::string> _fields;

    friend auto operator==(const redis_stream_entry&, const redis_stream_entry&) -> bool = default;

    /// The bytes size accounting counts: the fields and values, the ID's
    /// 16 bytes and the ordinal's 8.
    [[nodiscard]] auto bytes() const noexcept -> std::size_t {
        std::size_t n = 24;
        for (const auto& f : _fields) {
            n += f.size();
        }
        return n;
    }
};

/// What a stream keeps beside its entries (Redis's `stream` struct).
struct redis_stream_meta {
    /// The last ID `XADD` generated or `XSETID` set.
    redis_stream_id _last_id;
    /// `entries-added`: every entry ever appended, unless `XSETID` set it.
    std::uint64_t _entries_added = 0;
    /// `max-deleted-entry-id`.
    redis_stream_id _max_deleted_id;
    /// `recorded-first-entry-id`: the first entry's ID as Redis last
    /// recorded it (0-0 when the stream emptied).
    redis_stream_id _first_id;
    /// The ordinal the next entry takes; no command sets it.
    std::uint64_t _next_ordinal = 0;

    friend auto operator==(const redis_stream_meta&, const redis_stream_meta&) -> bool = default;
};

/// A pending entry: delivered to `_consumer` and not yet acknowledged
/// (Redis's streamNACK).
struct redis_stream_nack {
    std::string _consumer;
    /// When it was last delivered, in milliseconds.
    std::int64_t _delivery_time = 0;
    std::uint64_t _delivery_count = 0;

    friend auto operator==(const redis_stream_nack&, const redis_stream_nack&) -> bool = default;
};

/// A consumer of a group (Redis's streamConsumer, less its PEL).
struct redis_stream_consumer {
    /// The last time it tried to read or claim.
    std::int64_t _seen_time = 0;
    /// The last time it was delivered an entry, -1 for never.
    std::int64_t _active_time = -1;

    friend auto operator==(const redis_stream_consumer&, const redis_stream_consumer&)
        -> bool = default;
};

/// A consumer group (Redis's streamCG).
struct redis_stream_group {
    /// `entries-read` when it is not known (SCG_INVALID_ENTRIES_READ).
    static constexpr std::int64_t k_invalid_entries_read = -1;

    redis_stream_id _last_id;
    std::int64_t _entries_read = k_invalid_entries_read;
    std::map<redis_stream_id, redis_stream_nack> _pel;
    std::map<std::string, redis_stream_consumer> _consumers;

    friend auto operator==(const redis_stream_group&, const redis_stream_group&) -> bool = default;

    /// How many pending entries name `consumer`.
    [[nodiscard]] auto pending_of(std::string_view consumer) const -> std::size_t {
        return static_cast<std::size_t>(std::ranges::count_if(
            _pel, [&](const auto& p) { return p.second._consumer == consumer; }));
    }

    /// The bytes size accounting counts for a group named `name`: its name
    /// and 32 bytes of counters, each pending entry's ID, times and
    /// consumer name (40 bytes and the name), each consumer's name and 16
    /// bytes of times.
    [[nodiscard]] auto bytes(std::string_view name) const noexcept -> std::size_t {
        std::size_t n = name.size() + 32;
        for (const auto& [id, nack] : _pel) {
            n += 40 + nack._consumer.size();
        }
        for (const auto& [consumer, c] : _consumers) {
            n += consumer.size() + 16;
        }
        return n;
    }

    /// Whether every pending entry names one of the consumers, which
    /// Redis's loader requires too.
    [[nodiscard]] auto consistent() const -> bool {
        return std::ranges::all_of(
            _pel, [&](const auto& p) { return _consumers.contains(p.second._consumer); });
    }
};

/// A stream's groups by name, each shared copy-on-write.
using redis_stream_groups = std::map<std::string, std::shared_ptr<const redis_stream_group>>;

/// A stream (see the file comment). The mutators change this stream in
/// place, copying only the chunks they touch, so a caller copies the
/// stream (sharing every chunk) and mutates the copy.
class redis_stream {
public:
    using entry = redis_stream_entry;
    using chunk = std::vector<entry>;

    /// Most entries in one chunk, and the ordinal span each covers.
    static constexpr std::uint64_t k_chunk_span = 128;

    [[nodiscard]] auto size() const noexcept -> std::size_t { return _count; }
    /// The entries' bytes and the groups'.
    [[nodiscard]] auto bytes() const noexcept -> std::size_t { return _bytes + _group_bytes; }

    [[nodiscard]] auto groups() const noexcept -> const redis_stream_groups& { return _groups; }

    /// The group named `name`, if there is one.
    [[nodiscard]] auto group(const std::string& name) const -> const redis_stream_group* {
        const auto it = _groups.find(name);
        return it == _groups.end() ? nullptr : it->second.get();
    }

    /// Adds the group `name` or replaces it.
    auto put_group(const std::string& name, redis_stream_group g) -> void {
        erase_group(name);
        _group_bytes += g.bytes(name);
        _groups.emplace(name, std::make_shared<const redis_stream_group>(std::move(g)));
    }

    /// Removes the group `name`; false when there is none.
    auto erase_group(const std::string& name) -> bool {
        const auto it = _groups.find(name);
        if (it == _groups.end()) {
            return false;
        }
        _group_bytes -= it->second->bytes(name);
        _groups.erase(it);
        return true;
    }

    /// Sets every group at once (a stream read back from a snapshot or
    /// rows); false, changing nothing, when a group is not consistent.
    auto set_groups(redis_stream_groups groups) -> bool {
        std::size_t bytes = 0;
        for (const auto& [name, g] : groups) {
            if (!g || !g->consistent()) {
                return false;
            }
            bytes += g->bytes(name);
        }
        _groups = std::move(groups);
        _group_bytes = bytes;
        return true;
    }
    [[nodiscard]] auto empty() const noexcept -> bool { return _count == 0; }
    [[nodiscard]] auto chunks() const noexcept -> const std::vector<std::shared_ptr<const chunk>>& {
        return _chunks;
    }
    [[nodiscard]] auto meta() const noexcept -> const redis_stream_meta& { return _meta; }
    auto meta() noexcept -> redis_stream_meta& { return _meta; }

    [[nodiscard]] auto first() const -> const entry* {
        return _chunks.empty() ? nullptr : &_chunks.front()->front();
    }
    [[nodiscard]] auto last() const -> const entry* {
        return _chunks.empty() ? nullptr : &_chunks.back()->back();
    }

    /// The entry with ID `id`, if there is one.
    [[nodiscard]] auto find(redis_stream_id id) const -> const entry* {
        const auto c = chunk_at_or_after(id);
        if (c == _chunks.size()) {
            return nullptr;
        }
        const auto& ch = *_chunks[c];
        const auto it = std::ranges::lower_bound(ch, id, {}, &entry::_id);
        return it != ch.end() && it->_id == id ? &*it : nullptr;
    }

    /// Appends an entry with ID `id`, which must be above every entry's
    /// and the last ID, taking the next ordinal; updates the metadata as
    /// Redis's streamAppendItem does.
    auto append(redis_stream_id id, std::vector<std::string> fields) -> void {
        entry e{id, _meta._next_ordinal++, std::move(fields)};
        account(e, true);
        if (!_chunks.empty() &&
            _chunks.back()->back()._ordinal / k_chunk_span == e._ordinal / k_chunk_span) {
            auto ch = std::make_shared<chunk>(*_chunks.back());
            ch->push_back(std::move(e));
            _chunks.back() = std::move(ch);
        } else {
            _chunks.push_back(std::make_shared<const chunk>(chunk{std::move(e)}));
        }
        ++_meta._entries_added;
        _meta._last_id = id;
        if (_count == 1) {
            _meta._first_id = id;
        }
    }

    /// Removes the entry with ID `id`; false when there is none. The
    /// metadata is the caller's (XDEL updates it once for all its IDs).
    auto erase(redis_stream_id id) -> bool {
        const auto c = chunk_at_or_after(id);
        if (c == _chunks.size()) {
            return false;
        }
        const auto& old = *_chunks[c];
        const auto pos = std::ranges::lower_bound(old, id, {}, &entry::_id);
        if (pos == old.end() || pos->_id != id) {
            return false;
        }
        account(*pos, false);
        if (old.size() == 1) {
            _chunks.erase(_chunks.begin() + static_cast<std::ptrdiff_t>(c));
            return true;
        }
        auto ch = std::make_shared<chunk>(old);
        ch->erase(ch->begin() + (pos - old.begin()));
        _chunks[c] = std::move(ch);
        return true;
    }

    /// Removes the first `n` entries (`n <= size()`), dropping whole chunks
    /// where it can.
    auto erase_front(std::size_t n) -> void {
        while (n > 0 && !_chunks.empty()) {
            const auto& front = *_chunks.front();
            if (front.size() <= n) {
                for (const auto& e : front) {
                    account(e, false);
                }
                n -= front.size();
                _chunks.erase(_chunks.begin());
                continue;
            }
            auto ch = std::make_shared<chunk>(front);
            for (std::size_t i = 0; i < n; ++i) {
                account((*ch)[i], false);
            }
            ch->erase(ch->begin(), ch->begin() + static_cast<std::ptrdiff_t>(n));
            _chunks.front() = std::move(ch);
            n = 0;
        }
    }

    /// The number of entries below `id`.
    [[nodiscard]] auto count_below(redis_stream_id id) const -> std::size_t {
        std::size_t n = 0;
        for (const auto& c : _chunks) {
            if (c->back()._id < id) {
                n += c->size();
                continue;
            }
            n += static_cast<std::size_t>(std::ranges::lower_bound(*c, id, {}, &entry::_id) -
                                          c->begin());
            break;
        }
        return n;
    }

    /// Calls `f(entry)` for the entries from `from` to `to` inclusive, in
    /// ID order (or from `to` down to `from` when `reverse`), while `f`
    /// returns true.
    template<typename F>
    auto visit(redis_stream_id from, redis_stream_id to, bool reverse, F&& f) const -> void {
        if (from > to || _chunks.empty()) {
            return;
        }
        if (!reverse) {
            for (auto c = chunk_at_or_after(from); c < _chunks.size(); ++c) {
                const auto& ch = *_chunks[c];
                for (auto it = std::ranges::lower_bound(ch, from, {}, &entry::_id); it != ch.end();
                     ++it) {
                    if (it->_id > to || !f(*it)) {
                        return;
                    }
                }
            }
            return;
        }
        auto c = chunk_at_or_after(to);
        if (c == _chunks.size()) {
            --c;
        }
        for (;;) {
            const auto& ch = *_chunks[c];
            auto it = std::ranges::upper_bound(ch, to, {}, &entry::_id);
            while (it != ch.begin()) {
                --it;
                if (it->_id < from || !f(*it)) {
                    return;
                }
            }
            if (c == 0) {
                return;
            }
            --c;
        }
    }

    /// Builds a stream from entries in strictly rising ID order with
    /// ordinals that rise too and stay below `meta._next_ordinal`, and its
    /// metadata; nothing when they don't.
    [[nodiscard]] static auto from_entries(redis_stream_meta meta, std::vector<entry> entries)
        -> std::optional<redis_stream> {
        redis_stream out;
        out._meta = meta;
        for (auto& e : entries) {
            if (!out.fits(out.last(), e)) {
                return std::nullopt;
            }
            out.account(e, true);
            if (!out._chunks.empty() &&
                out._chunks.back()->back()._ordinal / k_chunk_span == e._ordinal / k_chunk_span) {
                std::const_pointer_cast<chunk>(out._chunks.back())->push_back(std::move(e));
            } else {
                out._chunks.push_back(std::make_shared<chunk>(chunk{std::move(e)}));
            }
        }
        return out;
    }

    /// Builds a stream over published chunks shared with the other versions
    /// of the same key (a multi-version snapshot); nothing unless each
    /// chunk is non-empty and holds one ordinal span, and IDs and ordinals
    /// rise across all of them as `from_entries` requires.
    [[nodiscard]] static auto from_chunks(redis_stream_meta meta,
                                          std::vector<std::shared_ptr<const chunk>> chunks)
        -> std::optional<redis_stream> {
        redis_stream out;
        out._meta = meta;
        const entry* prev = nullptr;
        for (const auto& c : chunks) {
            if (!c || c->empty() ||
                c->front()._ordinal / k_chunk_span != c->back()._ordinal / k_chunk_span ||
                (!out._chunks.empty() && out._chunks.back()->back()._ordinal / k_chunk_span ==
                                             c->front()._ordinal / k_chunk_span)) {
                return std::nullopt;
            }
            for (const auto& e : *c) {
                if (!out.fits(prev, e)) {
                    return std::nullopt;
                }
                out.account(e, true);
                prev = &e;
            }
            out._chunks.push_back(c);
        }
        return out;
    }

private:
    /// The first chunk whose last entry is at or above `id`.
    [[nodiscard]] auto chunk_at_or_after(redis_stream_id id) const -> std::size_t {
        const auto it = std::ranges::lower_bound(
            _chunks, id, {}, [](const std::shared_ptr<const chunk>& c) { return c->back()._id; });
        return static_cast<std::size_t>(it - _chunks.begin());
    }

    /// Whether `e` may follow `prev` (null: it is the first): a higher ID
    /// and ordinal, an ordinal below the next one, and an even number of
    /// field strings, at least two.
    [[nodiscard]] auto fits(const entry* prev, const entry& e) const -> bool {
        if (e._ordinal >= _meta._next_ordinal || e._fields.size() < 2 ||
            e._fields.size() % 2 != 0) {
            return false;
        }
        return prev == nullptr || (prev->_id < e._id && prev->_ordinal < e._ordinal);
    }

    auto account(const entry& e, bool add) noexcept -> void {
        const auto b = e.bytes() + k_element_overhead;
        if (add) {
            ++_count;
            _bytes += b;
        } else {
            --_count;
            _bytes -= b;
        }
    }

    /// `k_redis_element_overhead`, restated so this header stands alone.
    static constexpr std::size_t k_element_overhead = 16;

    std::vector<std::shared_ptr<const chunk>> _chunks;
    redis_stream_meta _meta;
    redis_stream_groups _groups;
    std::size_t _count = 0;
    std::size_t _bytes = 0;
    std::size_t _group_bytes = 0;
};

/// Writes a stream's groups as snapshots, engine rows and transactional
/// reads carry them: `u32 BE` group count, then each group's name (`u32
/// BE len, bytes`), last ID (two `u64 BE`), `entries-read` (`u64 BE`, the
/// int64's bits), `u32 BE` consumer count and each consumer's name, seen
/// and active times (`u64 BE` bits each), then `u32 BE` pending count and
/// each pending entry's ID, consumer name, delivery time and count. `out`
/// has `u32(v)`, `u64(v)` and `bytes(string_view)`; a stream without
/// groups writes four zero bytes.
template<typename Out> auto write_redis_stream_groups(const redis_stream& s, Out& out) -> void {
    const auto text = [&](std::string_view v) {
        out.u32(static_cast<std::uint32_t>(v.size()));
        out.bytes(v);
    };
    out.u32(static_cast<std::uint32_t>(s.groups().size()));
    for (const auto& [name, g] : s.groups()) {
        text(name);
        out.u64(g->_last_id._ms);
        out.u64(g->_last_id._seq);
        out.u64(static_cast<std::uint64_t>(g->_entries_read));
        out.u32(static_cast<std::uint32_t>(g->_consumers.size()));
        for (const auto& [consumer, c] : g->_consumers) {
            text(consumer);
            out.u64(static_cast<std::uint64_t>(c._seen_time));
            out.u64(static_cast<std::uint64_t>(c._active_time));
        }
        out.u32(static_cast<std::uint32_t>(g->_pel.size()));
        for (const auto& [id, nack] : g->_pel) {
            out.u64(id._ms);
            out.u64(id._seq);
            text(nack._consumer);
            out.u64(static_cast<std::uint64_t>(nack._delivery_time));
            out.u64(nack._delivery_count);
        }
    }
}

/// Reads `write_redis_stream_groups`' layout from `in`, which has `u32()`,
/// `u64()` and `string(n)` and throws past its end; nothing when names or
/// pending IDs are out of order or repeated, or a pending entry names no
/// consumer.
template<typename In>
[[nodiscard]] auto read_redis_stream_groups(In& in) -> std::optional<redis_stream_groups> {
    redis_stream_groups out;
    const auto groups = in.u32();
    for (std::uint32_t i = 0; i < groups; ++i) {
        auto name = in.string(in.u32());
        if (!out.empty() && !(out.rbegin()->first < name)) {
            return std::nullopt;
        }
        redis_stream_group g;
        g._last_id._ms = in.u64();
        g._last_id._seq = in.u64();
        g._entries_read = static_cast<std::int64_t>(in.u64());
        const auto consumers = in.u32();
        for (std::uint32_t j = 0; j < consumers; ++j) {
            auto consumer = in.string(in.u32());
            redis_stream_consumer c;
            c._seen_time = static_cast<std::int64_t>(in.u64());
            c._active_time = static_cast<std::int64_t>(in.u64());
            if (!g._consumers.empty() && !(g._consumers.rbegin()->first < consumer)) {
                return std::nullopt;
            }
            g._consumers.emplace_hint(g._consumers.end(), std::move(consumer), c);
        }
        const auto pending = in.u32();
        for (std::uint32_t j = 0; j < pending; ++j) {
            redis_stream_id id;
            id._ms = in.u64();
            id._seq = in.u64();
            redis_stream_nack nack;
            nack._consumer = in.string(in.u32());
            nack._delivery_time = static_cast<std::int64_t>(in.u64());
            nack._delivery_count = in.u64();
            if (!g._pel.empty() && !(g._pel.rbegin()->first < id)) {
                return std::nullopt;
            }
            g._pel.emplace_hint(g._pel.end(), id, std::move(nack));
        }
        if (!g.consistent()) {
            return std::nullopt;
        }
        out.emplace_hint(out.end(), std::move(name),
                         std::make_shared<const redis_stream_group>(std::move(g)));
    }
    return out;
}

}  // namespace kythira
