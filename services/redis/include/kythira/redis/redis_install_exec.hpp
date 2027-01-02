// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_install_exec.hpp
/// The record a transaction commits for a key a typed command changed
/// (.kiro/specs/redis-general-data-types/ task 11, Requirement 13.4, design
/// Component 5 "Transactions with typed commands").
///
/// Inside `MULTI`/`EXEC`, and for a multi-key command whose keys live in
/// several groups, the front end evaluates each command with the same
/// appliers `apply()` runs (`redis_*_exec.hpp`), against the transaction's
/// view of each key: what the transaction has read, with its own earlier
/// writes on top. The reply is known then. What it commits for each key it
/// changed is the resulting value, so the commit installs exactly what was
/// evaluated and never evaluates anything again:
///
/// - a deletion: the `del` record;
/// - a string: the `set` record, as `SET` in a transaction always was;
/// - a collection: an `exec` record of `KYTHIRA.INSTALL`, whose arguments
///   are the whole value:
///
/// | command id        | arguments                                         | reply |
/// |-------------------|---------------------------------------------------|-------|
/// | `KYTHIRA.INSTALL` | key type expire-at-ms element [element ...]       | OK    |
/// | `RESTORE`         | key flags ttl-ms type element [element ...]       | OK, or `BUSYKEY` |
///
/// `type` is `string`, `hash`, `hashttl`, `set`, `list`, `zset` or
/// `stream`; the elements are the value (a string's bytes; a hash's field
/// and value pairs, fields in byte order, or for `hashttl`, a hash with
/// field deadlines, field, value and deadline triples; a set's members in byte order; a list's
/// elements in order; a sorted set's member and score pairs in (score,
/// member) order, each score as `redis_zset_detail::score_arg` writes it;
/// a stream's metadata and entries as `stream_of` reads them). A deadline
/// at or before the command time deletes the key, as `SET ... PXAT` does.
/// The command has a registry id like any other, so the record format is
/// unchanged (Requirement 14.1); no client can send it.
///
/// Under snapshot isolation the commit is the write's version, so the
/// installed value shares nothing with the version before it: an intent
/// crosses the log as bytes. Chunk sharing between versions comes from
/// commands applied in place (design Component 6); a transaction's values
/// are bounded by the transaction layer's command size.

#include <kythira/redis/redis_command_ids.hpp>
#include <kythira/redis/redis_kv_commands.hpp>
#include <kythira/redis/redis_reply.hpp>
#include <kythira/redis/redis_bloom.hpp>
#include <kythira/redis/redis_cuckoo.hpp>
#include <kythira/redis/redis_json.hpp>
#include <kythira/redis/redis_stream_exec.hpp>
#include <kythira/redis/redis_string_exec.hpp>
#include <kythira/redis/redis_value.hpp>
#include <kythira/redis/redis_zset_exec.hpp>

#include <algorithm>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <limits>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <type_traits>
#include <utility>
#include <vector>

namespace kythira {

/// The `KYTHIRA.INSTALL` arguments that install `e` at `key`. `e` must hold a
/// value: a deletion commits as a `del` record.
template<typename Entry>
[[nodiscard]] auto make_redis_install_args(const std::string& key, const Entry& e)
    -> std::vector<std::string> {
    const auto type = redis_entry_type(e);
    std::vector<std::string> out{key, std::string(redis_value_type_name(type)),
                                 std::to_string(e._expire_at_ms)};
    switch (type) {
        case redis_value_type::string:
            out.emplace_back(reinterpret_cast<const char*>(e._value.data()), e._value.size());
            break;
        case redis_value_type::hash:
            // A hash with field deadlines installs as `hashttl` (task 42,
            // format level 13): field, value and deadline (0: none).
            if (e._hash->deadlines() != nullptr) {
                out[1] = "hashttl";
                out.reserve(out.size() + 3 * e._hash->size());
                e._hash->for_each([&](const std::string& f, const std::string& v) {
                    out.push_back(f);
                    out.push_back(v);
                    out.push_back(std::to_string(e._hash->deadline(f)));
                });
                break;
            }
            out.reserve(out.size() + 2 * e._hash->size());
            e._hash->for_each([&](const std::string& f, const std::string& v) {
                out.push_back(f);
                out.push_back(v);
            });
            break;
        case redis_value_type::set:
            out.reserve(out.size() + e._set->size());
            e._set->for_each([&](const std::string& m) { out.push_back(m); });
            break;
        case redis_value_type::list:
            out.reserve(out.size() + e._list->size());
            e._list->visit(0, e._list->size() - 1, [&](std::size_t, const std::string& v) {
                out.push_back(v);
                return true;
            });
            break;
        case redis_value_type::zset:
            if constexpr (requires { e._zset; }) {
                out.reserve(out.size() + 2 * e._zset->size());
                e._zset->for_each([&](const redis_zset_entry& z) {
                    out.push_back(z._member);
                    out.push_back(redis_zset_detail::score_arg(z._score));
                });
            }
            break;
        case redis_value_type::stream:
            if constexpr (requires { e._stream; }) {
                const auto& m = e._stream->meta();
                out.push_back(m._last_id.text());
                out.push_back(std::to_string(m._entries_added));
                out.push_back(m._max_deleted_id.text());
                out.push_back(m._first_id.text());
                out.push_back(std::to_string(m._next_ordinal));
                out.push_back(std::to_string(e._stream->groups().size()));
                for (const auto& [name, g] : e._stream->groups()) {
                    out.push_back(name);
                    out.push_back(g->_last_id.text());
                    out.push_back(std::to_string(g->_entries_read));
                    out.push_back(std::to_string(g->_consumers.size()));
                    for (const auto& [consumer, c] : g->_consumers) {
                        out.push_back(consumer);
                        out.push_back(std::to_string(c._seen_time));
                        out.push_back(std::to_string(c._active_time));
                    }
                    out.push_back(std::to_string(g->_pel.size()));
                    for (const auto& [pending, nack] : g->_pel) {
                        out.push_back(pending.text());
                        out.push_back(nack._consumer);
                        out.push_back(std::to_string(nack._delivery_time));
                        out.push_back(std::to_string(nack._delivery_count));
                    }
                }
                for (const auto& c : e._stream->chunks()) {
                    for (const auto& x : *c) {
                        out.push_back(x._id.text());
                        out.push_back(std::to_string(x._ordinal));
                        out.push_back(std::to_string(x._fields.size()));
                        out.insert(out.end(), x._fields.begin(), x._fields.end());
                    }
                }
            }
            break;
        case redis_value_type::json:
            // One element, the document's binary form (task 49), under the
            // type word `json` (TYPE's `ReJSON-RL` is Redis's name for it).
            if constexpr (requires { e._json; }) {
                out[1] = "json";
                out.push_back(redis_json::encode(*e._json));
            }
            break;
        case redis_value_type::bloom:
            // One element, the chain's binary form (task 50), under the
            // type word `bloom` (TYPE's `MBbloom--` is RedisBloom's).
            if constexpr (requires { e._bloom; }) {
                out[1] = "bloom";
                out.push_back(e._bloom->encode());
            }
            break;
        case redis_value_type::cuckoo:
            // Likewise the filter's, under the type word `cuckoo`.
            if constexpr (requires { e._cuckoo; }) {
                out[1] = "cuckoo";
                out.push_back(e._cuckoo->encode());
            }
            break;
    }
    return out;
}

namespace redis_install_detail {

/// A stream's `KYTHIRA.INSTALL` elements: its metadata (last ID, entries
/// added, largest deleted ID, recorded first ID, next ordinal), the
/// consumer group count and each group (its name, last delivered ID,
/// `entries-read`, consumer count and each consumer's name, seen and
/// active times, pending count and each pending entry's ID, consumer,
/// delivery time and count), then each entry's ID, ordinal, string count
/// and strings.
template<typename It>
[[nodiscard]] auto stream_of(It first, It last) -> std::optional<redis_stream> {
    const auto id = [](const std::string& text) {
        return redis_stream_detail::parse_id(text, 0, true);
    };
    const auto number = [](const std::string& text) -> std::optional<std::uint64_t> {
        const auto v = redis_string_detail::parse_int64(text);
        return v && *v >= 0 ? std::optional(static_cast<std::uint64_t>(*v)) : std::nullopt;
    };
    if (last - first < 6) {
        return std::nullopt;
    }
    redis_stream_meta m;
    const auto last_id = id(*first);
    const auto added = number(*(first + 1));
    const auto max_deleted = id(*(first + 2));
    const auto first_id = id(*(first + 3));
    const auto next = number(*(first + 4));
    const auto group_count = number(*(first + 5));
    if (!last_id || !added || !max_deleted || !first_id || !next || !group_count) {
        return std::nullopt;
    }
    m._last_id = *last_id;
    m._entries_added = *added;
    m._max_deleted_id = *max_deleted;
    m._first_id = *first_id;
    m._next_ordinal = *next;
    const auto signed_number = [](const std::string& text) {
        return redis_string_detail::parse_int64(text);
    };
    auto it = first + 6;
    redis_stream_groups groups;
    for (std::uint64_t i = 0; i < *group_count; ++i) {
        if (last - it < 4) {
            return std::nullopt;
        }
        std::string name = *it;
        const auto group_last = id(*(it + 1));
        const auto entries_read = signed_number(*(it + 2));
        const auto consumers = number(*(it + 3));
        it += 4;
        if (!group_last || !entries_read || !consumers ||
            (!groups.empty() && !(groups.rbegin()->first < name)) ||
            std::cmp_less(last - it, 3 * *consumers + 1)) {
            return std::nullopt;
        }
        redis_stream_group g;
        g._last_id = *group_last;
        g._entries_read = *entries_read;
        for (std::uint64_t j = 0; j < *consumers; ++j, it += 3) {
            const auto seen = signed_number(*(it + 1));
            const auto active = signed_number(*(it + 2));
            if (!seen || !active ||
                (!g._consumers.empty() && !(g._consumers.rbegin()->first < *it))) {
                return std::nullopt;
            }
            g._consumers.emplace_hint(g._consumers.end(), *it,
                                      redis_stream_consumer{*seen, *active});
        }
        const auto pending = number(*it);
        ++it;
        if (!pending || std::cmp_less(last - it, 4 * *pending)) {
            return std::nullopt;
        }
        for (std::uint64_t j = 0; j < *pending; ++j, it += 4) {
            const auto at = id(*it);
            const auto time = signed_number(*(it + 2));
            const auto count = number(*(it + 3));
            if (!at || !time || !count || (!g._pel.empty() && !(g._pel.rbegin()->first < *at))) {
                return std::nullopt;
            }
            g._pel.emplace_hint(g._pel.end(), *at, redis_stream_nack{*(it + 1), *time, *count});
        }
        groups.emplace_hint(groups.end(), std::move(name),
                            std::make_shared<const redis_stream_group>(std::move(g)));
    }
    std::vector<redis_stream_entry> entries;
    while (it != last) {
        if (last - it < 3) {
            return std::nullopt;
        }
        const auto x = id(*it);
        const auto ordinal = number(*(it + 1));
        const auto count = number(*(it + 2));
        it += 3;
        if (!x || !ordinal || !count || std::cmp_less(last - it, *count)) {
            return std::nullopt;
        }
        entries.push_back(
            {*x, *ordinal, std::vector<std::string>(it, it + static_cast<std::ptrdiff_t>(*count))});
        it += static_cast<std::ptrdiff_t>(*count);
    }
    auto out = redis_stream::from_entries(m, std::move(entries));
    if (!out || !out->set_groups(std::move(groups))) {
        return std::nullopt;
    }
    return out;
}

/// The entry a `type element...` run describes, with deadline `expire`;
/// null when the run is malformed (an unknown type, a string with other
/// than one element, an odd hash, or fields or members out of byte order).
template<typename Entry, typename It>
[[nodiscard]] auto make_entry(const std::string& type, std::uint64_t expire, It first, It last)
    -> std::shared_ptr<Entry> {
    auto e = std::make_shared<Entry>();
    e->_expire_at_ms = expire;
    const auto n = static_cast<std::size_t>(last - first);
    if (type == "string") {
        if (n != 1) {
            return nullptr;
        }
        e->_value.resize(first->size());
        for (std::size_t i = 0; i < first->size(); ++i) {
            e->_value[i] = static_cast<std::byte>((*first)[i]);
        }
    } else if (type == "hash") {
        if (n % 2 != 0) {
            return nullptr;
        }
        std::vector<redis_hash::entry> fields;
        fields.reserve(n / 2);
        for (auto it = first; it != last; it += 2) {
            if (!fields.empty() && fields.back().first >= *it) {
                return nullptr;
            }
            fields.emplace_back(*it, *(it + 1));
        }
        e->_type = redis_value_type::hash;
        e->_hash = std::make_shared<const redis_hash>(redis_hash::from_sorted(std::move(fields)));
    } else if (type == "hashttl") {
        if (n % 3 != 0 || n == 0) {
            return nullptr;
        }
        std::vector<redis_hash::entry> fields;
        redis_hash::deadline_map deadlines;
        fields.reserve(n / 3);
        for (auto it = first; it != last; it += 3) {
            if (!fields.empty() && fields.back().first >= *it) {
                return nullptr;
            }
            const auto& text = *(it + 2);
            std::uint64_t at = 0;
            const auto [ptr, ec] = std::from_chars(text.data(), text.data() + text.size(), at);
            if (ec != std::errc{} || ptr != text.data() + text.size()) {
                return nullptr;
            }
            if (at != 0) {
                deadlines.emplace_hint(deadlines.end(), *it, at);
            }
            fields.emplace_back(*it, *(it + 1));
        }
        auto h = redis_hash::from_sorted(std::move(fields), std::move(deadlines));
        if (!h) {
            return nullptr;
        }
        e->_type = redis_value_type::hash;
        e->_hash = std::make_shared<const redis_hash>(std::move(*h));
    } else if (type == "set") {
        std::vector<std::string> members(first, last);
        for (std::size_t i = 1; i < members.size(); ++i) {
            if (members[i - 1] >= members[i]) {
                return nullptr;
            }
        }
        e->_type = redis_value_type::set;
        e->_set = std::make_shared<const redis_set>(redis_set::from_sorted(std::move(members)));
    } else if (type == "list") {
        e->_type = redis_value_type::list;
        e->_list = std::make_shared<const redis_list>(
            redis_list::from_elements(std::vector<std::string>(first, last)));
    } else if (type == "zset") {
        if constexpr (requires { e->_zset; }) {
            if (n % 2 != 0) {
                return nullptr;
            }
            std::vector<redis_zset_entry> entries;
            entries.reserve(n / 2);
            for (auto it = first; it != last; it += 2) {
                const auto score = redis_zset_detail::parse_score_arg(*(it + 1));
                if (!score ||
                    (!entries.empty() && !redis_zset_less(entries.back()._score,
                                                          entries.back()._member, *score, *it))) {
                    return nullptr;
                }
                entries.push_back({*score, *it});
            }
            auto z = redis_zset::from_sorted(std::move(entries));
            if (z.size() != n / 2) {
                return nullptr;
            }
            e->_type = redis_value_type::zset;
            e->_zset = std::make_shared<const redis_zset>(std::move(z));
        } else {
            return nullptr;
        }
    } else if (type == "json") {
        if constexpr (requires { e->_json; }) {
            if (n != 1) {
                return nullptr;
            }
            auto doc = redis_json::decode(*first);
            if (!doc) {
                return nullptr;
            }
            e->_type = redis_value_type::json;
            e->_json = std::move(doc);
        } else {
            return nullptr;
        }
    } else if (type == "bloom") {
        if constexpr (requires { e->_bloom; }) {
            if (n != 1) {
                return nullptr;
            }
            auto c = redis_bloom::chain::decode(*first);
            if (!c) {
                return nullptr;
            }
            e->_type = redis_value_type::bloom;
            e->_bloom = std::make_shared<const redis_bloom::chain>(std::move(*c));
        } else {
            return nullptr;
        }
    } else if (type == "cuckoo") {
        if constexpr (requires { e->_cuckoo; }) {
            if (n != 1) {
                return nullptr;
            }
            auto f = redis_cuckoo::filter::decode(*first);
            if (!f) {
                return nullptr;
            }
            e->_type = redis_value_type::cuckoo;
            e->_cuckoo = std::make_shared<const redis_cuckoo::filter>(std::move(*f));
        } else {
            return nullptr;
        }
    } else if (type == "stream") {
        if constexpr (requires { e->_stream; }) {
            auto s = stream_of(first, last);
            if (!s) {
                return nullptr;
            }
            e->_type = redis_value_type::stream;
            e->_stream = std::make_shared<const redis_stream>(std::move(*s));
        } else {
            return nullptr;
        }
    } else {
        return nullptr;
    }
    return e;
}

[[nodiscard]] inline auto parse_u64_exact(const std::string& s) -> std::optional<std::uint64_t> {
    std::uint64_t v = 0;
    if (std::from_chars(s.data(), s.data() + s.size(), v).ec != std::errc{} ||
        std::to_string(v) != s) {
        return std::nullopt;
    }
    return v;
}

}  // namespace redis_install_detail

/// The `RESTORE` record for installing a value `RESTORE` decoded
/// (redis_rdb.hpp) at `key`: `key flags ttl-ms type element...`, where
/// `flags` is `-`, or `R` (`REPLACE`) and/or `A` (`ABSTTL`), and the
/// elements are as `KYTHIRA.INSTALL`'s. The log carries the decoded value,
/// not the client's serialized payload, so replicas never run the RDB
/// decoder and an upgrade of it cannot make them disagree.
[[nodiscard]] inline auto make_redis_restore_args(const std::string& key, bool replace, bool absttl,
                                                  std::uint64_t ttl_ms, std::string type,
                                                  std::vector<std::string> elements)
    -> std::vector<std::string> {
    std::string flags;
    if (replace) {
        flags += 'R';
    }
    if (absttl) {
        flags += 'A';
    }
    std::vector<std::string> out;
    out.reserve(4 + elements.size());
    out.push_back(key);
    out.push_back(flags.empty() ? "-" : flags);
    out.push_back(std::to_string(ttl_ms));
    out.push_back(std::move(type));
    std::ranges::move(elements, std::back_inserter(out));
    return out;
}

/// Applies a `KYTHIRA.INSTALL` or `RESTORE` record at command time `t`.
/// `Store` is the interface the other appliers take. Returns `nullopt` for
/// any other command id. A malformed record (only a bug can propose one)
/// answers an error and changes nothing.
///
/// `RESTORE` (task 43, Requirement 44.1) installs like `KYTHIRA.INSTALL`
/// but decides in `apply()` what depends on the stored value: an existing
/// live key answers `BUSYKEY` without `REPLACE`, and under the
/// immutable-value rule needs its mutable bit to be replaced. A relative
/// TTL counts from the record's command time `t`, so every replica computes
/// the same deadline; one at or before `t` (an `ABSTTL` in the past)
/// installs nothing and removes the key when `REPLACE` let it, as Redis
/// does.
template<typename Store>
auto apply_redis_install_exec(Store& store, const redis_kv_exec_command& c, std::uint64_t t)
    -> std::optional<redis_reply> {
    using namespace redis_install_detail;
    const auto id = static_cast<redis_command_id>(c._command_id);
    if (id != redis_command_id::kythira_install && id != redis_command_id::restore) {
        return std::nullopt;
    }
    const auto& a = c._args;
    using entry_type = std::remove_cvref_t<decltype(*store.find(a.empty() ? std::string{} : a[0]))>;
    if (id == redis_command_id::kythira_install) {
        const auto malformed = [] {
            return redis_reply::error("ERR malformed KYTHIRA.INSTALL record");
        };
        if (a.size() < 4) {
            return malformed();
        }
        const std::string& key = a[0];
        const auto expire = parse_u64_exact(a[2]);
        if (!expire) {
            return malformed();
        }
        auto e = make_entry<entry_type>(a[1], *expire, a.begin() + 3, a.end());
        if (!e) {
            return malformed();
        }
        if (*expire != 0 && *expire <= t) {
            (void)store.erase(key);
        } else {
            store.put_entry(key, std::move(e));
        }
        return redis_reply::simple("OK");
    }

    const auto malformed = [] { return redis_reply::error("ERR malformed RESTORE record"); };
    if (a.size() < 5) {
        return malformed();
    }
    const std::string& key = a[0];
    const std::string& flags = a[1];
    if (flags.empty() || (flags != "-" && flags.find_first_not_of("RA") != std::string::npos)) {
        return malformed();
    }
    const bool replace = flags.find('R') != std::string::npos;
    const bool absttl = flags.find('A') != std::string::npos;
    const auto ttl = parse_u64_exact(a[2]);
    if (!ttl) {
        return malformed();
    }
    std::uint64_t expire = 0;
    if (*ttl != 0) {
        if (absttl) {
            expire = *ttl;
        } else if (*ttl > std::numeric_limits<std::uint64_t>::max() / 2 - t) {
            return redis_reply::error("ERR Invalid TTL value, must be >= 0");
        } else {
            expire = t + *ttl;
        }
    }
    auto e = make_entry<entry_type>(a[3], expire, a.begin() + 4, a.end());
    if (!e) {
        return malformed();
    }
    auto existing = store.find(key);
    const bool live = existing && (existing->_expire_at_ms == 0 || existing->_expire_at_ms > t);
    if (live) {
        if (!replace) {
            return redis_reply::error("BUSYKEY Target key name already exists.");
        }
        if (!redis_string_detail::may_mutate_key(c, 0)) {
            return redis_reply::error(std::string(redis_string_detail::k_conflict));
        }
    }
    if (expire != 0 && expire <= t) {
        if (live || existing) {
            (void)store.erase(key);
        }
        return redis_reply::simple("OK");
    }
    store.put_entry(key, std::move(e));
    return redis_reply::simple("OK");
}

}  // namespace kythira
