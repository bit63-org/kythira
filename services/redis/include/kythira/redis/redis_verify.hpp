// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_verify.hpp
/// Verification of a migration (.kiro/specs/redis-migration-tooling/
/// task 8, design Component 7; Requirements 9.1-9.3).
///
///     KYTHIRA.MIGRATE VERIFY <endpoint> [USER name]
///                     [PASSWORD secret | PASSWORD-FILE file | PASSWORD-ENV name]
///                     [TLS [INSECURE] [CACERT file] [CERT file KEY file]]
///                     [DB n] [MATCH pattern] [COUNT n]
///                     [SAMPLE n | FULL] [TOLERANCE ms] [LIMIT n]
///                     [RATE keys-per-second] [WAIT]
///
/// The verifier compares this cluster with the other side key by key: the
/// type, a digest of the value in canonical order (SHA-256 over strings as
/// bytes, lists in order, sets sorted, hashes sorted by field) and the
/// deadline within `TOLERANCE` milliseconds (both sides are read a few
/// milliseconds apart, so an exact deadline comparison would flag every
/// key with a TTL measured in milliseconds). Hash field deadlines are held
/// to the same tolerance when both sides answered `DUMP`.
///
/// The other side is the reference: a key it holds that this cluster lacks
/// is *missing*, a key only this cluster holds is *extra*, and a key both
/// hold with another type, value or deadline is *differing*. The first
/// pass walks this cluster with `SCAN` and reads each key on both sides
/// (`PTTL` and `DUMP`; `TYPE` and a type-specific read where the other
/// side refuses `DUMP` or writes a payload this build does not read); the
/// second walks the other side (each primary, for a cluster-mode server
/// found by `CLUSTER SLOTS`) and looks for its keys here. `SAMPLE n`
/// checks about `n` keys on each side, picked at random from the walk
/// (each key with probability n / DBSIZE), instead of every key (`FULL`,
/// the default). Names are reported up to `LIMIT` (default 100), every
/// difference by count.
///
/// A full verification is only exact with writes stopped on both sides
/// (Requirement 9.3: the cut-over runbook requires one); under writes it
/// reports the keys that changed between the two reads.

#include <kythira/redis/redis_bulk_copy.hpp>
#include <kythira/redis/redis_json.hpp>
#include <kythira/redis/redis_rdb.hpp>

#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <bit>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace kythira {

struct redis_verify_options {
    redis_replicaof_options _endpoint;  ///< host, port and credentials
    std::int64_t _db = 0;
    std::string _match;
    std::size_t _count = 1000;
    std::uint64_t _sample = 0;  ///< keys per side; 0: every key
    std::uint64_t _tolerance_ms = 1000;
    std::size_t _limit = 100;
    std::uint64_t _keys_per_second = 0;  ///< 0: unpaced
    bool _wait = false;
};

/// Parse `KYTHIRA.MIGRATE VERIFY ...` (`argv[1]` is `VERIFY`).
[[nodiscard]] inline auto parse_redis_verify(const std::vector<std::string>& argv)
    -> std::variant<redis_verify_options, std::string> {
    redis_verify_options o;
    if (argv.size() < 3) {
        return std::string("ERR wrong number of arguments for 'kythira.migrate|verify' command");
    }
    std::string url_error;
    if (redis_parse_endpoint_url(argv[2], o._endpoint, url_error)) {
        if (!url_error.empty()) {
            return url_error;
        }
    } else if (auto ep = redis_parse_endpoint(argv[2])) {
        o._endpoint._host = ep->first;
        o._endpoint._port = ep->second;
    } else {
        return std::string("ERR the other side must be host:port");
    }
    const auto number = [](const std::string& s) -> std::optional<std::uint64_t> {
        std::uint64_t v = 0;
        const auto* end = s.data() + s.size();
        if (s.empty() || std::from_chars(s.data(), end, v).ptr != end) {
            return std::nullopt;
        }
        return v;
    };
    for (std::size_t i = 3; i < argv.size(); ++i) {
        const auto opt = resp_to_upper(argv[i]);
        const bool has_next = i + 1 < argv.size();
        if (redis_take_endpoint_option(opt, argv, i, o._endpoint)) {
            continue;
        }
        if (opt == "DB" && has_next) {
            auto n = number(argv[++i]);
            if (!n || *n > 1U << 20U) {
                return std::string("ERR DB must be a database number");
            }
            o._db = static_cast<std::int64_t>(*n);
        } else if (opt == "MATCH" && has_next) {
            o._match = argv[++i];
        } else if (opt == "COUNT" && has_next) {
            auto n = number(argv[++i]);
            if (!n || *n == 0 || *n > 100000) {
                return std::string("ERR COUNT must be 1 to 100000");
            }
            o._count = static_cast<std::size_t>(*n);
        } else if (opt == "SAMPLE" && has_next) {
            auto n = number(argv[++i]);
            if (!n || *n == 0) {
                return std::string("ERR SAMPLE must be a positive key count");
            }
            o._sample = *n;
        } else if (opt == "FULL") {
            o._sample = 0;
        } else if (opt == "TOLERANCE" && has_next) {
            auto n = number(argv[++i]);
            if (!n) {
                return std::string("ERR TOLERANCE must be milliseconds");
            }
            o._tolerance_ms = *n;
        } else if (opt == "LIMIT" && has_next) {
            auto n = number(argv[++i]);
            if (!n || *n > 100000) {
                return std::string("ERR LIMIT must be 0 to 100000");
            }
            o._limit = static_cast<std::size_t>(*n);
        } else if (opt == "RATE" && has_next) {
            auto n = number(argv[++i]);
            if (!n) {
                return std::string("ERR RATE must be keys per second");
            }
            o._keys_per_second = *n;
        } else if (opt == "WAIT") {
            o._wait = true;
        } else {
            return std::string("ERR syntax error");
        }
    }
    if (auto err = redis_check_endpoint_options(o._endpoint)) {
        return *err;
    }
    return o;
}

/// The SHA-256 of a value's canonical encoding, as 64 hex digits: the
/// type's name, then each item as an 8-byte big-endian length and its
/// bytes (a string as one item; a list in order; a set sorted; a hash as
/// field, value pairs sorted by field; a sorted set as member, score bits
/// pairs sorted by member; a stream as its last ID, entries-added and
/// largest deleted ID, then each entry's ID, field count and fields, in
/// ID order). Two values with the same digest
/// hold the same data however each side happens to order or encode it.
/// Hash field deadlines are not part of it (they are compared with the
/// tolerance).
[[nodiscard]] inline auto redis_verify_digest(const rdb_value& v) -> std::string {
    std::string canon(to_string(v._kind));
    const auto item = [&](std::string_view s) {
        const auto n = static_cast<std::uint64_t>(s.size());
        for (int shift = 56; shift >= 0; shift -= 8) {
            canon.push_back(static_cast<char>((n >> static_cast<unsigned>(shift)) & 0xffU));
        }
        canon.append(s);
    };
    switch (v._kind) {
        case rdb_value_kind::string:
            item(v._string);
            break;
        case rdb_value_kind::list:
            for (const auto& e : v._elements) {
                item(e);
            }
            break;
        case rdb_value_kind::set: {
            auto sorted = v._elements;
            std::ranges::sort(sorted);
            for (const auto& e : sorted) {
                item(e);
            }
            break;
        }
        case rdb_value_kind::hash: {
            std::vector<const rdb_hash_field*> fields;
            fields.reserve(v._fields.size());
            for (const auto& f : v._fields) {
                fields.push_back(&f);
            }
            std::ranges::sort(fields, {}, &rdb_hash_field::_field);
            for (const auto* f : fields) {
                item(f->_field);
                item(f->_value);
            }
            break;
        }
        case rdb_value_kind::zset: {
            // Member, then the score's bits, sorted by member.
            std::vector<const rdb_zset_member*> members;
            members.reserve(v._scored.size());
            for (const auto& m : v._scored) {
                members.push_back(&m);
            }
            std::ranges::sort(members, {}, &rdb_zset_member::_member);
            for (const auto* m : members) {
                item(m->_member);
                // -0 and 0 are one score to a client.
                const double score = m->_score == 0 ? 0.0 : m->_score;
                std::string bits;
                const auto b = std::bit_cast<std::uint64_t>(score);
                for (int shift = 56; shift >= 0; shift -= 8) {
                    bits.push_back(static_cast<char>((b >> static_cast<unsigned>(shift)) & 0xffU));
                }
                item(bits);
            }
            break;
        }
        case rdb_value_kind::stream:
            // The recorded first ID is left out: no command sets it, so a
            // copy made with XADD and XSETID cannot carry it.
            item(v._stream._last_id.text());
            item(std::to_string(v._stream._entries_added));
            item(v._stream._max_deleted_id.text());
            for (const auto& e : v._stream._entries) {
                item(e._id.text());
                item(std::to_string(e._fields.size()));
                for (const auto& f : e._fields) {
                    item(f);
                }
            }
            break;
        case rdb_value_kind::json: {
            // The document as JSON text written anew, so spacing in the
            // source's text does not count.
            const auto parsed = redis_json::parse(v._string);
            item(parsed._error ? v._string : redis_json::to_text(*parsed._value));
            break;
        }
    }
    std::array<unsigned char, 32> md{};
    unsigned int len = 0;
    if (EVP_Digest(canon.data(), canon.size(), md.data(), &len, EVP_sha256(), nullptr) != 1 ||
        len != md.size()) {
        throw std::runtime_error("EVP_Digest failed");
    }
    static constexpr std::string_view hex = "0123456789abcdef";
    std::string out;
    out.reserve(64);
    for (const auto b : md) {
        out.push_back(hex[b >> 4U]);
        out.push_back(hex[b & 0xfU]);
    }
    return out;
}

/// What one side holds under a key.
struct redis_verify_side {
    bool _present = false;
    std::string _type;                ///< `TYPE`'s answer: string, list, set, hash, zset, ...
    std::optional<rdb_value> _value;  ///< nullopt: a type this build does not read
    std::int64_t _pttl = -1;          ///< -1: no deadline
    bool _field_deadlines = false;    ///< `_value` came from `DUMP`, field TTLs included
    /// When `_pttl` was answered (unix ms), 0 when unknown. With both
    /// sides' times the deadlines are compared, not the remaining times,
    /// so the gap between reading one side and the other is no skew.
    std::uint64_t _read_ms = 0;
};

/// The side a decoded value stands for.
[[nodiscard]] inline auto redis_verify_present(rdb_value v, std::int64_t pttl, bool field_deadlines)
    -> redis_verify_side {
    redis_verify_side s;
    s._present = true;
    s._type = std::string(to_string(v._kind));
    s._value = std::move(v);
    s._pttl = pttl < 0 ? -1 : pttl;
    s._field_deadlines = field_deadlines;
    return s;
}

enum class redis_verify_diff : std::uint8_t {
    missing,  ///< the other side holds the key, this cluster does not
    extra,    ///< only this cluster holds the key
    type,
    value,
    ttl,
};

[[nodiscard]] constexpr auto redis_verify_diff_name(redis_verify_diff d) noexcept
    -> std::string_view {
    switch (d) {
        case redis_verify_diff::missing:
            return "missing";
        case redis_verify_diff::extra:
            return "extra";
        case redis_verify_diff::type:
            return "type";
        case redis_verify_diff::value:
            return "value";
        case redis_verify_diff::ttl:
            return "ttl";
    }
    return "unknown";
}

struct redis_verify_finding {
    redis_verify_diff _diff = redis_verify_diff::value;
    std::string _detail;
};

/// How `here` (this cluster) differs from `there` (the reference), or
/// nullopt when they agree (both absent counts as agreeing: the key went
/// away between the walk and the read).
[[nodiscard]] inline auto redis_verify_compare(const redis_verify_side& here,
                                               const redis_verify_side& there,
                                               std::uint64_t tolerance_ms)
    -> std::optional<redis_verify_finding> {
    if (!here._present && !there._present) {
        return std::nullopt;
    }
    if (!here._present) {
        return redis_verify_finding{redis_verify_diff::missing, "a " + there._type + " there"};
    }
    if (!there._present) {
        return redis_verify_finding{redis_verify_diff::extra, "a " + here._type + " here"};
    }
    if (here._type != there._type) {
        return redis_verify_finding{redis_verify_diff::type,
                                    "here " + here._type + ", there " + there._type};
    }
    if (!here._value || !there._value) {
        return redis_verify_finding{redis_verify_diff::value,
                                    "a " + here._type + " this build does not compare"};
    }
    const auto ours = redis_verify_digest(*here._value);
    const auto theirs = redis_verify_digest(*there._value);
    if (ours != theirs) {
        return redis_verify_finding{
            redis_verify_diff::value,
            "digest here " + ours.substr(0, 16) + ", there " + theirs.substr(0, 16)};
    }
    const auto ttl_text = [](std::int64_t t) {
        return t < 0 ? std::string("none") : std::to_string(t) + " ms";
    };
    // Remaining times read at different moments: shift ours to the moment
    // the other side was read, when both moments are known.
    const auto shift =
        here._read_ms != 0 && there._read_ms != 0
            ? static_cast<std::int64_t>(there._read_ms) - static_cast<std::int64_t>(here._read_ms)
            : std::int64_t{0};
    const auto apart = [&](std::int64_t a, std::int64_t b) {
        if ((a < 0) != (b < 0)) {
            return true;
        }
        if (a >= 0) {
            a -= shift;
        }
        const auto d = a > b ? a - b : b - a;
        return static_cast<std::uint64_t>(d) > tolerance_ms;
    };
    if (apart(here._pttl, there._pttl)) {
        return redis_verify_finding{redis_verify_diff::ttl, "here " + ttl_text(here._pttl) +
                                                                ", there " + ttl_text(there._pttl)};
    }
    if (here._field_deadlines && there._field_deadlines &&
        here._value->_kind == rdb_value_kind::hash) {
        // Field deadlines are absolute: no read-time skew between sides.
        for (const auto& f : here._value->_fields) {
            const auto it =
                std::ranges::find(there._value->_fields, f._field, &rdb_hash_field::_field);
            if (it == there._value->_fields.end()) {
                continue;  // the digests agree, so it is there
            }
            const auto a = f._expire_ms == 0 ? std::int64_t{-1} : f._expire_ms;
            const auto b = it->_expire_ms == 0 ? std::int64_t{-1} : it->_expire_ms;
            if (apart(a, b)) {
                return redis_verify_finding{redis_verify_diff::ttl,
                                            "field '" + f._field + "' deadline here " +
                                                (a < 0 ? "none" : std::to_string(a)) + ", there " +
                                                (b < 0 ? "none" : std::to_string(b))};
            }
        }
    }
    return std::nullopt;
}

/// The other side's answers to `PTTL`, `TYPE` and `DUMP` for one key, as
/// a side; `fallback` is set to the type-specific read to make instead
/// when `DUMP` was refused or its payload is unreadable and the type is
/// one Kythira holds.
[[nodiscard]] inline auto redis_verify_remote_side(
    const redis_reply& pttl, const redis_reply& type, const redis_reply& dump,
    const std::string& key, std::optional<std::vector<std::string>>& fallback)
    -> redis_verify_side {
    fallback.reset();
    redis_verify_side s;
    if (type.is_error() || type._text == "none" || pttl._integer == -2) {
        return s;  // absent (an error here surfaces in the caller's reads)
    }
    s._present = true;
    s._type = type._text;
    s._pttl = pttl._integer < 0 ? -1 : pttl._integer;
    if (!dump.is_error() && dump._kind == redis_reply_kind::bulk) {
        try {
            s._value = rdb_restore_value(dump._text);
            s._field_deadlines = true;
            return s;
        } catch (const rdb_error&) {
        }
    }
    fallback = redis_copy_fallback_read(s._type, key);
    return s;
}

}  // namespace kythira
