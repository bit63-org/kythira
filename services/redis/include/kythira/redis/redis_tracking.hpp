// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_tracking.hpp
/// @brief Client-side caching (`CLIENT TRACKING`) pieces that need no
///        gateway (.kiro/specs/redis-general-data-types/ task 46, design
///        Component 21, Requirement 45.3, D17).
///
/// A tracking connection's invalidations flow in four steps:
///
///  1. Before a tracking connection's read-only command runs, its gateway
///     makes sure each key's group leader has the key registered for this
///     gateway (`KYTHIRA.DATA TRACK`): a soft `(gateway, group) -> keys`
///     table on the leader, never replicated (`leader_table`). Registering
///     before the read means a write the read did not see is one the
///     leader will report.
///  2. After the read the gateway remembers which of its connections hold
///     the key (`gateway_table`), as Redis's tracking table does.
///  3. A write the leader commits to a registered key (or a key under a
///     `BCAST` prefix, which every node keeps for the gateway) makes it
///     send `KYTHIRA.CLIENTS INVALIDATE` to the gateway, which pushes the
///     invalidation to each connection holding the key and forgets them,
///     as Redis does.
///  4. The gateway renews its registrations every `k_renew` with the term
///     of each group it registered under. A leader that no longer leads a
///     group, or leads it under another term, says so, and the gateway
///     invalidates every key it tracked on that group (D17): a leader
///     change may have let a write pass unreported, and a flush is the safe
///     answer. The gateway also checks its routes for a new leader between
///     renewals.
///
/// Nothing here is durable; a lost message costs at most the renewal
/// interval of staleness before the flush, never a key cached forever.

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace kythira::redis_tracking {

using clock = std::chrono::steady_clock;

/// The pub/sub channel a RESP2 connection receives redirected
/// invalidations on.
inline constexpr std::string_view k_channel = "__redis__:invalidate";
/// How long a leader keeps a registration nobody renews.
inline constexpr std::chrono::milliseconds k_lease{10000};
/// How often a gateway renews, and checks its groups' leaders.
inline constexpr std::chrono::milliseconds k_renew{1000};
/// How often a gateway compares its routes' leaders with the ones it
/// registered with.
inline constexpr std::chrono::milliseconds k_leader_check{100};

/// A connection's `CLIENT TRACKING` state, as Redis's client flags keep it.
struct mode {
    bool _on = false;
    bool _bcast = false;
    bool _optin = false;
    bool _optout = false;
    bool _noloop = false;
    /// `CLIENT CACHING yes|no` given for the next command.
    bool _caching = false;
    /// The redirect target went away (Redis's `CLIENT_TRACKING_BROKEN_REDIR`).
    bool _broken_redirect = false;
    std::uint64_t _redirect = 0;
    std::set<std::string> _prefixes;
};

namespace detail {

[[nodiscard]] inline auto iequals(std::string_view a, std::string_view b) -> bool {
    return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin(), [](char x, char y) {
               auto lower = [](char c) {
                   return c >= 'A' && c <= 'Z' ? static_cast<char>(c + 32) : c;
               };
               return lower(x) == lower(y);
           });
}

/// Redis's `stringCheckPrefix`: two prefixes overlap when one starts the
/// other.
[[nodiscard]] inline auto overlap(std::string_view a, std::string_view b) -> bool {
    const auto n = std::min(a.size(), b.size());
    return a.substr(0, n) == b.substr(0, n);
}

}  // namespace detail

/// `CLIENT TRACKING on|off [REDIRECT id] [BCAST] [PREFIX p]... [OPTIN]
/// [OPTOUT] [NOLOOP]` (`args` from `on|off`), as Redis 7.4's
/// `clientCommand` parses and checks it against `current`: the new state,
/// or Redis's error text (without `ERR `). `exists` says whether a client
/// id names a connection the invalidations can be sent to.
[[nodiscard]] inline auto parse(std::span<const std::string> args, const mode& current,
                                const std::function<bool(std::uint64_t)>& exists)
    -> std::variant<mode, std::string> {
    if (args.empty()) {
        return std::string("syntax error");
    }
    long long redirect = 0;
    bool bcast = false;
    bool optin = false;
    bool optout = false;
    bool noloop = false;
    std::vector<std::string> prefixes;
    for (std::size_t j = 1; j < args.size(); ++j) {
        const bool more = j + 1 < args.size();
        const auto& a = args[j];
        if (detail::iequals(a, "redirect") && more) {
            ++j;
            if (redirect != 0) {
                return std::string("A client can only redirect to a single other client");
            }
            const auto& v = args[j];
            char* end = nullptr;
            errno = 0;
            const long long id = std::strtoll(v.c_str(), &end, 10);
            if (v.empty() || end != v.c_str() + v.size() || errno == ERANGE ||
                std::isspace(static_cast<unsigned char>(v[0])) != 0) {
                return std::string("value is not an integer or out of range");
            }
            redirect = id;
            if (!exists(static_cast<std::uint64_t>(redirect))) {
                return std::string("The client ID you want redirect to does not exist");
            }
        } else if (detail::iequals(a, "bcast")) {
            bcast = true;
        } else if (detail::iequals(a, "optin")) {
            optin = true;
        } else if (detail::iequals(a, "optout")) {
            optout = true;
        } else if (detail::iequals(a, "noloop")) {
            noloop = true;
        } else if (detail::iequals(a, "prefix") && more) {
            prefixes.push_back(args[++j]);
        } else {
            return std::string("syntax error");
        }
    }
    if (detail::iequals(args[0], "off")) {
        return mode{};
    }
    if (!detail::iequals(args[0], "on")) {
        return std::string("syntax error");
    }
    if (!bcast && !prefixes.empty()) {
        return std::string("PREFIX option requires BCAST mode to be enabled");
    }
    if (current._on && current._bcast != bcast) {
        return std::string(
            "You can't switch BCAST mode on/off before disabling tracking for this client, and "
            "then re-enabling it with a different mode.");
    }
    if (bcast && (optin || optout)) {
        return std::string("OPTIN and OPTOUT are not compatible with BCAST");
    }
    if (optin && optout) {
        return std::string("You can't specify both OPTIN mode and OPTOUT mode");
    }
    if ((optin && current._optout) || (optout && current._optin)) {
        return std::string(
            "You can't switch OPTIN/OPTOUT mode before disabling tracking for this client, and "
            "then re-enabling it with a different mode.");
    }
    if (bcast) {
        for (std::size_t i = 0; i < prefixes.size(); ++i) {
            for (const auto& held : current._prefixes) {
                if (detail::overlap(held, prefixes[i])) {
                    return "Prefix '" + prefixes[i] + "' overlaps with an existing prefix '" +
                           held + "'. Prefixes for a single client must not overlap.";
                }
            }
            for (std::size_t k = i + 1; k < prefixes.size(); ++k) {
                if (detail::overlap(prefixes[i], prefixes[k])) {
                    return "Prefix '" + prefixes[i] + "' overlaps with another provided prefix '" +
                           prefixes[k] + "'. Prefixes for a single client must not overlap.";
                }
            }
        }
    }
    // enableTracking: the modes are replaced, the prefixes added to.
    mode next;
    next._on = true;
    next._bcast = bcast;
    next._optin = optin;
    next._optout = optout;
    next._noloop = noloop;
    next._redirect = static_cast<std::uint64_t>(redirect);
    next._prefixes = current._on ? current._prefixes : std::set<std::string>{};
    if (bcast) {
        if (prefixes.empty()) {
            next._prefixes.insert("");
        }
        next._prefixes.insert(prefixes.begin(), prefixes.end());
    }
    return next;
}

/// `CLIENT CACHING yes|no`: Redis's error text, or nothing once `m` has
/// the flag for the next command.
[[nodiscard]] inline auto caching(mode& m, std::string_view opt) -> std::optional<std::string> {
    if (!m._on) {
        return std::string(
            "CLIENT CACHING can be called only when the client is in tracking mode with OPTIN "
            "or OPTOUT mode enabled");
    }
    if (detail::iequals(opt, "yes")) {
        if (!m._optin) {
            return std::string(
                "CLIENT CACHING YES is only valid when tracking is enabled in OPTIN mode.");
        }
    } else if (detail::iequals(opt, "no")) {
        if (!m._optout) {
            return std::string(
                "CLIENT CACHING NO is only valid when tracking is enabled in OPTOUT mode.");
        }
    } else {
        return std::string("syntax error");
    }
    m._caching = true;
    return std::nullopt;
}

/// Whether a read by a connection in mode `m` is remembered
/// (`trackingRememberKeys`): not in `BCAST`, and in `OPTIN` only after
/// `CACHING yes`, in `OPTOUT` unless after `CACHING no`.
[[nodiscard]] inline auto remembers(const mode& m) -> bool {
    if (!m._on || m._bcast) {
        return false;
    }
    if (m._optin && !m._caching) {
        return false;
    }
    if (m._optout && m._caching) {
        return false;
    }
    return true;
}

/// `CLIENT TRACKINGINFO`'s flags, in Redis's order.
[[nodiscard]] inline auto flags(const mode& m) -> std::vector<std::string> {
    std::vector<std::string> out{m._on ? "on" : "off"};
    if (m._bcast) {
        out.emplace_back("bcast");
    }
    if (m._optin) {
        out.emplace_back("optin");
        if (m._caching) {
            out.emplace_back("caching-yes");
        }
    }
    if (m._optout) {
        out.emplace_back("optout");
        if (m._caching) {
            out.emplace_back("caching-no");
        }
    }
    if (m._noloop) {
        out.emplace_back("noloop");
    }
    if (m._broken_redirect) {
        out.emplace_back("broken_redirect");
    }
    return out;
}

/// Whether `key` falls under any of `prefixes` (the empty prefix takes
/// every key).
[[nodiscard]] inline auto under(const std::set<std::string>& prefixes, std::string_view key)
    -> bool {
    return std::ranges::any_of(prefixes,
                               [key](const std::string& p) { return key.starts_with(p); });
}

// ---- the leader's registrations ------------------------------------------------

/// A leader's soft table of what each gateway tracks: keys by group (each
/// with the term it was registered under) and `BCAST` prefixes. Callers
/// hold their own lock.
template<typename Group> class leader_table {
public:
    /// Registers `keys` of `group` (led under `term`) for `endpoint`.
    auto track(const std::string& endpoint, const Group& group, std::uint64_t term,
               std::span<const std::string> keys, clock::time_point until) -> void {
        auto& e = _entries[endpoint];
        e._until = std::max(e._until, until);
        auto& g = e._groups[group];
        if (g._term != term) {
            g._keys.clear();
            g._term = term;
        }
        g._keys.insert(keys.begin(), keys.end());
    }
    /// Extends `endpoint`'s registrations; false when none are live.
    auto renew(const std::string& endpoint, clock::time_point until, clock::time_point now)
        -> bool {
        auto it = _entries.find(endpoint);
        if (it == _entries.end() || it->second._until < now) {
            return false;
        }
        it->second._until = std::max(it->second._until, until);
        return true;
    }
    /// The term `endpoint` registered `group` under, while live.
    [[nodiscard]] auto term_of(const std::string& endpoint, const Group& group,
                               clock::time_point now) const -> std::optional<std::uint64_t> {
        auto it = _entries.find(endpoint);
        if (it == _entries.end() || it->second._until < now) {
            return std::nullopt;
        }
        auto g = it->second._groups.find(group);
        if (g == it->second._groups.end()) {
            return std::nullopt;
        }
        return g->second._term;
    }
    /// Replaces `endpoint`'s `BCAST` prefixes (empty drops them).
    auto track_prefixes(const std::string& endpoint, std::set<std::string> prefixes,
                        clock::time_point until) -> void {
        if (prefixes.empty()) {
            _prefixes.erase(endpoint);
            return;
        }
        _prefixes[endpoint] = prefix_entry{std::move(prefixes), until};
    }
    /// The gateways to tell of writes to `keys` in `group`, each with the
    /// keys it registered or holds a prefix for. Expired entries go.
    [[nodiscard]] auto modified(const std::optional<Group>& group,
                                std::span<const std::string> keys, clock::time_point now)
        -> std::map<std::string, std::vector<std::string>> {
        expire(now);
        std::map<std::string, std::vector<std::string>> out;
        for (const auto& [endpoint, e] : _entries) {
            if (!group) {
                continue;
            }
            auto g = e._groups.find(*group);
            if (g == e._groups.end()) {
                continue;
            }
            for (const auto& k : keys) {
                if (g->second._keys.contains(k)) {
                    out[endpoint].push_back(k);
                }
            }
        }
        for (const auto& [endpoint, p] : _prefixes) {
            for (const auto& k : keys) {
                if (under(p._prefixes, k)) {
                    auto& v = out[endpoint];
                    if (std::ranges::find(v, k) == v.end()) {
                        v.push_back(k);
                    }
                }
            }
        }
        return out;
    }
    /// Every gateway with a live registration: a flush tells them all.
    [[nodiscard]] auto endpoints(clock::time_point now) -> std::vector<std::string> {
        expire(now);
        std::set<std::string> out;
        for (const auto& [endpoint, e] : _entries) {
            out.insert(endpoint);
        }
        for (const auto& [endpoint, p] : _prefixes) {
            out.insert(endpoint);
        }
        return {out.begin(), out.end()};
    }
    /// Registrations held: nonzero means writes have someone to tell.
    [[nodiscard]] auto size() const -> std::size_t { return _entries.size() + _prefixes.size(); }
    auto clear() -> void {
        _entries.clear();
        _prefixes.clear();
    }

private:
    struct group_keys {
        std::uint64_t _term = 0;
        std::set<std::string> _keys;
    };
    struct entry {
        clock::time_point _until{};
        std::map<Group, group_keys> _groups;
    };
    struct prefix_entry {
        std::set<std::string> _prefixes;
        clock::time_point _until{};
    };
    auto expire(clock::time_point now) -> void {
        std::erase_if(_entries, [now](const auto& kv) { return kv.second._until < now; });
        std::erase_if(_prefixes, [now](const auto& kv) { return kv.second._until < now; });
    }
    std::map<std::string, entry> _entries;
    std::map<std::string, prefix_entry> _prefixes;
};

// ---- the gateway's table --------------------------------------------------------

/// A gateway's view: which connections hold which keys (Redis's tracking
/// table), and which groups it registered keys under, with whom and in
/// which term. Callers hold their own lock.
template<typename Group, typename Node> class gateway_table {
public:
    struct registration {
        Node _leader{};
        std::uint64_t _term = 0;
    };

    /// Whether `group` is registered with `leader`.
    [[nodiscard]] auto registered(const Group& group, const std::string& key,
                                  const Node& leader) const -> bool {
        auto it = _groups.find(group);
        return it != _groups.end() && it->second._leader == leader &&
               _registered_keys.contains(key);
    }
    /// Whether `key` is registered with some leader: a key the renewals
    /// cover.
    [[nodiscard]] auto tracked(const std::string& key) const -> bool {
        return _registered_keys.contains(key);
    }
    auto note_registered(const Group& group, const Node& leader, std::uint64_t term,
                         std::span<const std::string> keys) -> void {
        auto& g = _groups[group];
        if (g._leader != leader || g._term != term) {
            g = registration{leader, term};
        }
        for (const auto& k : keys) {
            _registered_keys.insert(k);
            _group_of[k] = group;
        }
    }
    /// Remembers that connection `id` holds `key`.
    auto remember(const std::string& key, std::uint64_t id) -> void {
        if (_holders[key].insert(id).second) {
            ++_items;
        }
    }
    /// The connections holding `keys`, each with its keys; forgotten, as
    /// Redis forgets a key once it sent its invalidation.
    [[nodiscard]] auto invalidated(std::span<const std::string> keys)
        -> std::map<std::uint64_t, std::vector<std::string>> {
        std::map<std::uint64_t, std::vector<std::string>> out;
        for (const auto& k : keys) {
            auto it = _holders.find(k);
            if (it == _holders.end()) {
                continue;
            }
            for (auto id : it->second) {
                out[id].push_back(k);
            }
            _items -= it->second.size();
            _holders.erase(it);
        }
        return out;
    }
    /// Every key registered under `group`: a lost leader invalidates
    /// them. The group's registration goes too.
    [[nodiscard]] auto drop_group(const Group& group) -> std::vector<std::string> {
        std::vector<std::string> keys;
        for (auto it = _group_of.begin(); it != _group_of.end();) {
            if (it->second == group) {
                keys.push_back(it->first);
                _registered_keys.erase(it->first);
                it = _group_of.erase(it);
            } else {
                ++it;
            }
        }
        _groups.erase(group);
        return keys;
    }
    /// Registered keys no connection holds any more: no need to renew.
    auto prune() -> void {
        for (auto it = _group_of.begin(); it != _group_of.end();) {
            if (!_holders.contains(it->first)) {
                _registered_keys.erase(it->first);
                it = _group_of.erase(it);
            } else {
                ++it;
            }
        }
        std::set<Group> live;
        for (const auto& [k, g] : _group_of) {
            live.insert(g);
        }
        std::erase_if(_groups, [&live](const auto& kv) { return !live.contains(kv.first); });
    }
    [[nodiscard]] auto groups() const -> const std::map<Group, registration>& { return _groups; }
    /// Forgets connection `id` (it closed or turned tracking off).
    auto forget(std::uint64_t id) -> void {
        for (auto it = _holders.begin(); it != _holders.end();) {
            if (it->second.erase(id) != 0) {
                --_items;
            }
            it = it->second.empty() ? _holders.erase(it) : std::next(it);
        }
    }
    /// Keys with at least one holder, and (key, holder) pairs: `INFO`'s
    /// `tracking_total_keys` and `tracking_total_items`.
    [[nodiscard]] auto keys() const -> std::size_t { return _holders.size(); }
    [[nodiscard]] auto items() const -> std::size_t { return _items; }
    auto clear() -> void {
        _holders.clear();
        _group_of.clear();
        _registered_keys.clear();
        _groups.clear();
        _items = 0;
    }

private:
    std::map<std::string, std::set<std::uint64_t>> _holders;
    std::map<std::string, Group> _group_of;
    std::set<std::string> _registered_keys;
    std::map<Group, registration> _groups;
    std::size_t _items = 0;
};

// ---- the messages -----------------------------------------------------------------

/// The key list as Redis sends it, or RESP's null for "every key" (a flush).
[[nodiscard]] inline auto keys_payload(int protocol, const std::vector<std::string>* keys)
    -> std::string {
    if (keys == nullptr) {
        return protocol >= 3 ? "_\r\n" : "$-1\r\n";
    }
    std::string out = "*" + std::to_string(keys->size()) + "\r\n";
    for (const auto& k : *keys) {
        out += "$" + std::to_string(k.size()) + "\r\n" + k + "\r\n";
    }
    return out;
}

/// An invalidation for a RESP3 connection: `>2 invalidate <keys|null>`.
[[nodiscard]] inline auto push(const std::vector<std::string>* keys) -> std::string {
    return ">2\r\n$10\r\ninvalidate\r\n" + keys_payload(3, keys);
}

/// An invalidation for a RESP2 redirect target in pub/sub mode: a message
/// on `__redis__:invalidate`.
[[nodiscard]] inline auto message(const std::vector<std::string>* keys) -> std::string {
    return "*3\r\n$7\r\nmessage\r\n$20\r\n__redis__:invalidate\r\n" + keys_payload(2, keys);
}

/// What a RESP3 connection is told when its redirect target is gone.
[[nodiscard]] inline auto redirect_broken(std::uint64_t id) -> std::string {
    return ">2\r\n$21\r\ntracking-redir-broken\r\n:" + std::to_string(id) + "\r\n";
}

}  // namespace kythira::redis_tracking
