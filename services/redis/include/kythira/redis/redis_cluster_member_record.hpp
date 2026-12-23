// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_cluster_member_record.hpp
/// @brief A Kythira cluster member's job record: what `KYTHIRA.CLUSTER
///        JOIN` writes, what the gateway holding the member's lease keeps
///        current, and what another gateway needs to take the member over
///        (.kiro/specs/redis-migration-tooling/ task 13; Requirements
///        15.1, 15.3, 15.6; design Component 8 "Members").
///
/// A member is a migration job of kind `cluster_member` that never ends
/// on its own: it runs until `KYTHIRA.CLUSTER LEAVE` cancels it. Its
/// options hold the member's identity (node id, shard id, `kythira-<n>`
/// name, the cluster's dialect and node timeout, the seed it met) and its
/// state (epochs, last vote, slots, the nodes it knew), so the record is
/// the member: the gateway that holds the lease runs the bus from it, and
/// one that claims an expired lease restores the member from it and
/// pings the nodes from its own address (`redis_cluster_member::restore`).
///
/// The lease is short (a third of the node timeout, 1-10 s) so a new
/// holder announces itself before the Redis nodes would mark the member
/// `PFAIL`. Votes are recorded under the lease before the `ACK` goes out
/// (`redis_member_record_vote`): a holder that lost its lease cannot
/// vote, and a new one never votes again in an epoch the record names
/// (deviation M4: the member is a primary without replicas, kept up by
/// Kythira instead).
///
/// Also here: `CLUSTER NODES` lines as `JOIN` and `LEAVE` read them.

#include <kythira/redis/redis_cluster_bus.hpp>
#include <kythira/redis/redis_cluster_member.hpp>

#include <algorithm>
#include <atomic>
#include <charconv>
#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <random>
#include <string>
#include <string_view>
#include <vector>

namespace kythira {

/// Option names in a member's job record.
namespace redis_member_option {
inline constexpr std::string_view node_id = "node-id";
inline constexpr std::string_view shard_id = "shard-id";
inline constexpr std::string_view name = "name";
inline constexpr std::string_view number = "member";
inline constexpr std::string_view node_timeout = "node-timeout";
inline constexpr std::string_view dialect = "dialect";
inline constexpr std::string_view seed = "seed";  ///< `ip:port@bus` as the seed announced it
inline constexpr std::string_view current_epoch = "current-epoch";
inline constexpr std::string_view config_epoch = "config-epoch";
inline constexpr std::string_view last_vote_epoch = "last-vote-epoch";
inline constexpr std::string_view slots = "slots";
inline constexpr std::string_view peers = "peers";
inline constexpr std::string_view address = "address";  ///< the holder's `ip:port@bus`
/// Slot imports (task 14): the slots still to import, keys per `MIGRATE`,
/// keys per second (0: no limit), the Kythira user the Redis node's
/// `MIGRATE` authenticates as and where its password is (an environment
/// variable or a file in the migration directory: never the password), and
/// the last error.
inline constexpr std::string_view import_slots = "import";
inline constexpr std::string_view import_batch = "import-batch";
inline constexpr std::string_view import_rate = "import-rate";
/// Slots moved together in one step (task 15): one `MIGRATING` / `NODE`
/// round for the lot, pipelined, under one config epoch. Default 1.
inline constexpr std::string_view import_step = "import-step";
inline constexpr std::string_view import_user = "import-user";
inline constexpr std::string_view import_password_env = "import-password-env";
inline constexpr std::string_view import_password_file = "import-password-file";
inline constexpr std::string_view import_error = "import-error";
/// Slot exports (task 14b): the slots still to give to `export-to` (a
/// Redis primary's node id), keys per batch, keys per second, last error.
inline constexpr std::string_view export_slots = "export";
inline constexpr std::string_view export_to = "export-to";
inline constexpr std::string_view export_batch = "export-batch";
inline constexpr std::string_view export_rate = "export-rate";
inline constexpr std::string_view export_step = "export-step";
inline constexpr std::string_view export_error = "export-error";
}  // namespace redis_member_option

/// The member's lease: a third of the node timeout, within 1-10 s, so a
/// new holder pings before any node marks the member `PFAIL`.
[[nodiscard]] inline auto redis_member_lease_ms(std::uint64_t node_timeout_ms) -> std::uint64_t {
    return std::clamp<std::uint64_t>(node_timeout_ms / 3, 1000, 10000);
}

/// A fresh node or shard id: 40 lower-case hex digits.
[[nodiscard]] inline auto redis_member_random_id(std::mt19937_64& rng) -> redis_bus_node_id {
    static constexpr std::string_view k_hex = "0123456789abcdef";
    std::string out(40, '0');
    for (auto& c : out) {
        c = k_hex[rng() & 0xfU];
    }
    return redis_bus_id(out);
}

/// `redis 7.2` / `valkey 9.0`.
[[nodiscard]] inline auto redis_member_dialect_text(const redis_bus_dialect& d) -> std::string {
    return std::string(d._flavour == redis_bus_flavour::valkey ? "valkey " : "redis ") +
           std::to_string(d._major) + "." + std::to_string(d._minor);
}

[[nodiscard]] inline auto redis_member_dialect_parse(std::string_view s)
    -> std::optional<redis_bus_dialect> {
    redis_bus_dialect d;
    if (s.starts_with("redis ")) {
        d._flavour = redis_bus_flavour::redis;
        s.remove_prefix(6);
    } else if (s.starts_with("valkey ")) {
        d._flavour = redis_bus_flavour::valkey;
        s.remove_prefix(7);
    } else {
        return std::nullopt;
    }
    const auto dot = s.find('.');
    if (dot == std::string_view::npos) {
        return std::nullopt;
    }
    const auto major = s.substr(0, dot);
    const auto minor = s.substr(dot + 1);
    const auto r1 = std::from_chars(major.data(), major.data() + major.size(), d._major);
    const auto r2 = std::from_chars(minor.data(), minor.data() + minor.size(), d._minor);
    if (major.empty() || minor.empty() || r1.ec != std::errc{} || r2.ec != std::errc{} ||
        r1.ptr != major.data() + major.size() || r2.ptr != minor.data() + minor.size()) {
        return std::nullopt;
    }
    return d;
}

/// Slots as ranges: `0-5460,7000`; empty for none.
[[nodiscard]] inline auto redis_member_slots_text(const redis_bus_slot_bitmap& slots)
    -> std::string {
    std::string out;
    for (std::uint32_t s = 0; s < redis_bus_slots;) {
        if (!redis_bus_slot_owned(slots, static_cast<std::uint16_t>(s))) {
            ++s;
            continue;
        }
        auto e = s;
        while (e + 1 < redis_bus_slots &&
               redis_bus_slot_owned(slots, static_cast<std::uint16_t>(e + 1))) {
            ++e;
        }
        out += (out.empty() ? "" : ",") + std::to_string(s);
        if (e != s) {
            out += "-" + std::to_string(e);
        }
        s = e + 1;
    }
    return out;
}

/// A list of slots in the same form, for logs and errors.
[[nodiscard]] inline auto redis_member_slots_text(const std::vector<std::uint16_t>& slots)
    -> std::string {
    redis_bus_slot_bitmap bits{};
    for (const auto s : slots) {
        if (s < redis_bus_slots) {
            redis_bus_set_slot(bits, s, true);
        }
    }
    return redis_member_slots_text(bits);
}

namespace redis_member_detail {

template<typename T> [[nodiscard]] auto number(std::string_view s) -> std::optional<T> {
    T v{};
    const auto r = std::from_chars(s.data(), s.data() + s.size(), v);
    if (s.empty() || r.ec != std::errc{} || r.ptr != s.data() + s.size()) {
        return std::nullopt;
    }
    return v;
}

[[nodiscard]] inline auto split(std::string_view s, char sep) -> std::vector<std::string_view> {
    // Empty input is no fields; otherwise every separator splits, so a
    // trailing one gives an empty (refused) field.
    std::vector<std::string_view> out;
    if (s.empty()) {
        return out;
    }
    for (;;) {
        const auto at = s.find(sep);
        out.push_back(s.substr(0, at));
        if (at == std::string_view::npos) {
            return out;
        }
        s.remove_prefix(at + 1);
    }
}

/// `ip:port@bus` (an IPv6 ip has colons; the port is after the last).
[[nodiscard]] inline auto address(std::string_view s)
    -> std::optional<std::tuple<std::string, std::uint16_t, std::uint16_t>> {
    const auto at = s.find('@');
    if (at == std::string_view::npos) {
        return std::nullopt;
    }
    const auto host_port = s.substr(0, at);
    auto bus_text = s.substr(at + 1);
    if (const auto comma = bus_text.find(','); comma != std::string_view::npos) {
        bus_text = bus_text.substr(0, comma);  // CLUSTER NODES appends ,hostname
    }
    const auto colon = host_port.rfind(':');
    if (colon == std::string_view::npos) {
        return std::nullopt;
    }
    auto port = number<std::uint16_t>(host_port.substr(colon + 1));
    auto bus = number<std::uint16_t>(bus_text);
    if (!port || !bus) {
        return std::nullopt;
    }
    return std::make_tuple(std::string(host_port.substr(0, colon)), *port, *bus);
}

}  // namespace redis_member_detail

[[nodiscard]] inline auto redis_member_slots_parse(std::string_view s)
    -> std::optional<redis_bus_slot_bitmap> {
    using namespace redis_member_detail;
    redis_bus_slot_bitmap out{};
    for (const auto part : split(s, ',')) {
        const auto dash = part.find('-');
        const auto from = number<std::uint16_t>(part.substr(0, dash));
        const auto to =
            dash == std::string_view::npos ? from : number<std::uint16_t>(part.substr(dash + 1));
        if (!from || !to || *from > *to || *to >= redis_bus_slots) {
            return std::nullopt;
        }
        for (std::uint32_t i = *from; i <= *to; ++i) {
            redis_bus_set_slot(out, static_cast<std::uint16_t>(i), true);
        }
    }
    return out;
}

/// `id ip:port@bus` entries joined by commas.
[[nodiscard]] inline auto redis_member_peers_text(const std::vector<redis_member_peer>& peers)
    -> std::string {
    std::string out;
    for (const auto& p : peers) {
        out += (out.empty() ? "" : ",") + redis_bus_id_text(p._id) + " " + p._ip + ":" +
               std::to_string(p._port) + "@" + std::to_string(p._bus_port);
    }
    return out;
}

[[nodiscard]] inline auto redis_member_peers_parse(std::string_view s)
    -> std::optional<std::vector<redis_member_peer>> {
    using namespace redis_member_detail;
    std::vector<redis_member_peer> out;
    for (const auto part : split(s, ',')) {
        const auto space = part.find(' ');
        if (space != 40) {
            return std::nullopt;
        }
        redis_member_peer p;
        p._id = redis_bus_id(part.substr(0, 40));
        auto a = address(part.substr(41));
        if (!redis_bus_id_valid(p._id) || !a) {
            return std::nullopt;
        }
        std::tie(p._ip, p._port, p._bus_port) = std::move(*a);
        out.push_back(std::move(p));
    }
    return out;
}

namespace redis_member_detail {

[[nodiscard]] inline auto option(const std::map<std::string, std::string>& o, std::string_view k)
    -> std::string_view {
    const auto it = o.find(std::string(k));
    return it == o.end() ? std::string_view{} : std::string_view(it->second);
}

}  // namespace redis_member_detail

/// The member's configuration from its record, at the holder's address;
/// the reason when the record is not a member's.
[[nodiscard]] inline auto redis_member_config_of(const std::map<std::string, std::string>& o,
                                                 std::string ip, std::uint16_t port,
                                                 std::uint16_t bus_port)
    -> redis_bus_result<redis_member_config, std::string> {
    using namespace redis_member_detail;
    redis_member_config c;
    c._id = redis_bus_id(option(o, redis_member_option::node_id));
    c._shard_id = redis_bus_id(option(o, redis_member_option::shard_id));
    if (!redis_bus_id_valid(c._id) || !redis_bus_id_valid(c._shard_id)) {
        return std::string("the member record has no valid node or shard id");
    }
    c._name = std::string(option(o, redis_member_option::name));
    const auto timeout = number<std::uint64_t>(option(o, redis_member_option::node_timeout));
    const auto dialect = redis_member_dialect_parse(option(o, redis_member_option::dialect));
    if (c._name.empty() || !timeout || *timeout == 0 || !dialect) {
        return std::string("the member record has no name, node timeout or dialect");
    }
    c._node_timeout_ms = *timeout;
    c._dialect = *dialect;
    c._ip = std::move(ip);
    c._port = port;
    c._bus_port = bus_port;
    return c;
}

/// The member's state from its record (all zero for a member that has
/// not run yet).
[[nodiscard]] inline auto redis_member_snapshot_of(const std::map<std::string, std::string>& o)
    -> redis_bus_result<redis_member_snapshot, std::string> {
    using namespace redis_member_detail;
    redis_member_snapshot s;
    for (auto [key, field] :
         {std::pair{redis_member_option::current_epoch, &s._current_epoch},
          std::pair{redis_member_option::config_epoch, &s._config_epoch},
          std::pair{redis_member_option::last_vote_epoch, &s._last_vote_epoch}}) {
        const auto text = option(o, key);
        if (text.empty()) {
            continue;
        }
        auto v = number<std::uint64_t>(text);
        if (!v) {
            return "the member record's " + std::string(key) + " is unreadable";
        }
        *field = *v;
    }
    auto slots = redis_member_slots_parse(option(o, redis_member_option::slots));
    auto peers = redis_member_peers_parse(option(o, redis_member_option::peers));
    if (!slots || !peers) {
        return std::string("the member record's slots or peers are unreadable");
    }
    s._slots = *slots;
    s._peers = std::move(*peers);
    return s;
}

/// Write the member's state into its record. The last vote never goes
/// back: a vote recorded by `redis_member_record_vote` stays even if the
/// snapshot was taken before it.
inline void redis_member_record_snapshot(std::map<std::string, std::string>& o,
                                         const redis_member_snapshot& s) {
    using namespace redis_member_detail;
    const auto voted =
        number<std::uint64_t>(option(o, redis_member_option::last_vote_epoch)).value_or(0);
    o[std::string(redis_member_option::current_epoch)] = std::to_string(s._current_epoch);
    o[std::string(redis_member_option::config_epoch)] = std::to_string(s._config_epoch);
    o[std::string(redis_member_option::last_vote_epoch)] =
        std::to_string(std::max(voted, s._last_vote_epoch));
    o[std::string(redis_member_option::slots)] = redis_member_slots_text(s._slots);
    o[std::string(redis_member_option::peers)] = redis_member_peers_text(s._peers);
}

/// Record a vote in `epoch`; false (and nothing written) when the record
/// already holds a vote in that epoch or a later one.
[[nodiscard]] inline auto redis_member_record_vote(std::map<std::string, std::string>& o,
                                                   std::uint64_t epoch) -> bool {
    using namespace redis_member_detail;
    const auto voted =
        number<std::uint64_t>(option(o, redis_member_option::last_vote_epoch)).value_or(0);
    if (voted >= epoch) {
        return false;
    }
    o[std::string(redis_member_option::last_vote_epoch)] = std::to_string(epoch);
    return true;
}

/// One line of `CLUSTER NODES`.
struct redis_cluster_nodes_line {
    redis_bus_node_id _id{};
    std::string _ip;
    std::uint16_t _port = 0;
    std::uint16_t _bus_port = 0;
    std::string _hostname;
    std::vector<std::string> _flags;
    std::string _primary;  ///< "-" for a primary
    std::uint64_t _config_epoch = 0;
    bool _connected = false;
    redis_bus_slot_bitmap _slots{};
    redis_bus_slot_bitmap _importing{};  ///< `[slot-<-id]`: slots this node is importing

    [[nodiscard]] auto has(std::string_view f) const -> bool {
        return std::ranges::find(_flags, f) != _flags.end();
    }
};

/// Every line of a `CLUSTER NODES` reply; the reason when one is
/// unreadable. Slot ranges are read, and so are the slots a node is
/// importing (`[slot-<-id]`, which only its own line shows); migrating
/// entries (`[slot->-id]`) are skipped.
[[nodiscard]] inline auto redis_parse_cluster_nodes(std::string_view text)
    -> redis_bus_result<std::vector<redis_cluster_nodes_line>, std::string> {
    using namespace redis_member_detail;
    std::vector<redis_cluster_nodes_line> out;
    for (auto line : split(text, '\n')) {
        if (line.ends_with('\r')) {
            line.remove_suffix(1);
        }
        if (line.empty()) {
            continue;
        }
        const auto f = split(line, ' ');
        if (f.size() < 8 || f[0].size() != 40) {
            return "unreadable CLUSTER NODES line: " + std::string(line);
        }
        redis_cluster_nodes_line n;
        n._id = redis_bus_id(f[0]);
        auto a = address(f[1]);
        const auto epoch = number<std::uint64_t>(f[6]);
        if (!redis_bus_id_valid(n._id) || !a || !epoch) {
            return "unreadable CLUSTER NODES line: " + std::string(line);
        }
        std::tie(n._ip, n._port, n._bus_port) = std::move(*a);
        if (const auto comma = f[1].find(','); comma != std::string_view::npos) {
            n._hostname = std::string(f[1].substr(comma + 1));
        }
        for (const auto flag : split(f[2], ',')) {
            n._flags.emplace_back(flag);
        }
        n._primary = std::string(f[3]);
        n._config_epoch = *epoch;
        n._connected = f[7] == "connected";
        for (std::size_t i = 8; i < f.size(); ++i) {
            if (f[i].starts_with('[')) {
                if (const auto arrow = f[i].find("-<-"); arrow != std::string_view::npos) {
                    if (const auto slot = number<std::uint16_t>(f[i].substr(1, arrow - 1));
                        slot && *slot < redis_bus_slots) {
                        redis_bus_set_slot(n._importing, *slot, true);
                    }
                }
                continue;
            }
            auto slots = redis_member_slots_parse(f[i]);
            if (!slots) {
                return "unreadable CLUSTER NODES slots: " + std::string(f[i]);
            }
            for (std::size_t b = 0; b < n._slots.size(); ++b) {
                n._slots[b] = static_cast<std::uint8_t>(n._slots[b] | (*slots)[b]);
            }
        }
        out.push_back(std::move(n));
    }
    return out;
}

/// What a gateway taking a member over in the middle of an export does
/// with the slots still to export that the member's record says it owns.
struct redis_member_takeover_plan {
    /// Slots the target already owns: the previous holder finished them
    /// (`CLUSTER SETSLOT NODE`) after its last record write. The member
    /// gives them up before it serves anyone.
    std::vector<std::uint16_t> _release;
    /// Slots routed as migrating (a key missing here is `-ASK`ed to the
    /// target, never created here) until the export carries on.
    std::vector<std::uint16_t> _ask;
};

/// The plan for `pending` (the slots left to export), `owned` (the slots
/// the restored member owns), `step` (slots per export step) and the
/// target's own `CLUSTER NODES` line, if it could be read.
///
/// The record is written a few times a lease, so it can be behind the
/// previous holder by several finished steps. A slot the target owns is
/// released. One it is importing, and the first `step` the export resumes
/// with, are routed as migrating: some of their keys may already be on
/// the target. Without the target's line nothing says how far the
/// previous holder got, so every slot left is routed as migrating: a new
/// key there is sent to the target (which may answer `-MOVED` back until
/// the export reaches it) rather than written here, where it could stay
/// behind in a slot Redis owns.
[[nodiscard]] inline auto redis_member_takeover_plan_of(
    const redis_bus_slot_bitmap& pending, const redis_bus_slot_bitmap& owned, std::uint64_t step,
    const std::optional<redis_cluster_nodes_line>& target) -> redis_member_takeover_plan {
    redis_member_takeover_plan plan;
    std::uint64_t left = 0;  // slots left to export, in order
    for (std::uint16_t slot = 0; slot < redis_bus_slots; ++slot) {
        if (!redis_bus_slot_owned(pending, slot) || !redis_bus_slot_owned(owned, slot)) {
            continue;
        }
        if (target && redis_bus_slot_owned(target->_slots, slot)) {
            plan._release.push_back(slot);
            continue;
        }
        if (!target || redis_bus_slot_owned(target->_importing, slot) || left < step) {
            plan._ask.push_back(slot);
        }
        ++left;
    }
    return plan;
}

class redis_cluster_member_service;

/// A member's slot imports (task 14), shared by its worker, the writer of
/// its record and the import thread. The record holds what is left to
/// import; the writer copies the import options in here at each renewal
/// and takes imported (or refused) slots out of the record.
struct redis_member_import_state {
    redis_cluster_member_service* _svc = nullptr;
    std::atomic<bool> _stop{false};
    std::atomic<bool> _running{false};
    std::mutex _mutex;
    std::map<std::string, std::string> _options;  ///< the record's import options
    redis_bus_slot_bitmap _refused{};             ///< slots that cannot be imported
    std::string _error;                           ///< the last error, for the record
    bool _error_retried = false;                  ///< `_error` is a step being retried
    redis_bus_slot_bitmap _export_refused{};      ///< slots that cannot be exported
    std::string _export_error;
};

/// At each renewal: take what the member now owns, and what the import
/// thread refused, out of the slots left to import; record its last error;
/// and give the import thread the record's import options. A refused slot
/// is forgotten once it is out of the record, so a later `IMPORT` (or
/// `EXPORT`) of it, after the operator fixed the cause, is tried again
/// rather than dropped at the next renewal.
inline void record_imports(std::map<std::string, std::string>& options,
                           const redis_member_snapshot& snap, redis_member_import_state& st) {
    std::lock_guard lock(st._mutex);
    const auto key = std::string(redis_member_option::import_slots);
    if (auto it = options.find(key); it != options.end()) {
        if (auto pending = redis_member_slots_parse(it->second)) {
            for (std::size_t b = 0; b < pending->size(); ++b) {
                (*pending)[b] =
                    static_cast<std::uint8_t>((*pending)[b] & ~snap._slots[b] & ~st._refused[b]);
            }
            auto left = redis_member_slots_text(*pending);
            if (left.empty()) {
                options.erase(it);
            } else {
                it->second = std::move(left);
            }
        } else {
            options.erase(it);
        }
    }
    st._refused = {};
    if (!st._error.empty()) {
        options[std::string(redis_member_option::import_error)] = st._error;
    } else {
        options.erase(std::string(redis_member_option::import_error));
    }
    // An export is done when the member no longer owns the slot.
    const auto out = std::string(redis_member_option::export_slots);
    if (auto it = options.find(out); it != options.end()) {
        if (auto pending = redis_member_slots_parse(it->second)) {
            for (std::size_t b = 0; b < pending->size(); ++b) {
                (*pending)[b] = static_cast<std::uint8_t>((*pending)[b] & snap._slots[b] &
                                                          ~st._export_refused[b]);
            }
            auto left = redis_member_slots_text(*pending);
            if (left.empty()) {
                options.erase(it);
            } else {
                it->second = std::move(left);
            }
        } else {
            options.erase(it);
        }
    }
    st._export_refused = {};
    if (!st._export_error.empty()) {
        options[std::string(redis_member_option::export_error)] = st._export_error;
    }
    st._options.clear();
    for (const auto& [k, v] : options) {
        if (k.starts_with("import") || k.starts_with("export")) {
            st._options[k] = v;
        }
    }
}

}  // namespace kythira
