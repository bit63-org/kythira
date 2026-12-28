// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file s3_host_link.hpp
/// @brief S3's half of metal's host link: blob nodes on metal hosts
///        (.kiro/specs/s3-compatible-storage/ task 24, Requirements
///        19.1-19.5; metal-host-lifecycle Requirements 8.1-8.5, 10.1-10.7
///        and 12.3, design "Drains ask the owning service").
///
/// Metal never moves data. It hands an `s3_storage` host (or a storage
/// `vm_host` whose layout runs an S3 service VM) to S3, tells S3 when the
/// host's state or failure domains change, and on a drain asks and polls
/// until S3 says the host holds nothing S3 needs. This is that conversation
/// in S3's own types, over the catalog's placement map, so that it is tested
/// here; the composition root that serves metal's wire
/// (`POST /kythira-metal/v1/host`) translates metal's `host_service` calls
/// one for one (module boundary rules: no module includes another).
///
/// It runs on the metadata leader, which proposes to the catalog. Every
/// call is idempotent and cheap, since metal repeats them on every pass of
/// its registry leader and a new leader starts over. A call answers
/// `pending` until the catalog shows what it asked for, so a metadata
/// leader change loses nothing: metal asks again.
///
///   join      take the host on: `done` once a blob node has reported the
///             host's id (it enrolled with metal and answers on its
///             internal listener, `blob_reports`; 8.5 for a service VM),
///             `pending` before. The node joins the pool only at a refresh
///             that says `in_service` (19.4).
///   refresh   `in_service` adds the node to the pool (a new map: the move
///             gives it its share of chunks), sets its group and domain
///             from metal's rack and power domain (19.2), or lifts its
///             cordon (a new map too, so that what was written elsewhere
///             meanwhile is read through the old map until the move puts
///             it back). Every state from `cordoned` to `failed`, and a
///             host before service whose node is already in the pool,
///             cordons it in place at once, during a move too: no new
///             chunks (19.4). `lost` and `retired` take it out of the pool
///             (a new map: its chunks are copied from the other copies), or
///             leave it cordoned when the pool would be too small without
///             it. A change that needs a new map waits (`pending`) while
///             another move is under way.
///   drain     empty the host (10.1, 10.5): a new map without the node;
///             `pending` while the move runs, `done` once it has ended and
///             the node is in neither map. `refused` when the pool would
///             have fewer nodes than copies. A forced drain is never
///             refused: it takes the node out when it can, answers `done`
///             at once and lists in `degraded` the chunks it may leave
///             short of copies.
///   absence   may the host be away for one reboot with its chunks kept
///             (metal Requirement 12.3)? `done` when every chunk keeps a
///             copy elsewhere (two or more copies) and the other accepting
///             nodes can still take a write quorum; `pending` while a move
///             is under way; `refused` otherwise.
///
/// The node a host runs is found in the pool by its `host_id`, else by
/// `blob_reports`. A host runs at most one blob node (19.3,
/// `validate`), whichever placement it has, so a node moved between bare
/// metal and a service VM keeps its id and the move is a host change
/// followed by the background move (19.5).
///
/// Co-located placement has no blob pool: the S3 nodes on a host are
/// metadata members, which move by the `evacuate` admin call
/// (`s3_migration.hpp`). A drain of a host holding one is refused with
/// that advice; the other calls have nothing to do.

#include <kythira/s3/s3_index_state_machine.hpp>
#include <kythira/s3/s3_metadata.hpp>
#include <kythira/s3/s3_placement.hpp>
#include <kythira/s3/s3_roles.hpp>

#include <boost/json.hpp>

#include <algorithm>
#include <chrono>
#include <concepts>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::s3 {

/// What S3 needs of metal's host states.
enum class host_state : std::uint8_t {
    before_service = 1,  ///< registered .. ready: not handed to placement yet
    in_service,
    cordoned,  ///< cordoned, draining, drained, wiping, failed
    lost,      ///< metal's `lost`: the host will not return as it was
    retired,   ///< gone for S3 (retired, or a layout or role change took it)
};

/// What metal says of a host.
struct host_facts {
    std::uint64_t host_id = 0;
    host_state state = host_state::before_service;
    /// Its failure domains; empty where not named.
    std::string rack;
    std::string power_domain;

    friend auto operator==(const host_facts&, const host_facts&) -> bool = default;
};

enum class link_status : std::uint8_t {
    done = 1,
    pending,
    refused,
};

[[nodiscard]] constexpr auto to_string(link_status s) noexcept -> std::string_view {
    switch (s) {
        case link_status::done:
            return "done";
        case link_status::pending:
            return "pending";
        case link_status::refused:
            return "refused";
    }
    return "unknown";
}

struct link_answer {
    link_status status = link_status::pending;
    std::string detail;
    /// A forced drain's casualties.
    std::vector<std::string> degraded;

    friend auto operator==(const link_answer&, const link_answer&) -> bool = default;
};

/// A blob node's group on a metal host: its rack, or the host itself when
/// metal names no rack (two nodes then never share a group).
[[nodiscard]] inline auto host_group(const host_facts& h) -> std::string {
    return h.rack.empty() ? "host-" + std::to_string(h.host_id) : h.rack;
}

/// What the metadata layer must offer the link: the catalog's map, and
/// proposals.
template<typename M>
concept host_link_metadata = placement_access<M> && requires(M& m, const index_command& c) {
    { m.propose(c) } -> std::same_as<index_result>;
};

template<typename M>
requires host_link_metadata<M>
class host_link {
public:
    /// The id of the blob node that reported `host_id` on its internal
    /// listener (it enrolled and serves), or none yet.
    using blob_reports = std::function<std::optional<std::string>(std::uint64_t host_id)>;

    host_link(M& meta, blob_reports reports, std::function<std::uint64_t()> clock = {})
        : _meta(meta), _reports(std::move(reports)), _clock(std::move(clock)) {}

    [[nodiscard]] auto join(const host_facts& host) -> link_answer {
        const auto st = _meta.placement();
        if (node_on_host(st.current, host.host_id) != nullptr || reported(host.host_id)) {
            return done();
        }
        return pending("waiting for the blob node on host " + std::to_string(host.host_id) +
                       " to enroll and report its host");
    }

    [[nodiscard]] auto refresh(const host_facts& host) -> link_answer {
        auto st = _meta.placement();
        if (st.current.rule != placement_rule::rendezvous) {
            return done("co-located placement: no blob pool");
        }
        const auto* node = node_on_host(st.current, host.host_id);
        switch (host.state) {
            case host_state::in_service:
                return in_service(st, host, node);
            case host_state::before_service:
            case host_state::cordoned:
                return node == nullptr ? done() : cordon(st, *node);
            case host_state::lost:
            case host_state::retired:
                return gone(st, host);
        }
        return done();
    }

    [[nodiscard]] auto drain(const host_facts& host, bool force) -> link_answer {
        auto st = _meta.placement();
        if (st.current.rule != placement_rule::rendezvous) {
            const auto id = _reports ? _reports(host.host_id) : std::nullopt;
            const auto members = replicas();
            if (id && std::ranges::find(members, *id) != members.end()) {
                return {link_status::refused,
                        "co-located placement: node " + *id +
                            " is a metadata member; move it with POST evacuate first",
                        {}};
            }
            return done("co-located placement: no blob pool");
        }
        const auto* node = node_on_host(st.current, host.host_id);
        const auto* old = st.previous ? node_on_host(*st.previous, host.host_id) : nullptr;
        if (node == nullptr && old == nullptr) {
            return done();
        }
        const std::string id = node != nullptr ? node->id : old->id;
        if (node == nullptr) {
            // Out of the pool; the move off it is still running.
            if (force) {
                return {link_status::done,
                        "forced; the move off blob node " + id + " is still running",
                        {"chunks of blob node " + id + " not yet copied to their new nodes"}};
            }
            return pending("moving the chunks of blob node " + id + " to the other nodes");
        }
        auto without = st.current;
        std::erase_if(without.nodes, [&](const blob_node& n) { return n.id == id; });
        if (without.nodes.size() < without.copies) {
            const auto why = "the pool would keep " + std::to_string(without.nodes.size()) +
                             " nodes for " + std::to_string(without.copies) + " copies";
            if (!force) {
                return {link_status::refused, "no target: " + why, {}};
            }
            (void)cordon(st, *node);
            return {link_status::done,
                    "forced; blob node " + id + " stays in the pool, cordoned: " + why,
                    {"every chunk with a copy on blob node " + id + " (" + why + ")"}};
        }
        if (st.moving()) {
            if (force) {
                (void)cordon(st, *node);
                return {link_status::done,
                        "forced during another move; blob node " + id + " is cordoned",
                        {"every chunk with a copy on blob node " + id}};
            }
            return pending("waiting for the placement move under way to end");
        }
        const auto r = set_map(st, std::move(without));
        if (!r.ok()) {
            return pending("taking blob node " + id + " out of the pool: " + r.message);
        }
        if (force) {
            return {link_status::done,
                    "forced; blob node " + id + " is out of the pool, its chunks still moving",
                    {"chunks of blob node " + id + " not yet copied to their new nodes"}};
        }
        return pending("moving the chunks of blob node " + id + " to the other nodes");
    }

    [[nodiscard]] auto absence(const host_facts& host) const -> link_answer {
        const auto st = _meta.placement();
        if (st.current.rule != placement_rule::rendezvous) {
            return done("co-located placement: no blob pool");
        }
        const auto* node = node_on_host(st.current, host.host_id);
        const auto* old = st.previous ? node_on_host(*st.previous, host.host_id) : nullptr;
        if (node == nullptr && old == nullptr) {
            return done();
        }
        if (st.moving()) {
            return pending("a placement move is under way");
        }
        if (st.current.copies < 2) {
            return {link_status::refused,
                    "one copy per chunk: blob node " + node->id +
                        "'s chunks would be unreadable while it is away",
                    {}};
        }
        const auto others = std::ranges::count_if(
            st.current.nodes, [&](const blob_node& n) { return !n.cordoned && n.id != node->id; });
        if (static_cast<std::size_t>(others) < st.current.write_quorum) {
            return {link_status::refused,
                    std::to_string(others) + " other accepting nodes for a write quorum of " +
                        std::to_string(st.current.write_quorum) + ": writes would stop",
                    {}};
        }
        return done();
    }

    /// The metadata replicas, for the co-located drain check; none by
    /// default.
    void set_replicas(std::function<std::vector<std::string>()> replicas) {
        _replicas = std::move(replicas);
    }

private:
    [[nodiscard]] static auto done(std::string detail = {}) -> link_answer {
        return {link_status::done, std::move(detail), {}};
    }
    [[nodiscard]] static auto pending(std::string detail) -> link_answer {
        return {link_status::pending, std::move(detail), {}};
    }

    [[nodiscard]] auto reported(std::uint64_t host) const -> bool {
        return _reports && _reports(host).has_value();
    }

    [[nodiscard]] auto replicas() const -> std::vector<std::string> {
        return _replicas ? _replicas() : std::vector<std::string>{};
    }

    [[nodiscard]] auto now() const -> std::uint64_t {
        if (_clock) {
            return _clock();
        }
        return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                              std::chrono::system_clock::now().time_since_epoch())
                                              .count());
    }

    auto set_map(const placement_state& st, placement_map next) -> index_result {
        index_command c;
        c.op = index_command::kind::set_placement;
        c.document = codec::encode_placement_map(next);
        c.change_seq = st.current.epoch;
        c.now_ms = now();
        return _meta.propose(c);
    }

    auto cordon(const placement_state& st, const blob_node& node) -> link_answer {
        const bool everywhere =
            node.cordoned && (!st.previous || [&] {
                const auto it = std::ranges::find(st.previous->nodes, node.id, &blob_node::id);
                return it == st.previous->nodes.end() || it->cordoned;
            }());
        if (everywhere) {
            return done();
        }
        index_command c;
        c.op = index_command::kind::cordon_blob_node;
        c.key = node.id;
        c.change_seq = st.current.epoch;
        c.now_ms = now();
        const auto r = _meta.propose(c);
        if (!r.ok()) {
            return pending("cordoning blob node " + node.id + ": " + r.message);
        }
        return done();
    }

    auto in_service(const placement_state& st, const host_facts& host, const blob_node* node)
        -> link_answer {
        const auto group = host_group(host);
        blob_node want;
        if (node != nullptr) {
            want = *node;
        } else {
            const auto id = _reports ? _reports(host.host_id) : std::nullopt;
            if (!id) {
                return pending("waiting for the blob node on host " + std::to_string(host.host_id) +
                               " to report");
            }
            if (std::ranges::find(st.current.nodes, *id, &blob_node::id) !=
                st.current.nodes.end()) {
                // The operator listed it without a host: it is now this one.
                want = *std::ranges::find(st.current.nodes, *id, &blob_node::id);
            } else {
                want.id = *id;
            }
        }
        want.host_id = host.host_id;
        want.group = group;
        want.domain = host.power_domain;
        want.cordoned = false;
        if (node != nullptr && *node == want) {
            return done();
        }
        if (st.moving()) {
            return pending("waiting for the placement move under way to end");
        }
        auto next = st.current;
        const auto it = std::ranges::find(next.nodes, want.id, &blob_node::id);
        if (it != next.nodes.end()) {
            *it = want;
        } else {
            next.nodes.push_back(want);
        }
        const auto r = set_map(st, std::move(next));
        if (!r.ok()) {
            return pending("putting blob node " + want.id + " in service: " + r.message);
        }
        return done();
    }

    auto gone(const placement_state& st, const host_facts& host) -> link_answer {
        const auto* node = node_on_host(st.current, host.host_id);
        if (node == nullptr) {
            return done();
        }
        auto without = st.current;
        std::erase_if(without.nodes, [&](const blob_node& n) { return n.id == node->id; });
        if (without.nodes.size() < without.copies || st.moving()) {
            // Cordoned now; out of the pool once a move can start (metal
            // sends the host again until this answers done) or never, when
            // the pool is too small without it.
            auto a = cordon(st, *node);
            if (a.status != link_status::done || without.nodes.size() < without.copies) {
                if (a.status == link_status::done) {
                    a.detail = "blob node " + node->id +
                               " stays in the pool, cordoned: the pool would be too small";
                }
                return a;
            }
            return pending("waiting for the placement move under way to end");
        }
        const auto r = set_map(st, std::move(without));
        if (!r.ok()) {
            return pending("taking blob node " + node->id + " out of the pool: " + r.message);
        }
        return done();
    }

    M& _meta;
    blob_reports _reports;
    std::function<std::uint64_t()> _clock;
    std::function<std::vector<std::string>()> _replicas;
};

// ---- what a blob node reports ----------------------------------------------------

/// `GET` on a blob node's internal listener: the metal host it runs on.
inline constexpr std::string_view blob_host_path = "/_kythira/s3/blob/v1/host";
static_assert(blob_host_path.starts_with(blob_route_prefix));

struct blob_report {
    std::string node;
    std::uint64_t host_id = 0;

    friend auto operator==(const blob_report&, const blob_report&) -> bool = default;
};

[[nodiscard]] inline auto encode_blob_report(const blob_report& r) -> std::string {
    return boost::json::serialize(boost::json::object{{"node", r.node}, {"host_id", r.host_id}});
}

/// The report in `body`, or nothing: exactly `node` (a non-empty string)
/// and `host_id` (an unsigned integer), nothing else.
[[nodiscard]] inline auto decode_blob_report(std::string_view body) -> std::optional<blob_report> {
    boost::system::error_code ec;
    const auto v = boost::json::parse(body, ec);
    if (ec || !v.is_object()) {
        return std::nullopt;
    }
    const auto& o = v.as_object();
    if (o.size() != 2) {
        return std::nullopt;
    }
    const auto* node = o.if_contains("node");
    const auto* host = o.if_contains("host_id");
    if (node == nullptr || host == nullptr || !node->is_string() || node->as_string().empty()) {
        return std::nullopt;
    }
    blob_report r;
    r.node = std::string(node->as_string());
    if (host->is_uint64()) {
        r.host_id = host->as_uint64();
    } else if (host->is_int64() && host->as_int64() >= 0) {
        r.host_id = static_cast<std::uint64_t>(host->as_int64());
    } else {
        return std::nullopt;
    }
    return r;
}

/// The metadata node's `blob_reports` over the blob nodes it knows: asks
/// each one's `GET host` and keeps which node runs on which host for
/// `retry_ms`, then asks them all again, so a node that stops answering
/// (its host wiped for a move) stops counting as reported. Metal asks
/// about every host on each pass, so the answers are shared. Thread-safe.
class blob_report_cache {
public:
    /// One `GET blob_host_path` to the node's listener: the status and
    /// body, or nothing when the exchange failed.
    using fetch_fn = std::function<std::optional<std::pair<unsigned, std::string>>(
        const std::string& node, const std::string& url)>;

    blob_report_cache(std::vector<std::pair<std::string, std::string>> endpoints, fetch_fn fetch,
                      std::uint64_t retry_ms = 5000, std::function<std::uint64_t()> clock = {})
        : _endpoints(std::move(endpoints)),
          _fetch(std::move(fetch)),
          _retry_ms(retry_ms),
          _clock(std::move(clock)) {}

    /// The node on `host_id`, or none.
    [[nodiscard]] auto operator()(std::uint64_t host_id) -> std::optional<std::string> {
        const std::scoped_lock lock(_mutex);
        const auto t = now();
        if (!_asked || t >= _asked_ms + _retry_ms) {
            _asked = true;
            _asked_ms = t;
            _hosts.clear();
            for (const auto& [node, url] : _endpoints) {
                const auto res = _fetch(node, url);
                if (!res || res->first != 200) {
                    continue;
                }
                const auto r = decode_blob_report(res->second);
                // A node must report itself: a listener that answers with
                // another node's id is a configuration error, not that node.
                if (r && r->node == node && r->host_id != 0) {
                    _hosts.insert_or_assign(r->host_id, node);
                }
            }
        }
        const auto it = _hosts.find(host_id);
        return it == _hosts.end() ? std::nullopt : std::optional{it->second};
    }

private:
    [[nodiscard]] auto now() const -> std::uint64_t {
        if (_clock) {
            return _clock();
        }
        return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                              std::chrono::steady_clock::now().time_since_epoch())
                                              .count());
    }

    std::vector<std::pair<std::string, std::string>> _endpoints;
    fetch_fn _fetch;
    std::uint64_t _retry_ms;
    std::function<std::uint64_t()> _clock;
    std::mutex _mutex;
    std::map<std::uint64_t, std::string> _hosts;
    bool _asked = false;
    std::uint64_t _asked_ms = 0;
};

}  // namespace kythira::s3
