// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file s3_placement.hpp
/// @brief Where a chunk's copies live (.kiro/specs/s3-compatible-storage/
///        tasks 5 and 18, design "Placement"; Requirements 15.1-15.5).
///
/// Both placements are one `placement_map` with an epoch, as the design
/// asks, so a migration between them is a change of map:
///
/// - **Co-located** (`placement_rule::co_located`, the default). A chunk's
///   copies are the nodes holding the metadata replicas of the group that
///   owns the object, so the copy count is the replica count (15.1). The map
///   names no nodes; the caller passes the owning group's replicas. The
///   write quorum is a majority of them, which for three replicas is the
///   blob pool's default of two.
/// - **Rendezvous** (`placement_rule::rendezvous`). A chunk's copies are
///   chosen from the map's blob nodes by weighted rendezvous hashing of its
///   SHA-256, one per placement group before any group holds two, with the
///   map's copy count and write quorum (15.2). Every node computes the same
///   answer from the map alone, and adding or removing a node moves only the
///   chunks whose top choices change.
///
/// **In the catalog (15.3).** The index keeps a `placement_state` under
/// `\0meta/s3/placement`: the current map with its epoch, and while a move
/// is under way the map it replaced. A new map is proposed against the
/// current epoch (`index_command::kind::set_placement`) and becomes epoch
/// + 1; the move ends with `finish_placement_move`, which drops the old map
/// once `s3_placement_mover.hpp` has copied every chunk to its new nodes.
/// Writes go to the current map only; reads try the current map's nodes,
/// then the old map's (`read_nodes`), so no object is unreadable while its
/// chunks move (15.4). The catalog holds the nodes' ids, groups and weights;
/// how to reach a node is each process's configuration.
///
/// **Metal hosts (Requirement 19, task 24).** A blob node on a metal host
/// (bare metal `s3_storage`, or an S3 service VM on a storage `vm_host`)
/// carries the host's id, and at most one node may name a host (19.3);
/// its group is the host's rack and its `domain` the rack's power domain,
/// both from metal's records (19.2), so copies spread across power domains
/// first, then racks. A `cordoned` node takes no new chunks: writes and the
/// sweeper's repairs go to the next nodes in the chunk's ranking instead,
/// while the copies it holds stay where they are and are still read
/// (`chunk_placement::keep`), never written or released. A cordon that
/// would leave fewer accepting nodes than the write quorum is not honoured
/// for writes, so a cordon never stops writes. `s3_host_link.hpp` keeps
/// these fields in step with metal.
///
/// Erasure coding (15.5) would be a third rule whose copies are shards; the
/// callers see only "these nodes, this quorum".

#include <kythira/s3/s3_index_records.hpp>

#include <raft/chunk_store.hpp>

#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <set>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace kythira::s3 {

enum class placement_rule : std::uint8_t {
    co_located = 1,
    rendezvous = 2,
};

/// A node that stores chunks under the rendezvous rule.
struct blob_node {
    std::string id;
    /// Failure domain (rack, zone). Copies spread across groups first.
    std::string group;
    /// Relative capacity; a node of weight 2 gets about twice the chunks.
    std::uint32_t weight = 1;
    /// The metal host it runs on, 0 when not on a metal host (19.2).
    std::uint64_t host_id = 0;
    /// The wider failure domain (metal's power domain); empty when none.
    /// Copies spread across domains before groups.
    std::string domain;
    /// Takes no new chunks; keeps and serves what it holds (19.4).
    bool cordoned = false;

    /// Whether this node needs the second map format.
    [[nodiscard]] auto on_metal() const noexcept -> bool {
        return host_id != 0 || !domain.empty() || cordoned;
    }

    friend auto operator==(const blob_node&, const blob_node&) -> bool = default;
};

struct placement_map {
    placement_rule rule = placement_rule::co_located;
    std::uint64_t epoch = 0;
    /// Rendezvous only.
    std::vector<blob_node> nodes;
    std::uint32_t copies = 3;
    std::uint32_t write_quorum = 2;

    friend auto operator==(const placement_map&, const placement_map&) -> bool = default;
};

/// The nodes to hold a chunk, most preferred first, and how many durable
/// copies a write needs before its manifest may be committed.
struct chunk_placement {
    std::vector<std::string> nodes;
    std::size_t write_quorum = 0;
    /// Cordoned nodes among `nodes` (reads only): their copies are read
    /// and kept, but nothing is written to them, a missing copy is not
    /// repaired there, and the sweeper does not release them.
    std::vector<std::string> keep;

    [[nodiscard]] auto keeps(std::string_view node) const -> bool {
        return std::ranges::find(keep, node) != keep.end();
    }
};

namespace detail {

/// A uniform value in (0, 1) from SHA-256(chunk || node): the node's
/// rendezvous draw for this chunk.
[[nodiscard]] inline auto rendezvous_draw(const chunk_sha& sha, std::string_view node) -> double {
    std::array<unsigned char, EVP_MAX_MD_SIZE> md{};
    unsigned int len = 0;
    auto* ctx = ::EVP_MD_CTX_new();
    if (ctx == nullptr) {
        throw std::runtime_error("s3 placement: EVP_MD_CTX_new failed");
    }
    const bool ok = ::EVP_DigestInit_ex(ctx, ::EVP_sha256(), nullptr) == 1 &&
                    ::EVP_DigestUpdate(ctx, sha.data(), sha.size()) == 1 &&
                    ::EVP_DigestUpdate(ctx, node.data(), node.size()) == 1 &&
                    ::EVP_DigestFinal_ex(ctx, md.data(), &len) == 1;
    ::EVP_MD_CTX_free(ctx);
    if (!ok) {
        throw std::runtime_error("s3 placement: SHA-256 failed");
    }
    std::uint64_t v = 0;
    for (std::size_t i = 0; i < 8; ++i) {
        v = (v << 8U) | md.at(i);
    }
    // 53 bits fill a double's mantissa; +0.5 keeps it off both 0 and 1.
    return (static_cast<double>(v >> 11U) + 0.5) / 9007199254740992.0;
}

}  // namespace detail

/// Check a map before it is used or stored.
inline void validate(const placement_map& map) {
    if (map.rule == placement_rule::co_located) {
        return;
    }
    if (map.rule != placement_rule::rendezvous) {
        throw std::invalid_argument("s3 placement: unknown rule");
    }
    if (map.copies == 0 || map.write_quorum == 0 || map.write_quorum > map.copies) {
        throw std::invalid_argument("s3 placement: need 1 <= write quorum <= copies");
    }
    std::set<std::string> ids;
    std::set<std::uint64_t> hosts;
    for (const auto& n : map.nodes) {
        if (n.id.empty() || n.weight == 0 || !ids.insert(n.id).second) {
            throw std::invalid_argument("s3 placement: blob nodes need distinct ids and weights");
        }
        if (n.host_id != 0 && !hosts.insert(n.host_id).second) {
            throw std::invalid_argument("s3 placement: a host runs at most one blob node (host " +
                                        std::to_string(n.host_id) + ")");
        }
    }
    if (map.nodes.size() < map.copies) {
        throw std::invalid_argument("s3 placement: fewer blob nodes than copies");
    }
}

/// A blob pool written as `id@group[:weight],...` (`KYTHIRA_S3_BLOB_POOL`
/// and the `placement` admin call), or why it is not one.
[[nodiscard]] inline auto parse_blob_pool(std::string_view text, std::string& why)
    -> std::optional<std::vector<blob_node>> {
    std::vector<blob_node> out;
    while (!text.empty()) {
        const auto comma = text.find(',');
        auto item = text.substr(0, comma);
        text = comma == std::string_view::npos ? std::string_view{} : text.substr(comma + 1);
        while (!item.empty() && item.front() == ' ') {
            item.remove_prefix(1);
        }
        while (!item.empty() && item.back() == ' ') {
            item.remove_suffix(1);
        }
        if (item.empty()) {
            continue;
        }
        const auto at = item.find('@');
        if (at == std::string_view::npos || at == 0) {
            why = "expected id@group[:weight], got '" + std::string(item) + "'";
            return std::nullopt;
        }
        blob_node n;
        n.id = std::string(item.substr(0, at));
        auto rest = item.substr(at + 1);
        const auto colon = rest.find(':');
        n.group = std::string(rest.substr(0, colon));
        if (n.group.empty()) {
            why = "expected id@group[:weight], got '" + std::string(item) + "'";
            return std::nullopt;
        }
        if (colon != std::string_view::npos) {
            const auto w = rest.substr(colon + 1);
            std::uint32_t value = 0;
            const auto [p, ec] = std::from_chars(w.data(), w.data() + w.size(), value);
            if (w.empty() || ec != std::errc{} || p != w.data() + w.size() || value == 0 ||
                value > 1000) {
                why = "weight in '" + std::string(item) + "' must be 1 to 1000";
                return std::nullopt;
            }
            n.weight = value;
        }
        out.push_back(std::move(n));
    }
    return out;
}

namespace detail {

using ranked_nodes = std::vector<std::pair<double, const blob_node*>>;

/// The map's nodes by their rendezvous score for `sha`, best first.
[[nodiscard]] inline auto rank(const placement_map& map, const chunk_sha& sha) -> ranked_nodes {
    // Weighted rendezvous: the score -w / ln(u) gives each node a share of
    // first choices proportional to its weight.
    ranked_nodes ranked;
    ranked.reserve(map.nodes.size());
    for (const auto& n : map.nodes) {
        const double u = rendezvous_draw(sha, n.id);
        ranked.emplace_back(-static_cast<double>(n.weight) / std::log(u), &n);
    }
    std::ranges::sort(ranked, [](const auto& a, const auto& b) {
        return a.first != b.first ? a.first > b.first : a.second->id < b.second->id;
    });
    return ranked;
}

/// `copies` of `ranked` that `usable` allows, spread: first the best node
/// whose group and domain no chosen node has (a node without a domain
/// fits any), then whose group none has, then the rest, best first.
template<typename Usable>
[[nodiscard]] auto choose(const ranked_nodes& ranked, std::uint32_t copies, Usable usable)
    -> std::vector<std::string> {
    std::vector<std::string> out;
    std::set<std::string> groups;
    std::set<std::string> domains;
    std::vector<bool> taken(ranked.size(), false);
    const auto take = [&](std::size_t i) {
        const auto& n = *ranked[i].second;
        out.push_back(n.id);
        groups.insert(n.group);
        if (!n.domain.empty()) {
            domains.insert(n.domain);
        }
        taken[i] = true;
    };
    for (int pass = 0; pass < 3; ++pass) {
        for (std::size_t i = 0; i < ranked.size() && out.size() < copies; ++i) {
            const auto& n = *ranked[i].second;
            if (taken[i] || !usable(n)) {
                continue;
            }
            const bool new_group = !groups.contains(n.group);
            const bool new_domain = n.domain.empty() || !domains.contains(n.domain);
            if ((pass == 0 && new_group && new_domain) || (pass == 1 && new_group) || pass == 2) {
                take(i);
            }
        }
    }
    return out;
}

}  // namespace detail

/// Where `sha` goes. `owning_replicas` are the nodes holding the owning
/// group's metadata replicas, leader first if the caller knows it; only the
/// co-located rule reads them.
[[nodiscard]] inline auto place(const placement_map& map, const chunk_sha& sha,
                                std::span<const std::string> owning_replicas) -> chunk_placement {
    if (map.rule == placement_rule::co_located) {
        chunk_placement p;
        p.nodes.assign(owning_replicas.begin(), owning_replicas.end());
        p.write_quorum = p.nodes.size() / 2 + 1;
        if (p.nodes.empty()) {
            throw std::invalid_argument("s3 placement: no replicas to place on");
        }
        return p;
    }
    validate(map);
    const auto ranked = detail::rank(map, sha);
    const auto accepting = static_cast<std::size_t>(
        std::ranges::count_if(map.nodes, [](const blob_node& n) { return !n.cordoned; }));
    // A cordon that would leave too few nodes for a write is not honoured.
    const bool honour = accepting >= map.write_quorum;
    chunk_placement p;
    p.write_quorum = map.write_quorum;
    p.nodes = detail::choose(ranked, map.copies,
                             [&](const blob_node& n) { return !honour || !n.cordoned; });
    if (honour && accepting != map.nodes.size()) {
        // The cordoned nodes that would hold the chunk without the cordon
        // still hold what was written before it: read and kept.
        for (auto& id : detail::choose(ranked, map.copies, [](const blob_node&) { return true; })) {
            if (std::ranges::find(p.nodes, id) == p.nodes.end()) {
                p.keep.push_back(std::move(id));
            }
        }
    }
    return p;
}

/// The placement the catalog holds (15.3): the current map and, while a
/// move is under way, the map it replaced.
struct placement_state {
    placement_map current;
    std::optional<placement_map> previous;
    /// When the current map was set (the entry's time), so a move is not
    /// finished before writes that began under the old map have ended.
    std::uint64_t set_ms = 0;

    [[nodiscard]] auto moving() const noexcept -> bool { return previous.has_value(); }

    friend auto operator==(const placement_state&, const placement_state&) -> bool = default;
};

/// True when `a` and `b` place chunks alike (everything but the epoch).
[[nodiscard]] inline auto same_layout(const placement_map& a, const placement_map& b) -> bool {
    return a.rule == b.rule &&
           (a.rule == placement_rule::co_located ||
            (a.nodes == b.nodes && a.copies == b.copies && a.write_quorum == b.write_quorum));
}

/// Where a read looks for `sha`: the current map's nodes, its cordoned
/// nodes that hold the chunk's older copies, then the old map's that are
/// not among them, so a chunk is found wherever a move or a cordon has left
/// it. `keep` names the cordoned ones, which a read never repairs.
[[nodiscard]] inline auto read_nodes(const placement_state& st, const chunk_sha& sha,
                                     std::span<const std::string> owning_replicas)
    -> chunk_placement {
    auto p = place(st.current, sha, owning_replicas);
    std::vector<std::string> targets = p.nodes;
    const auto add = [&](std::vector<std::string> nodes, bool keep) {
        for (auto& n : nodes) {
            if (std::ranges::find(p.nodes, n) != p.nodes.end()) {
                continue;
            }
            if (keep) {
                p.keep.push_back(n);
            } else {
                targets.push_back(n);
            }
            p.nodes.push_back(std::move(n));
        }
    };
    p.nodes.insert(p.nodes.end(), p.keep.begin(), p.keep.end());
    if (st.previous) {
        auto old = place(*st.previous, sha, owning_replicas);
        add(std::move(old.nodes), false);
        add(std::move(old.keep), true);
    }
    // A node that is a target of either map is written by the move; only
    // one that is cordoned wherever it appears is kept from writes.
    std::erase_if(p.keep, [&](const std::string& n) {
        return std::ranges::find(targets, n) != targets.end();
    });
    return p;
}

/// `map` with `node` cordoned (or not); false when it names no such node.
[[nodiscard]] inline auto set_cordon(placement_map& map, std::string_view node, bool cordoned)
    -> bool {
    for (auto& n : map.nodes) {
        if (n.id == node) {
            n.cordoned = cordoned;
            return true;
        }
    }
    return false;
}

/// The node of `map` on metal host `host_id`, or null.
[[nodiscard]] inline auto node_on_host(const placement_map& map, std::uint64_t host_id)
    -> const blob_node* {
    if (host_id == 0) {
        return nullptr;
    }
    const auto it = std::ranges::find(map.nodes, host_id, &blob_node::host_id);
    return it == map.nodes.end() ? nullptr : &*it;
}

namespace codec {

/// Format 1 is a map whose nodes carry no metal fields; format 2 (task 24)
/// adds each node's host, domain and cordon. A map without them is still
/// written as format 1, so a cluster that does not use metal hosts writes
/// what every earlier version reads.
inline constexpr std::uint8_t placement_format = 1;
inline constexpr std::uint8_t placement_format_metal = 2;

[[nodiscard]] inline auto needs_metal_format(const placement_map& m) -> bool {
    return std::ranges::any_of(m.nodes, &blob_node::on_metal);
}

[[nodiscard]] inline auto needs_metal_format(const placement_state& st) -> bool {
    return needs_metal_format(st.current) || (st.previous && needs_metal_format(*st.previous));
}

inline void write_placement_map(detail::writer& w, const placement_map& m, std::uint8_t format) {
    w.u8(static_cast<std::uint8_t>(m.rule)).u64(m.epoch).u32(m.copies).u32(m.write_quorum);
    w.u32(static_cast<std::uint32_t>(m.nodes.size()));
    for (const auto& n : m.nodes) {
        w.str(n.id).str(n.group).u32(n.weight);
        if (format >= placement_format_metal) {
            w.u64(n.host_id).str(n.domain).boolean(n.cordoned);
        }
    }
}

[[nodiscard]] inline auto read_format(detail::reader& r, std::string_view what) -> std::uint8_t {
    const auto f = r.u8();
    if (f != placement_format && f != placement_format_metal) {
        throw index_format_error("s3 index: unknown " + std::string(what) + " format " +
                                 std::to_string(f));
    }
    return f;
}

[[nodiscard]] inline auto read_placement_map(detail::reader& r, std::uint8_t format)
    -> placement_map {
    placement_map m;
    const auto rule = r.u8();
    if (rule != static_cast<std::uint8_t>(placement_rule::co_located) &&
        rule != static_cast<std::uint8_t>(placement_rule::rendezvous)) {
        throw index_format_error("s3 index: unknown placement rule");
    }
    m.rule = static_cast<placement_rule>(rule);
    m.epoch = r.u64();
    m.copies = r.u32();
    m.write_quorum = r.u32();
    m.nodes.resize(r.u32());
    for (auto& n : m.nodes) {
        n.id = r.str();
        n.group = r.str();
        n.weight = r.u32();
        if (format >= placement_format_metal) {
            n.host_id = r.u64();
            n.domain = r.str();
            n.cordoned = r.boolean();
        }
    }
    return m;
}

/// A map alone: what `set_placement` carries.
[[nodiscard]] inline auto encode_placement_map(const placement_map& m) -> std::string {
    detail::writer w;
    const auto f = needs_metal_format(m) ? placement_format_metal : placement_format;
    w.u8(f);
    write_placement_map(w, m, f);
    return w.take();
}

[[nodiscard]] inline auto decode_placement_map(std::string_view bytes) -> placement_map {
    detail::reader r(bytes);
    const auto f = read_format(r, "placement map");
    auto m = read_placement_map(r, f);
    r.done("placement map");
    return m;
}

[[nodiscard]] inline auto encode_placement(const placement_state& st) -> std::string {
    detail::writer w;
    const auto f = needs_metal_format(st) ? placement_format_metal : placement_format;
    w.u8(f);
    write_placement_map(w, st.current, f);
    w.boolean(st.previous.has_value());
    if (st.previous) {
        write_placement_map(w, *st.previous, f);
    }
    w.u64(st.set_ms);
    return w.take();
}

[[nodiscard]] inline auto decode_placement(std::string_view bytes) -> placement_state {
    detail::reader r(bytes);
    const auto f = read_format(r, "placement");
    placement_state st;
    st.current = read_placement_map(r, f);
    if (r.boolean()) {
        st.previous = read_placement_map(r, f);
    }
    st.set_ms = r.u64();
    r.done("placement");
    return st;
}

}  // namespace codec

}  // namespace kythira::s3
