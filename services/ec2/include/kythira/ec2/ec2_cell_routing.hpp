// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_cell_routing.hpp
/// @brief The regional front end's routing of cell-scoped calls: by the
///        cells their resource IDs belong to, a describe without IDs fanned
///        out to every cell in parallel and merged, and paging across cells
///        (`.kiro/specs/fleet-cells/` task 2, design "Routing calls to
///        cells", Requirements 2.1-2.3).
///
/// ### What is routed
///
/// `k_cell_routes` lists every operation on instances and volumes, the
/// cell-scoped kinds (ec2_cells.hpp). Everything else (VPC objects, network
/// interfaces, key pairs, account settings, snapshots, images, the region
/// describes) is regional and runs in the front end's own process, as it
/// does today. An operation is routed one of four ways:
///
/// | Way | Operations | Sent to |
/// |---|---|---|
/// | by ID | `TerminateInstances`, `DescribeVolumes VolumeId.N`, ... | each cell holding one of the
/// IDs, with only its own IDs, renumbered from 1 | | fan-out | a describe with no IDs | every cell,
/// in parallel (or page by page with `MaxResults` / `NextToken`) | | tags | `CreateTags`,
/// `DeleteTags` (`ResourceId.N`), `DescribeTags` | instances and volumes to their cells, everything
/// else to the regional layer | | placement | `RunInstances`, `CreateVolume` | the cell the
/// placement hook picks (the cell router, task 5; cell 0 until then) |
///
/// A cell runs the call through its own front end's trusted path
/// (`front_end::handle_routed`): validation, authorization against the
/// resources it holds (with the caller's principal, source address and
/// transport carried over), `DryRun`, then the work. So a split call is
/// authorized resource by resource exactly as one cell would authorize it.
///
/// ### Merging
///
/// Item sets are concatenated in cell order (`reservationSet`,
/// `volumeSet`, `instancesSet`, ...); `<return>true</return>` answers stay
/// one. When any part fails the call answers the first failing cell's
/// error, in cell order. A cell that applied its part of a mixed
/// `TerminateInstances` keeps it applied, which is what a client retrying
/// the call sees anyway: every routed mutation is idempotent per resource.
/// `AttachVolume` with an instance and a volume in different cells is
/// `InvalidVolume.ZoneMismatch`, since an instance's volumes are placed in
/// its cell (Requirement 1.3).
///
/// ### Paging
///
/// Without `MaxResults` or `NextToken` a fan-out asks every cell at once
/// and returns everything. With them it walks the cells in order, one
/// cell per page: the page token names the cell and that cell's own token,
/// sealed with the front end's page-token key for the operation and the
/// account, so a token never crosses either. A page may hold fewer items
/// than `MaxResults` where one cell's listing ends, as EC2 permits; an
/// empty cell is skipped. The token names the cell by number; it is
/// authenticated, not encrypted.
///
/// ### When a cell is down
///
/// A cell that does not answer is a retryable `Unavailable` (503) for the
/// calls that need it; calls on other cells go on (Requirement 2.3). A
/// fan-out needs every cell, so it is `Unavailable` while any is down,
/// rather than a listing that silently misses a cell's resources.

#include <kythira/ec2/ec2_cells.hpp>
#include <kythira/ec2/ec2_front_end.hpp>
#include <kythira/ec2/ec2_ids.hpp>

#include <raft/aws_ec2_protocol.hpp>
#include <raft/aws_query_protocol.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <future>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace kythira::ec2 {

/// How an operation's answer parts are combined.
enum class cell_merge : std::uint8_t {
    single,       ///< exactly one destination; its answer unchanged
    item_set,     ///< concatenate one item set
    return_true,  ///< `<return>true</return>` from every part
};

/// A parameter naming resource IDs: `_name` itself, or `_name.N` for a list.
/// `_by_prefix`: the kind comes from each ID's prefix (`ResourceId.N`).
struct cell_id_param {
    std::string_view _name;
    id_kind _kind = id_kind::instance;
    bool _list = false;
    bool _by_prefix = false;
};

struct cell_route {
    std::string_view _operation;
    std::array<cell_id_param, 2> _ids{};
    std::size_t _ids_n = 0;
    cell_merge _merge = cell_merge::single;
    std::string_view _set{};
    /// Without IDs, ask every cell (a describe).
    bool _fan_out = false;
    /// Also ask the regional layer (tags on regional resources).
    bool _regional_too = false;
    /// The operation pages (`MaxResults`, `NextToken`).
    bool _pages = false;
    /// Placed by the placement hook (no IDs to route by).
    bool _placement = false;

    [[nodiscard]] auto ids() const -> std::span<const cell_id_param> {
        return std::span(_ids).first(_ids_n);
    }
};

namespace cell_routing_detail {

constexpr auto one(std::string_view op, cell_id_param p) -> cell_route {
    return {._operation = op, ._ids = {p, {}}, ._ids_n = 1};
}
constexpr auto listed(std::string_view op, std::string_view name, id_kind k, cell_merge m,
                      std::string_view set = {}) -> cell_route {
    return {._operation = op,
            ._ids = {cell_id_param{name, k, true, false}, {}},
            ._ids_n = 1,
            ._merge = m,
            ._set = set};
}
constexpr auto described(std::string_view op, std::string_view name, id_kind k,
                         std::string_view set) -> cell_route {
    auto r = listed(op, name, k, cell_merge::item_set, set);
    r._fan_out = true;
    r._pages = true;
    return r;
}
constexpr auto placed(std::string_view op) -> cell_route {
    return {._operation = op, ._placement = true};
}

inline constexpr cell_id_param k_instance{"InstanceId", id_kind::instance, false, false};
inline constexpr cell_id_param k_volume{"VolumeId", id_kind::volume, false, false};
inline constexpr cell_id_param k_resources{"ResourceId", id_kind::instance, true, true};

}  // namespace cell_routing_detail

/// Every routed operation, sorted by name.
inline constexpr std::array k_cell_routes = [] {
    using namespace cell_routing_detail;
    using enum cell_merge;
    std::array routes{
        cell_route{._operation = "AttachVolume", ._ids = {k_instance, k_volume}, ._ids_n = 2},
        one("CreateSnapshot", k_volume),
        one("CreateSnapshots",
            cell_id_param{"InstanceSpecification.InstanceId", id_kind::instance, false, false}),
        cell_route{._operation = "CreateTags",
                   ._ids = {k_resources, {}},
                   ._ids_n = 1,
                   ._merge = return_true,
                   ._regional_too = true},
        placed("CreateVolume"),
        cell_route{._operation = "DeleteTags",
                   ._ids = {k_resources, {}},
                   ._ids_n = 1,
                   ._merge = return_true,
                   ._regional_too = true},
        one("DeleteVolume", k_volume),
        one("DescribeInstanceAttribute", k_instance),
        described("DescribeInstanceStatus", "InstanceId", id_kind::instance, "instanceStatusSet"),
        described("DescribeInstances", "InstanceId", id_kind::instance, "reservationSet"),
        cell_route{._operation = "DescribeTags",
                   ._merge = item_set,
                   ._set = "tagSet",
                   ._fan_out = true,
                   ._regional_too = true,
                   ._pages = true},
        one("DescribeVolumeAttribute", k_volume),
        described("DescribeVolumeStatus", "VolumeId", id_kind::volume, "volumeStatusSet"),
        described("DescribeVolumes", "VolumeId", id_kind::volume, "volumeSet"),
        described("DescribeVolumesModifications", "VolumeId", id_kind::volume,
                  "volumeModificationSet"),
        cell_route{._operation = "DetachVolume", ._ids = {k_volume, k_instance}, ._ids_n = 2},
        one("EnableVolumeIO", k_volume),
        one("GetConsoleOutput", k_instance),
        one("GetConsoleScreenshot", k_instance),
        one("ModifyInstanceAttribute", k_instance),
        one("ModifyInstanceMetadataOptions", k_instance),
        one("ModifyInstancePlacement", k_instance),
        one("ModifyVolume", k_volume),
        one("ModifyVolumeAttribute", k_volume),
        listed("MonitorInstances", "InstanceId", id_kind::instance, item_set, "instancesSet"),
        listed("RebootInstances", "InstanceId", id_kind::instance, return_true),
        placed("RunInstances"),
        listed("StartInstances", "InstanceId", id_kind::instance, item_set, "instancesSet"),
        listed("StopInstances", "InstanceId", id_kind::instance, item_set, "instancesSet"),
        listed("TerminateInstances", "InstanceId", id_kind::instance, item_set, "instancesSet"),
        listed("UnmonitorInstances", "InstanceId", id_kind::instance, item_set, "instancesSet"),
    };
    return routes;
}();

/// The route of `operation`, or nullptr for a regional one.
[[nodiscard]] inline auto find_cell_route(std::string_view operation) -> const cell_route* {
    const auto* it = std::lower_bound(
        k_cell_routes.begin(), k_cell_routes.end(), operation,
        [](const cell_route& r, std::string_view op) { return r._operation < op; });
    return it != k_cell_routes.end() && it->_operation == operation ? &*it : nullptr;
}

/// Where one part of a call goes: a cell, or (nullopt) the regional layer.
using cell_destination = std::optional<cell_id>;

/// One part of a routed call.
struct cell_part {
    cell_destination _to;
    aws_ec2::params _params;
};

/// What the dispatcher needs from the deployment.
struct cell_dispatch_hooks {
    /// The cell an ID of a cell-scoped kind belongs to (the directory).
    std::function<cell_id(id_kind, std::uint64_t)> _cell_of;
    /// Every registered cell, in order (cell 0 first).
    std::function<std::vector<cell_id>()> _cells;
    /// Runs a part in a cell (its trusted path); `Unavailable` when the cell
    /// cannot be reached.
    std::function<aws_ec2::result<std::string>(cell_id, const routed_call&)> _call_cell;
    /// Runs a part in the regional layer (this front end's own handlers).
    std::function<aws_ec2::result<std::string>(const routed_call&)> _call_regional;
    /// The cell a launch or a new volume goes to; unset: cell 0.
    std::function<aws_ec2::result<cell_id>(const routed_call&)> _place;
    /// Runs a launch or a new volume itself, asking cells in turn through
    /// `ask` (the cell router, ec2_cell_router.hpp); nullopt leaves the call
    /// to `_place`. Takes precedence over `_place` when set.
    std::function<std::optional<aws_ec2::result<std::string>>(
        const routed_call&, const std::function<aws_ec2::result<std::string>(cell_id)>& ask)>
        _launch;
};

namespace cell_routing_detail {

[[nodiscard]] inline auto unavailable() -> aws_ec2::error {
    return aws_ec2::make_error(aws_ec2::codes::unavailable,
                               "The service is unavailable. Please try again shortly.");
}

/// The kind an ID's prefix names, for the cell-scoped kinds; nullopt for any
/// other ID, which is regional.
[[nodiscard]] inline auto cell_kind_of(std::string_view id) -> std::optional<id_kind> {
    for (const auto k : {id_kind::instance, id_kind::volume}) {
        if (parse_id(k, id)) {
            return k;
        }
    }
    return std::nullopt;
}

/// Copies `in` without `name` / `name.N` (and without `NextToken`, which the
/// dispatcher rewrites).
[[nodiscard]] inline auto without(const aws_ec2::params& in, std::span<const cell_id_param> ids,
                                  bool drop_token) -> aws_ec2::params::map_type {
    aws_ec2::params::map_type out;
    for (const auto& [k, v] : in.all()) {
        const bool named = std::any_of(ids.begin(), ids.end(), [&](const cell_id_param& p) {
            return k == p._name || (p._list && k.size() > p._name.size() &&
                                    k.starts_with(p._name) && k[p._name.size()] == '.');
        });
        if (!named && !(drop_token && k == "NextToken")) {
            out.emplace(k, v);
        }
    }
    return out;
}

/// The item set's contents in `body` (empty for `<set/>` or no set).
[[nodiscard]] inline auto set_items(std::string_view body, std::string_view set)
    -> std::string_view {
    const std::string open = "<" + std::string(set) + ">";
    const std::string close = "</" + std::string(set) + ">";
    const auto b = body.find(open);
    const auto e = body.rfind(close);
    if (b == std::string_view::npos || e == std::string_view::npos || e < b + open.size()) {
        return {};
    }
    return body.substr(b + open.size(), e - b - open.size());
}

/// The text of `<nextToken>` in `body`, unescaped; nullopt when there is none.
[[nodiscard]] inline auto next_token_of(std::string_view body) -> std::optional<std::string> {
    constexpr std::string_view open = "<nextToken>";
    constexpr std::string_view close = "</nextToken>";
    const auto b = body.rfind(open);
    if (b == std::string_view::npos) {
        return std::nullopt;
    }
    const auto e = body.find(close, b);
    if (e == std::string_view::npos) {
        return std::nullopt;
    }
    std::string out;
    auto t = body.substr(b + open.size(), e - b - open.size());
    // The token alphabet is base64url, so only &amp; could ever appear.
    while (!t.empty()) {
        if (t.starts_with("&amp;")) {
            out.push_back('&');
            t.remove_prefix(5);
        } else {
            out.push_back(t.front());
            t.remove_prefix(1);
        }
    }
    return out.empty() ? std::nullopt : std::optional(std::move(out));
}

/// A page position: the destination's index in the walk order and that
/// destination's own token (empty: its first page).
struct page_position {
    std::size_t _at = 0;
    std::string _inner{};
};

/// The page-token key text: `r` for the regional layer or the cell's number,
/// then `:` and the inner token.
[[nodiscard]] inline auto position_key(const cell_destination& to, std::string_view inner)
    -> std::string {
    return (to ? std::to_string(*to) : std::string("r")) + ":" + std::string(inner);
}

[[nodiscard]] inline auto parse_position_key(std::string_view key)
    -> std::optional<std::pair<cell_destination, std::string>> {
    const auto colon = key.find(':');
    if (colon == std::string_view::npos || colon == 0) {
        return std::nullopt;
    }
    const auto head = key.substr(0, colon);
    std::string inner(key.substr(colon + 1));
    if (head == "r") {
        return std::pair{cell_destination{}, std::move(inner)};
    }
    cell_id c = 0;
    const auto [p, ec] = std::from_chars(head.data(), head.data() + head.size(), c);
    if (ec != std::errc{} || p != head.data() + head.size()) {
        return std::nullopt;
    }
    return std::pair{cell_destination{c}, std::move(inner)};
}

}  // namespace cell_routing_detail

/// Routes the regional front end's cell-scoped calls (Requirement 2).
class cell_dispatcher {
public:
    /// `page_key`: the key the front end seals page tokens with (from
    /// `EC2_FORWARD_SECRET`, as the describes' own tokens are).
    cell_dispatcher(cell_dispatch_hooks hooks, std::span<const unsigned char> page_key)
        : _hooks(std::move(hooks)), _sealer(page_key) {}

    /// The answer to `call`, or nullopt when the operation is regional (the
    /// front end runs it itself).
    [[nodiscard]] auto route(const routed_call& call)
        -> std::optional<aws_ec2::result<std::string>> {
        const auto* r = find_cell_route(call._operation);
        if (r == nullptr) {
            return std::nullopt;
        }
        return dispatch(*r, call);
    }

    /// The parts `call` is split into (no call is made). Exposed for tests
    /// and for metrics; an error is what the call would answer.
    [[nodiscard]] auto plan(const cell_route& r, const routed_call& call)
        -> aws_ec2::result<std::vector<cell_part>> {
        using namespace cell_routing_detail;
        if (r._placement) {
            auto cell =
                _hooks._place ? _hooks._place(call) : aws_ec2::result<cell_id>(k_default_cell);
            if (!cell) {
                return cell.err();
            }
            return std::vector<cell_part>{{._to = *cell, ._params = call._params}};
        }
        // Each destination's IDs, per parameter, in the caller's order.
        std::map<cell_destination, std::vector<std::vector<std::string>>> by_dest;
        bool any = false;
        for (std::size_t i = 0; i < r._ids_n; ++i) {
            const auto& p = r.ids()[i];
            std::vector<std::string> ids;
            if (p._list) {
                auto l = call._params.list(p._name);
                if (!l) {
                    return l.err();
                }
                ids = std::move(l).value();
            } else if (const auto v = call._params.get(p._name)) {
                ids.emplace_back(*v);
            }
            for (auto& text : ids) {
                any = true;
                auto to = destination_of(p, text);
                if (!to) {
                    return to.err();
                }
                auto& slots = by_dest[*to];
                slots.resize(r._ids_n);
                slots.at(i).push_back(std::move(text));
            }
        }
        if (!any) {
            if (!r._fan_out) {
                // Nothing to route by: the cell that would refuse the
                // missing parameter is any one; ask the first.
                return std::vector<cell_part>{{._to = first_cell(), ._params = call._params}};
            }
            std::vector<cell_part> out;
            for (const auto& to : walk_order(r)) {
                out.push_back({._to = to, ._params = call._params});
            }
            return out;
        }
        if (r._merge == cell_merge::single && by_dest.size() > 1) {
            // AttachVolume / DetachVolume naming an instance and a volume of
            // different cells: the volume is not where the instance is.
            return aws_ec2::make_error("InvalidVolume.ZoneMismatch",
                                       "The volume and the instance are not in the same "
                                       "Availability Zone.");
        }
        if (by_dest.size() > 1 &&
            (call._params.contains("MaxResults") || call._params.contains("NextToken"))) {
            return aws_ec2::make_error(
                aws_ec2::codes::invalid_parameter_combination,
                "The parameter MaxResults cannot be used with resource IDs.");
        }
        std::vector<cell_part> out;
        for (auto& [to, slots] : by_dest) {
            auto m = without(call._params, r.ids(), false);
            for (std::size_t i = 0; i < r._ids_n; ++i) {
                const auto& p = r.ids()[i];
                const auto& ids = slots.at(i);
                if (!p._list) {
                    if (!ids.empty()) {
                        m.insert_or_assign(std::string(p._name), ids.front());
                    }
                    continue;
                }
                for (std::size_t n = 0; n < ids.size(); ++n) {
                    m.insert_or_assign(std::string(p._name) + "." + std::to_string(n + 1), ids[n]);
                }
            }
            out.push_back({._to = to, ._params = aws_ec2::params(std::move(m))});
        }
        return out;
    }

private:
    cell_dispatch_hooks _hooks;
    aws_query::marker_sealer _sealer;

    [[nodiscard]] auto first_cell() const -> cell_id {
        const auto cells = _hooks._cells ? _hooks._cells() : std::vector<cell_id>{};
        return cells.empty() ? k_default_cell : cells.front();
    }

    [[nodiscard]] auto walk_order(const cell_route& r) const -> std::vector<cell_destination> {
        std::vector<cell_destination> out;
        if (r._regional_too) {
            out.emplace_back();
        }
        const auto cells = _hooks._cells ? _hooks._cells() : std::vector<cell_id>{k_default_cell};
        for (const auto c : cells) {
            out.emplace_back(c);
        }
        return out;
    }

    [[nodiscard]] auto destination_of(const cell_id_param& p, std::string_view text) const
        -> aws_ec2::result<cell_destination> {
        auto kind = p._kind;
        if (p._by_prefix) {
            const auto k = cell_routing_detail::cell_kind_of(text);
            if (!k) {
                return cell_destination{};  // a regional resource's ID
            }
            kind = *k;
        }
        const auto id = parse_id(kind, text);
        if (!id) {
            return aws_ec2::make_error(malformed_id_code(kind),
                                       "Invalid id: \"" + std::string(text) + "\"");
        }
        return cell_destination{_hooks._cell_of ? _hooks._cell_of(kind, *id) : k_default_cell};
    }

    [[nodiscard]] auto call_part(const routed_call& call, const cell_part& part) const
        -> aws_ec2::result<std::string> {
        routed_call c = call;
        c._params = part._params;
        try {
            if (!part._to) {
                return _hooks._call_regional ? _hooks._call_regional(c)
                                             : cell_routing_detail::unavailable();
            }
            return _hooks._call_cell ? _hooks._call_cell(*part._to, c)
                                     : cell_routing_detail::unavailable();
        } catch (const std::exception&) {
            return cell_routing_detail::unavailable();
        }
    }

    [[nodiscard]] auto call_all(const routed_call& call, const std::vector<cell_part>& parts) const
        -> std::vector<aws_ec2::result<std::string>> {
        std::vector<aws_ec2::result<std::string>> out;
        if (parts.size() == 1) {
            out.push_back(call_part(call, parts.front()));
            return out;
        }
        std::vector<std::future<aws_ec2::result<std::string>>> pending;
        pending.reserve(parts.size());
        for (const auto& part : parts) {
            pending.push_back(std::async(std::launch::async,
                                         [this, &call, &part] { return call_part(call, part); }));
        }
        for (auto& f : pending) {
            out.push_back(f.get());
        }
        return out;
    }

    [[nodiscard]] auto merge(const cell_route& r, std::vector<aws_ec2::result<std::string>> answers,
                             const std::optional<std::string>& next) const
        -> aws_ec2::result<std::string> {
        for (auto& a : answers) {
            if (!a) {
                return a.err();
            }
        }
        if (answers.size() == 1 && !next) {
            // One part: its answer as the cell gave it, its own page token
            // included.
            return std::move(answers.front()).value();
        }
        if (r._merge == cell_merge::return_true) {
            return std::string("<return>true</return>");
        }
        std::string items;
        for (const auto& a : answers) {
            items += cell_routing_detail::set_items(*a, r._set);
        }
        std::string out =
            "<" + std::string(r._set) + ">" + items + "</" + std::string(r._set) + ">";
        if (next) {
            out += "<nextToken>" + aws_query::xml_escape(*next) + "</nextToken>";
        }
        return out;
    }

    [[nodiscard]] static auto page_context(const routed_call& call) -> std::string {
        return "cells:" + call._operation + ":" + call._principal.account;
    }

    [[nodiscard]] auto dispatch(const cell_route& r, const routed_call& call)
        -> aws_ec2::result<std::string> {
        if (r._placement && _hooks._launch) {
            auto launched = _hooks._launch(call, [&](cell_id c) {
                return call_part(call, {._to = c, ._params = call._params});
            });
            if (launched) {
                return std::move(*launched);
            }
        }
        auto parts = plan(r, call);
        if (!parts) {
            return parts.err();
        }
        const bool fan_out =
            parts->size() > 1 && r._fan_out &&
            !std::any_of(r.ids().begin(), r.ids().end(), [&](const cell_id_param& p) {
                return call._params.has(p._name) || call._params.contains(p._name);
            });
        const bool paged =
            fan_out && r._pages &&
            (call._params.contains("MaxResults") || call._params.contains("NextToken"));
        if (!paged) {
            return merge(r, call_all(call, *parts), std::nullopt);
        }
        return page(r, call, *parts);
    }

    /// One page of a fan-out, walking the destinations in order.
    [[nodiscard]] auto page(const cell_route& r, const routed_call& call,
                            const std::vector<cell_part>& parts) const
        -> aws_ec2::result<std::string> {
        using namespace cell_routing_detail;
        const auto context = page_context(call);
        page_position pos;
        if (const auto t = call._params.get("NextToken")) {
            const auto key = _sealer.open(context, *t);
            const auto parsed = key ? parse_position_key(*key) : std::nullopt;
            const auto it =
                parsed ? std::find_if(parts.begin(), parts.end(),
                                      [&](const cell_part& p) { return p._to == parsed->first; })
                       : parts.end();
            if (it == parts.end()) {
                return aws_ec2::make_error(aws_ec2::codes::invalid_pagination_token,
                                           "The specified pagination token is not valid.");
            }
            pos._at = static_cast<std::size_t>(it - parts.begin());
            pos._inner = parsed->second;
        }
        while (true) {
            const auto& part = parts.at(pos._at);
            auto m = without(part._params, {}, true);
            if (!pos._inner.empty()) {
                m.insert_or_assign("NextToken", pos._inner);
            }
            auto answer =
                call_part(call, {._to = part._to, ._params = aws_ec2::params(std::move(m))});
            if (!answer) {
                return answer.err();
            }
            const auto inner = next_token_of(*answer);
            const bool last = pos._at + 1 == parts.size();
            std::optional<std::string> next;
            if (inner) {
                next = _sealer.seal(context, position_key(part._to, *inner));
            } else if (!last) {
                next = _sealer.seal(context, position_key(parts.at(pos._at + 1)._to, ""));
            }
            const bool empty = set_items(*answer, r._set).empty();
            if (empty && !inner && !last) {
                // An empty cell: go straight on to the next.
                ++pos._at;
                pos._inner.clear();
                continue;
            }
            std::vector<aws_ec2::result<std::string>> one;
            one.push_back(std::move(answer));
            return merge(r, std::move(one), next);
        }
    }
};

/// The hooks' directory lookups over a local replica of the cell directory.
[[nodiscard]] inline auto directory_lookups(const cell_directory_state_machine& d)
    -> std::pair<std::function<cell_id(id_kind, std::uint64_t)>,
                 std::function<std::vector<cell_id>()>> {
    return {[&d](id_kind k, std::uint64_t id) { return d.cell_of(k, id); },
            [&d] { return d.cells(); }};
}

}  // namespace kythira::ec2
