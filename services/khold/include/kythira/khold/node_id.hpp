// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// khold names servers by the u64 server id the controller's layouts carry
// (ak::proto). The Raft core names nodes by whatever node id type the host
// was built with: a number, or canonical text (KYTHIRA_NODE_ID_KIND=text,
// the host binaries' default). khold's text node id for a server is the
// decimal spelling of its server id, the same id khold_module gives the
// host transport, so the two convert without a table.

#include <charconv>
#include <concepts>
#include <cstdint>
#include <string>
#include <vector>

namespace kythira::khold {

// The Raft node id of server `server`.
template<typename NodeId> [[nodiscard]] auto to_node_id(std::uint64_t server) -> NodeId {
    if constexpr (std::same_as<NodeId, std::uint64_t>) {
        return server;
    } else {
        return NodeId(std::to_string(server));
    }
}

// The server id a Raft node id names. Text that is not a decimal server id
// (composite provider text) names no khold server: 0, which no layout uses.
template<typename NodeId> [[nodiscard]] auto to_server_id(const NodeId& node) -> std::uint64_t {
    if constexpr (std::same_as<NodeId, std::uint64_t>) {
        return node;
    } else {
        const std::string& text = node;
        std::uint64_t out{0};
        const auto* end = text.data() + text.size();
        const auto [ptr, ec] = std::from_chars(text.data(), end, out);
        return ec == std::errc{} && ptr == end ? out : 0;
    }
}

template<typename NodeId>
[[nodiscard]] auto to_server_ids(const std::vector<NodeId>& nodes) -> std::vector<std::uint64_t> {
    std::vector<std::uint64_t> out;
    out.reserve(nodes.size());
    for (const auto& n : nodes) {
        out.push_back(to_server_id(n));
    }
    return out;
}

}  // namespace kythira::khold
