// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_local_network.hpp
/// @brief The in-process `network_store`: one catalog, one network and
///        one edge state machine behind a mutex, so a single `ec2_node`
///        serves the VPC and gateway operations without a cluster (tasks
///        10 and 17a).
///
/// Commands go through the state machines' byte encodings, exactly as a
/// Raft group would apply them, so the local mode exercises the same codec
/// and the same rules as the replicated one; only the log is missing. It is
/// the store a front end uses in local (in-memory) mode, as SNS's local node
/// does, and the one the service tests use.

#include <kythira/ec2/ec2_catalog.hpp>
#include <kythira/ec2/ec2_network_group.hpp>
#include <kythira/ec2/ec2_vpc_service.hpp>

#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <string_view>

namespace kythira::ec2 {

class local_network_store final : public network_store, public edge_store {
public:
    local_network_store() = default;

    auto catalog(const catalog_command& c) -> std::optional<catalog_result> override {
        const std::scoped_lock lock(_mutex);
        return decode_result(_catalog.apply(encode_command(c), ++_catalog_index));
    }

    [[nodiscard]] auto default_vpc(std::string_view account) const -> std::uint64_t override {
        const std::scoped_lock lock(_mutex);
        return _catalog.default_vpc(account);
    }

    [[nodiscard]] auto find_token(std::string_view account, std::string_view operation,
                                  std::string_view token, std::int64_t now_ms) const
        -> std::optional<token_record> override {
        const std::scoped_lock lock(_mutex);
        const auto* t = _catalog.find_token(account, operation, token, now_ms);
        return t == nullptr ? std::nullopt : std::optional<token_record>(*t);
    }

    auto submit(const network_command& c) -> std::optional<network_result> override {
        const std::scoped_lock lock(_mutex);
        return decode_network_result(_network.apply(encode_command(c), ++_network_index));
    }

    auto read(const std::function<void(const network_state_machine&)>& read) const
        -> void override {
        const std::scoped_lock lock(_mutex);
        read(_network);
    }

    // The region's edge group (task 17a), in process like the others.
    auto edge_group() -> edge_store* override { return this; }

    auto edge(const edge_command& c) -> std::optional<edge_result> override {
        const std::scoped_lock lock(_edge_mutex);
        return decode_edge_result(_edge.apply(encode_command(c), ++_edge_index));
    }

    auto read_edge(const std::function<void(const edge_state_machine&)>& read) const
        -> void override {
        const std::scoped_lock lock(_edge_mutex);
        read(_edge);
    }

private:
    mutable std::mutex _mutex;
    /// The edge group's own lock: a network read (an interface describe)
    /// reads the edge group inside it, as the replicated groups allow.
    mutable std::mutex _edge_mutex;
    catalog_state_machine _catalog;
    network_state_machine _network;
    edge_state_machine _edge;
    std::uint64_t _catalog_index = 0;
    std::uint64_t _network_index = 0;
    std::uint64_t _edge_index = 0;
};

}  // namespace kythira::ec2
