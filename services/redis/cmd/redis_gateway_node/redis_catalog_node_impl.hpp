// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_catalog_node_impl.hpp
/// @brief `make_catalog_group`'s definition, included only by the
///        catalog_group_*.cpp files that instantiate it.

#include "redis_catalog_node.hpp"

#include <kythira/redis/redis_catalog_group.hpp>
#include <raft/binary_file_persistence.hpp>
#include <raft/multi_raft_impl.hpp>
#include <raft/multi_raft_transport_handles.hpp>
#include <raft/raft_log_kms.hpp>

#include <algorithm>
#include <filesystem>
#include <utility>
#include <variant>

namespace kythira::redis_node {

namespace catalog_detail {

/// The memory store's catalog: its log in memory, like its groups' logs.
template<typename Host>
using memory_types = redis_catalog::group_types<
    kythira::host_node_id,
    kythira::transport_client_handle<typename Host::client_type, kythira::host_node_id>,
    typename Host::view_type,
    kythira::memory_persistence_engine<kythira::host_node_id, std::uint64_t, std::uint64_t>>;

/// The engine store's catalog: its log in the binary segmented engine
/// under `raft/<group>`, sealed like the groups' logs when
/// KYTHIRA_RAFT_LOG_KMS says so.
template<typename Host>
using disk_types = redis_catalog::group_types<
    kythira::host_node_id,
    kythira::transport_client_handle<typename Host::client_type, kythira::host_node_id>,
    typename Host::view_type,
    kythira::binary_file_persistence_engine<kythira::host_node_id, std::uint64_t, std::uint64_t>>;

inline auto options_for(const node_options& opt, bool on_disk) -> redis_catalog::group_options {
    redis_catalog::group_options o;
    o._election_timeout_min = opt._election_timeout_min;
    o._election_timeout_max = opt._election_timeout_max;
    o._heartbeat_interval = opt._heartbeat_interval;
    o._rpc_timeout = opt._rpc_timeout;
    o._propose_timeout = std::max(opt._rpc_timeout * 4, std::chrono::milliseconds{2000});
    o._log_level = opt._log_level;
    if (on_disk) {
        o._data_dir = opt._cache._data_dir;
    }
    return o;
}

}  // namespace catalog_detail

template<typename Host>
auto make_catalog_group(const node_options& opt, Host& node, std::uint64_t group,
                        typename Host::view_type view, bool on_disk, catalog_lookup lookup)
    -> std::shared_ptr<redis_catalog::catalog_group> {
    auto o = catalog_detail::options_for(opt, on_disk);
    auto find = [lookup = std::move(lookup)](std::uint64_t g) {
        return lookup ? lookup(g) : std::nullopt;
    };
    if (on_disk) {
        using types = catalog_detail::disk_types<Host>;
        std::filesystem::create_directories(opt._cache._data_dir / "raft");
        auto log_options = kythira::raft_log_options_for(
            opt._cache._data_dir, kythira::raft_log_encryption_settings::from_environment());
        auto dir = opt._cache._data_dir / "raft";
        return std::make_shared<redis_catalog::catalog_group_impl<types>>(
            opt._node_id, group, typename types::network_client_type{node.client()},
            std::move(view),
            [dir, log_options](std::uint64_t g) {
                return
                    typename types::persistence_engine_type{dir / std::to_string(g), log_options};
            },
            std::move(find), std::move(o));
    }
    using types = catalog_detail::memory_types<Host>;
    return std::make_shared<redis_catalog::catalog_group_impl<types>>(
        opt._node_id, group, typename types::network_client_type{node.client()}, std::move(view),
        [](std::uint64_t) { return typename types::persistence_engine_type{}; }, std::move(find),
        std::move(o));
}

}  // namespace kythira::redis_node
