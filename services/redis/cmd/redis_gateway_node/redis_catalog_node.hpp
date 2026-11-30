// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_catalog_node.hpp
/// @brief A data node's replica of the Redis catalog group on the node's
///        transport (.kiro/specs/redis-general-data-types/ task 23).
///
/// The class is `redis_catalog::catalog_group_impl`
/// (<kythira/redis/redis_catalog_group.hpp>); this header only builds one on
/// `Host`'s Raft client and a view of the one id `catalog_group_id`, with
/// its log beside the Redis groups' logs when the store keeps them on disk.
/// Instantiated in its own translation units (catalog_group_*.cpp), as the
/// membership group is, so the serving stacks' units do not grow.

#include "config.hpp"

#include <kythira/redis/redis_catalog.hpp>
#include <raft/composite_node_id.hpp>
#include <raft/shard_types.hpp>

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>

namespace kythira::redis_node {

/// The descriptor a peer holds, for the replica's lazy creation.
using catalog_lookup = std::function<std::optional<
    kythira::shard_descriptor<std::uint64_t, std::string, kythira::host_node_id>>(std::uint64_t)>;

/// @param on_disk Whether the Raft log and the founding voters live in the
///        data directory (the engine store) or in memory (the memory store).
template<typename Host>
auto make_catalog_group(const node_options& opt, Host& node, std::uint64_t group,
                        typename Host::view_type view, bool on_disk, catalog_lookup lookup)
    -> std::shared_ptr<redis_catalog::catalog_group>;

}  // namespace kythira::redis_node
