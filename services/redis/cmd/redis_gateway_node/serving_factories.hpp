// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0
#pragma once

/// @file serving_factories.hpp
/// @brief The daemon's serving stacks, one per wire and storage, each
///        defined in its own translation unit (redis_serving.hpp's rule).
///        The CBOR ones are kythira_redis_module's stacks too.

#include "config.hpp"
#include "host_runners.hpp"
#include "redis_serving_api.hpp"
#include "standalone_node.hpp"

#include <raft/cbor_serializer.hpp>
#include <raft/json_serializer.hpp>
#include <raft/kythira_node_host.hpp>

#include <cstddef>
#include <type_traits>
#include <vector>

namespace kythira::redis_node {

using cbor_wire = kythira::cbor_rpc_serializer<std::vector<std::byte>>;
using json_wire = kythira::json_rpc_serializer<std::vector<std::byte>>;
using cbor_host = standalone_host<cbor_wire>;
using json_host = standalone_host<json_wire>;

// The daemon's CBOR host and kythira_node's host are one type: the same
// node_host over the same Beast client and server for the same CBOR
// bundle. So run_cbor*.cpp and the *_group_cbor.cpp files are compiled
// once and linked into both redis_gateway_node and kythira_redis_module
// (.kiro/specs/heavy-translation-unit-split/ task 4), where the module had
// five translation units of its own that instantiated exactly the same
// code. If kythira_node's stack ever changes, this fails here; give the
// module its own *_serving() and group files again (git history has them,
// up to December 2026) rather than weakening the check.
static_assert(std::is_same_v<cbor_host, service_node::kythira_node_host>,
              "kythira_redis_module reuses the daemon's CBOR stacks, which needs "
              "standalone_host<cbor_wire> to be service_node::kythira_node_host");

/// run_cbor.cpp: values in RAM (`KYTHIRA_CACHE_PERSISTENCE=memory`).
auto cbor_memory_serving() -> serving_factory<cbor_host>;
/// run_cbor_file.cpp: values in the chunk store (`file`).
auto cbor_file_serving() -> serving_factory<cbor_host>;
#if defined(KYTHIRA_REDIS_GATEWAY_ENGINE)
/// run_cbor_engine.cpp: values in the node's RocksDB database (`engine`).
auto cbor_engine_serving() -> serving_factory<cbor_host>;
#endif

}  // namespace kythira::redis_node
