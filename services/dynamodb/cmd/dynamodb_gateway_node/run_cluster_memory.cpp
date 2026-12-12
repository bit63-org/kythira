// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// run_cluster() on the memory engine, compiled once for every in-process
// cluster test (.kiro/specs/heavy-translation-unit-split/ task 5). The
// header declares this instantiation `extern`, so the tests that call it
// parse the stack but no longer instantiate and optimize it each.

#include "run_cluster.hpp"

namespace dynamodb_gateway {

template auto run_cluster<memory_storage>(
    const ddb::gateway_config& cfg, std::shared_ptr<memory_storage::engine_type> engine,
    const std::function<memory_storage::persistence_engine_type(std::uint64_t)>& store_factory,
    const std::function<void(bool, std::string_view)>& log, const std::function<void()>& wait,
    std::optional<host_storage<memory_storage>> strong) -> void;

}  // namespace dynamodb_gateway
