// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// sqs_module<kythira_node_host, kythira::rocksdb_kv_engine>, instantiated once for
// sqs_node and kythira_node (sqs_module_factory.hpp).

#include "sqs_module_factory.hpp"

#include "sqs_module.hpp"

#include <raft/rocksdb_kv_engine.hpp>

namespace kythira::sqs_node {

auto make_sqs_module(bool standalone) -> module_ptr {
    return std::make_unique<
        sqs_module<service_node::kythira_node_host, kythira::rocksdb_kv_engine>>(standalone);
}

}  // namespace kythira::sqs_node
