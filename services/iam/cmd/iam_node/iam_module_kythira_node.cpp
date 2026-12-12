// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// iam_module<kythira_node_host>, instantiated once for iam_node and
// kythira_node (iam_module_factory.hpp).

#include "iam_module_factory.hpp"

#include "iam_module.hpp"

#include <type_traits>
#include <utility>

namespace iam_node {

namespace sn = kythira::service_node;

static_assert(std::is_same_v<iam_module<sn::kythira_node_host>::replica_fn, replica_fn>,
              "iam_module_factory.hpp's replica_fn must match iam_module's");

auto make_iam_module() -> module_ptr {
    return std::make_unique<iam_module<sn::kythira_node_host>>();
}

auto make_iam_module(config cfg, std::string passphrase, replica_fn on_replica) -> module_ptr {
    return std::make_unique<iam_module<sn::kythira_node_host>>(
        std::move(cfg), std::move(passphrase), std::move(on_replica));
}

}  // namespace iam_node
