// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The Proxygen transport's canonical test bundle; see
// http_transport_bundles.hpp. A test that includes this header links
// kythira_test_proxygen_instantiations.

#include <raft/executor_default.hpp>
#include <raft/json_serializer.hpp>
#include <raft/metrics.hpp>
#include <raft/proxygen_http_transport.hpp>

namespace kythira::test_bundles {

/// Proxygen, JSON-RPC serializer, no-op metrics, the default executor.
using proxygen_json = kythira::future_default_proxygen_transport_types<
    kythira::json_serializer, kythira::noop_metrics, kythira::executor_default>;

}  // namespace kythira::test_bundles

// Defined in support/instantiate_proxygen_json.cpp.
extern template class kythira::proxygen_client<kythira::test_bundles::proxygen_json>;
extern template class kythira::proxygen_server<kythira::test_bundles::proxygen_json>;
