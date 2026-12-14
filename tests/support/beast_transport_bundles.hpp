// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The Beast transport's canonical test bundle; see http_transport_bundles.hpp.
// A test that includes this header links kythira_test_beast_instantiations.

#include <raft/beast_http_transport.hpp>
#include <raft/executor_default.hpp>
#include <raft/json_serializer.hpp>
#include <raft/metrics.hpp>

namespace kythira::test_bundles {

/// Boost.Beast, JSON-RPC serializer, no-op metrics, the default executor.
using beast_json =
    kythira::future_default_http_transport_types<kythira::json_serializer, kythira::noop_metrics,
                                                 kythira::executor_default>;

}  // namespace kythira::test_bundles

// Defined in support/instantiate_beast_json.cpp.
extern template class kythira::boost_beast_client<kythira::test_bundles::beast_json>;
extern template class kythira::boost_beast_server<kythira::test_bundles::beast_json>;
