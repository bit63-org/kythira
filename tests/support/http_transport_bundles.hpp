// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// Canonical HTTP transport type bundles for tests, each transport's client
// and server instantiated once in a test support library instead of in
// every test that names them (.kiro/specs/heavy-translation-unit-split/
// task 5). A test that includes this header links
// kythira_test_httplib_instantiations.
//
// beast_transport_bundles.hpp and proxygen_transport_bundles.hpp do the same
// for the Beast and Proxygen transports.

#include <raft/executor_default.hpp>
#include <raft/http_transport.hpp>
#include <raft/json_serializer.hpp>
#include <raft/metrics.hpp>

namespace kythira::test_bundles {

/// cpp-httplib, JSON-RPC serializer, no-op metrics, the default executor.
using httplib_json = kythira::http_transport_types<kythira::json_serializer, kythira::noop_metrics,
                                                   kythira::executor_default>;

}  // namespace kythira::test_bundles

// Defined in support/instantiate_httplib_json.cpp.
extern template class kythira::cpp_httplib_client<kythira::test_bundles::httplib_json>;
extern template class kythira::cpp_httplib_server<kythira::test_bundles::httplib_json>;
