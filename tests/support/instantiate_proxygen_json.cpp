// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// proxygen_client/proxygen_server<proxygen_json>, compiled once for every test that uses the bundle
// (proxygen_transport_bundles.hpp declares them `extern`).

#include "proxygen_transport_bundles.hpp"

#include <raft/proxygen_http_transport_impl.hpp>

template class kythira::proxygen_client<kythira::test_bundles::proxygen_json>;
template class kythira::proxygen_server<kythira::test_bundles::proxygen_json>;
