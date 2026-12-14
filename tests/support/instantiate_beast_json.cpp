// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// boost_beast_client/boost_beast_server<beast_json>, compiled once for every test that uses the
// bundle (beast_transport_bundles.hpp declares them `extern`).

#include "beast_transport_bundles.hpp"

#include <raft/beast_http_transport_impl.hpp>

template class kythira::boost_beast_client<kythira::test_bundles::beast_json>;
template class kythira::boost_beast_server<kythira::test_bundles::beast_json>;
