// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// cpp_httplib_client/cpp_httplib_server<httplib_json>, compiled once for every test that uses the
// bundle (http_transport_bundles.hpp declares them `extern`).

#include "http_transport_bundles.hpp"

#include <raft/http_transport_impl.hpp>

template class kythira::cpp_httplib_client<kythira::test_bundles::httplib_json>;
template class kythira::cpp_httplib_server<kythira::test_bundles::httplib_json>;
