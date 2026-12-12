// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The Redis gateway tests' group node<>, catalog node<> and gateway,
// compiled once (.kiro/specs/shared-raft-instantiations/ task 4).

#include "support/redis_raft_bundles.hpp"

template class kythira::node<kythira::test_bundles::fabric_redis_kv_host::group_types>;
template class kythira::node<kythira::test_bundles::fabric_redis_catalog>;
template class kythira::redis_gateway<kythira::test_bundles::fabric_redis_kv_host,
                                      kythira::console_logger, kythira::noop_metrics>;
