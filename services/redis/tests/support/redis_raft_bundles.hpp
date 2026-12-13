// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// Redis gateway test bundles, with extern template declarations so that a
// test including this header links the one instantiation of the group
// node<>, the catalog node<> and the gateway in
// kythira_redis_test_raft_instantiations instead of compiling them itself
// (.kiro/specs/shared-raft-instantiations/ task 4). Include it after
// <raft/multi_raft_impl.hpp> and the Redis gateway headers.

#include "support/multi_raft_bundles.hpp"

#include <kythira/redis/redis_catalog_group.hpp>
#include <kythira/redis/redis_gateway_impl.hpp>
#include <kythira/redis/redis_kv_state_machine.hpp>
#include <raft/txn_state_machine.hpp>

namespace kythira::test_bundles {

/// fabric_kv with the Redis key-value state machine: the `host_types` of
/// six Redis gateway tests over the in-process fabric.
struct fabric_redis_kv : fabric_kv {
    using state_machine_type = kythira::redis_kv_state_machine<log_index_type>;
};

using fabric_redis_kv_host = kythira::multi_raft<fabric_redis_kv, std::string, std::uint64_t>;

/// fabric_kv with the transactional state machine over the Redis key-value
/// one: the `host_types` of the transactional Redis gateway tests.
struct fabric_redis_txn : fabric_kv {
    using state_machine_type =
        kythira::transactional_state_machine<kythira::redis_kv_state_machine<std::uint64_t>,
                                             std::string, kythira::redis_kv_partitioner>;
};

using fabric_redis_txn_host = kythira::multi_raft<fabric_redis_txn, std::string, std::uint64_t>;

/// The Redis catalog group over the same fabric and persistence.
using fabric_redis_catalog =
    kythira::redis_catalog::group_types<std::uint64_t, kythira::testing::fabric_client,
                                        kythira::testing::fabric_server,
                                        fabric_kv::persistence_engine_type>;

}  // namespace kythira::test_bundles

extern template class kythira::node<kythira::test_bundles::fabric_redis_kv_host::group_types>;
extern template class kythira::node<kythira::test_bundles::fabric_redis_catalog>;
extern template class kythira::redis_gateway<kythira::test_bundles::fabric_redis_kv_host,
                                             kythira::console_logger, kythira::noop_metrics>;
extern template class kythira::node<kythira::test_bundles::fabric_redis_txn_host::group_types>;
extern template class kythira::redis_gateway<kythira::test_bundles::fabric_redis_txn_host,
                                             kythira::console_logger, kythira::noop_metrics>;
