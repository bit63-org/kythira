// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The Redis catalog group's host on the stand-alone daemon's JSON wire
// (redis-general-data-types task 23), in a translation unit of its own.
// The CBOR wire's is catalog_group_cbor.cpp, which kythira_redis_module
// shares.

#include "redis_catalog_node_impl.hpp"
#include "serving_factories.hpp"

namespace kythira::redis_node {

template auto make_catalog_group<json_host>(const node_options&, json_host&, std::uint64_t,
                                            json_host::view_type, bool, catalog_lookup)
    -> std::shared_ptr<redis_catalog::catalog_group>;

}  // namespace kythira::redis_node
