// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The Redis catalog group's host on the stand-alone daemon's transports
// (redis-general-data-types task 23), in a translation unit of its own.

#include "redis_catalog_node_impl.hpp"
#include "serving_factories.hpp"

namespace kythira::redis_node {

template auto make_catalog_group<cbor_host>(const node_options&, cbor_host&, std::uint64_t,
                                            cbor_host::view_type, bool, catalog_lookup)
    -> std::shared_ptr<redis_catalog::catalog_group>;
template auto make_catalog_group<json_host>(const node_options&, json_host&, std::uint64_t,
                                            json_host::view_type, bool, catalog_lookup)
    -> std::shared_ptr<redis_catalog::catalog_group>;

}  // namespace kythira::redis_node
