// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// run_ca_cluster_node<ca_cluster_raft_types_tls>; see run_ca_cluster_node.hpp for why it is
// compiled apart from main.cpp.

#include "run_ca_cluster_node_impl.hpp"

#ifdef KYTHIRA_HAS_OPENSSL
template auto ca_cluster_node::run_ca_cluster_node<ca_cluster_node::ca_cluster_raft_types_tls>(
    ca_cluster_node::ca_cluster_node_config, std::string) -> int;
#endif
