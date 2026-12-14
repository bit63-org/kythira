// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// ca_cluster_node's Raft run loop, run_ca_cluster_node<Types>, declared for
// main.cpp.
//
// The function is instantiated twice, once per RPC transport (plain TCP and
// mutual TLS), and each instantiation is a whole kythira::node<> stack. Both
// used to be compiled in main.cpp, beside option parsing. Now main.cpp sees
// only these declarations and the two `extern template` lines below, and
// run_plain.cpp and run_tls.cpp each define one instantiation from
// run_ca_cluster_node_impl.hpp, so the two stacks compile in parallel and a
// command-line change recompiles neither
// (.kiro/specs/heavy-translation-unit-split/ task 2).

#pragma once

#include "config.hpp"

#include <string>

namespace ca_cluster_node {

// Defined in run_ca_cluster_node_impl.hpp. main.cpp names them only as
// template arguments, so it does not need the Raft headers that define them.
struct ca_cluster_raft_types_plain;
#ifdef KYTHIRA_HAS_OPENSSL
struct ca_cluster_raft_types_tls;
#endif

// Everything from Raft node construction through shutdown; returns the
// process exit status.
template<typename Types>
auto run_ca_cluster_node(ca_cluster_node_config cfg, std::string unseal_passphrase) -> int;

// run_plain.cpp
extern template auto run_ca_cluster_node<ca_cluster_raft_types_plain>(ca_cluster_node_config,
                                                                      std::string) -> int;
#ifdef KYTHIRA_HAS_OPENSSL
// run_tls.cpp
extern template auto run_ca_cluster_node<ca_cluster_raft_types_tls>(ca_cluster_node_config,
                                                                    std::string) -> int;
#endif

}  // namespace ca_cluster_node
