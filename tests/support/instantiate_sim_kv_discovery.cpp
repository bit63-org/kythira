// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// node<sim_kv_discovery>, compiled once for the bootstrap and
// membership-change tests (.kiro/specs/shared-raft-instantiations/ task 3).

#include "raft_bundles.hpp"

template class kythira::node<kythira::test_bundles::sim_kv_discovery>;
