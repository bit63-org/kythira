// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// multi_raft<fabric_kv>'s per-group node<>, compiled once for the
// multi_raft fabric tests (.kiro/specs/shared-raft-instantiations/ task 4).

#include "multi_raft_bundles.hpp"

template class kythira::node<kythira::test_bundles::fabric_kv_host::group_types>;
