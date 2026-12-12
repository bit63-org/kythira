// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// node<sim_kv_catch_up>, compiled once for the peer2peer_catch_up_* tests
// (.kiro/specs/shared-raft-instantiations/ task 3).

#include "raft_bundles.hpp"

template class kythira::node<kythira::test_bundles::sim_kv_catch_up>;
