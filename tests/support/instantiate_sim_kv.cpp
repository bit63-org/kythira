// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// node<sim_kv>, compiled once for every test that uses the bundle
// (.kiro/specs/shared-raft-instantiations/ Component 2).

#include "raft_bundles.hpp"

template class kythira::node<kythira::test_bundles::sim_kv>;
