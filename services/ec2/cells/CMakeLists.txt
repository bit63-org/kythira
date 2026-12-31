# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# The fleet-cells spec's tests (.kiro/specs/fleet-cells/). Entered from
# ../tests/CMakeLists.txt, so kythira_ec2_test and _ec2_dir are defined.
# Keeping the spec's tests here leaves tests/CMakeLists.txt to the open EC2
# PRs. Neither test needs antikythera's link codecs, so both run on every
# toolchain.

# Tasks 1 and 2, Requirements 1.1, 1.2, 1.5, 2.2: role sets, group
# scope, cell-scoped group IDs, the cell directory (with a property test
# against a model) and a cell's ID supply with the regional layer down.
kythira_ec2_test(ec2_cells_test "${_ec2_dir}tests/ec2_cells_test.cpp")

# Task 2, Requirements 2.1-2.3: a regional front end routing calls to two
# cells by ID, fanning describes out and paging across cells, tags split
# between cells and the regional layer, a down cell, and the carried
# principal reaching the cell's authorization.
find_package(Threads REQUIRED)
kythira_ec2_test(ec2_cell_routing_test "${_ec2_dir}tests/ec2_cell_routing_test.cpp")
target_link_libraries(ec2_cell_routing_test PRIVATE Threads::Threads)

# Task 5, Requirements 3.1-3.5: capacity summaries on the wire, fitting and
# ordering cells, stale summaries, hand-back on "no room", ClientToken
# binding, cluster placement groups, new volumes, and RunInstances through
# the dispatcher.
kythira_ec2_test(ec2_cell_router_test "${_ec2_dir}tests/ec2_cell_router_test.cpp")
