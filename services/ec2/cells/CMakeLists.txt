# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# The fleet-cells spec's tests (.kiro/specs/fleet-cells/). Entered from
# ../tests/CMakeLists.txt, so kythira_ec2_test and _ec2_dir are defined.
# Keeping the spec's tests here leaves tests/CMakeLists.txt to the open EC2
# PRs. Only the cell key test needs antikythera's codecs, and only the CA
# test needs the certificate_authority library.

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

# Task 4, Requirements 5.1, 5.3-5.5: certifying cell keys and signing the
# certificates with a root key before they are published, revocation and
# its signed list, switching a cell's signer, and rotation, including a
# one-cell deployment moving to delegated keys and back. It uses
# antikythera's cell key codecs (std::expected), so it builds only where
# the top level set KYTHIRA_EC2_FLEET.
if(KYTHIRA_EC2_FLEET)
    kythira_ec2_test(ec2_cell_keys_test "${_ec2_dir}tests/ec2_cell_keys_test.cpp")
    target_link_libraries(ec2_cell_keys_test PRIVATE kythira_ec2_fleet)
endif()

# Task 4, CA half, Requirements 6.1-6.4: a regional root issuing an
# intermediate per cell and purpose, verifiers refusing another cell's
# storage roles and accepting its VTEPs, leaf lifetimes and renewal, and
# storage role key rotation. It issues real chains, so it needs the CA.
if(TARGET certificate_authority)
    kythira_ec2_test(ec2_cell_ca_test "${_ec2_dir}tests/ec2_cell_ca_test.cpp")
    target_link_libraries(ec2_cell_ca_test PRIVATE certificate_authority)
else()
    message(STATUS "ec2_cell_ca_test: skipped (needs certificate_authority)")
endif()
