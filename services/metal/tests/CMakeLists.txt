# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# The metal module's tests (.kiro/specs/metal-host-lifecycle/).
#
# Every module test carries `metal` and `metal-module`. `metal` alone is kept
# for core suites the module builds on, which rightly exist with the module
# off; metal-module.yml asserts that no `metal-module` test exists in a
# module-off build.

include(kythira_test_helpers)

# add_raft_completion_test plus the module's headers. Binaries and working
# directories go to build/tests/, which the coverage job collects test
# binaries from, as the other modules' do.
function(kythira_metal_test test_name source_file)
    add_raft_completion_test(${test_name} ${source_file})
    target_link_libraries(${test_name} PRIVATE kythira_metal)
    set_target_properties(${test_name} PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests")
    set_tests_properties(${test_name} PROPERTIES
        WORKING_DIRECTORY "${CMAKE_BINARY_DIR}/tests")
endfunction()

# Task 1, Requirement 15.1: KYTHIRA_METAL_ROLES and the start-time check.
kythira_metal_test(metal_roles_test metal_roles_test.cpp)

# Task 1: metal_node links and runs.
add_test(NAME metal_node_self_test COMMAND metal_node --self-test)

set_tests_properties(
    metal_roles_test
    metal_node_self_test
    PROPERTIES LABELS "unit;metal;metal-module" TIMEOUT 60)

kythira_scale_test_timeouts()
