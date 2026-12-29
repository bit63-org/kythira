# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# The controller-scale spec's targets
# (.kiro/specs/ec2-controller-scale/): the spec's tests and, under
# KYTHIRA_EC2_FLEET, the scale harness driver and its CI baseline check.
# Entered from ../tests/CMakeLists.txt, so kythira_ec2_test and _ec2_dir
# are defined. Keeping the spec's tests here leaves tests/CMakeLists.txt
# to the open EC2 PRs.

# Task 11, Requirement 8: the per-cell rate limit, mass silence
# (entered, refused, alarmed, left by recovery or an operator), planned
# drains, a new leader's warming window, describe and metrics.
kythira_ec2_test(ec2_silence_tracker_test "${_ec2_dir}tests/ec2_silence_tracker_test.cpp")

# Task 6, Requirements 4.3, 4.4, 4.6: VNI quarantine until every server
# confirmed the deletion, per-VPC MACs, and DeleteVpc/CreateVpc reusing
# handles with a new incarnation.
kythira_ec2_test(ec2_handle_reuse_test "${_ec2_dir}tests/ec2_handle_reuse_test.cpp")

# Everything below uses antikythera's link codecs.
if(NOT KYTHIRA_EC2_FLEET)
    message(STATUS "ec2-controller-scale fleet targets: skipped (needs KYTHIRA_EC2_FLEET)")
    return()
endif()

find_package(Python3 REQUIRED COMPONENTS Interpreter)

# Task 1, Requirement 11: the harness driver (README.md here).
add_executable(ec2_sim_fleet ec2_sim_fleet.cpp)
target_link_libraries(ec2_sim_fleet PRIVATE kythira_ec2_fleet)
set_target_properties(ec2_sim_fleet PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests")

# Task 1: scenarios, slices and merges, JSON, the baseline world, and
# each mode against it (VPC streams, the usage stream, the silence
# brake).
kythira_ec2_test(ec2_scale_harness_test "${_ec2_dir}tests/ec2_scale_harness_test.cpp")
target_link_libraries(ec2_scale_harness_test PRIVATE kythira_ec2_fleet)

# Task 1, Requirement 11.3: CI's scale row. ci-smoke runs in seconds and
# its counts are deterministic, so baseline.json holds it to them; a
# change that moves a number on purpose records the new baseline
# (tools/scale_compare.py --update) in the same commit.
add_test(NAME ec2_scale_baseline
    COMMAND "${Python3_EXECUTABLE}" "${_ec2_dir}tools/scale_compare.py"
            --baseline "${CMAKE_CURRENT_SOURCE_DIR}/baseline.json"
            --run "$<TARGET_FILE:ec2_sim_fleet>"
            --scenario "${CMAKE_CURRENT_SOURCE_DIR}/scenarios/ci-smoke.yaml")
set_tests_properties(ec2_scale_baseline PROPERTIES
    LABELS "unit;scale;ec2;ec2-module" TIMEOUT 300)

# Task 4, Requirements 2.1-2.4 (the kythira side): antikythera's vectors
# 100-101 through the module's signer, batches closed at 4,096 frames or
# 20 ms, every trailer verified and every tampering refused, refused
# signatures keeping their batch, the single form beside the batch form.
kythira_ec2_test(ec2_batch_signer_test "${_ec2_dir}tests/ec2_batch_signer_test.cpp")
target_link_libraries(ec2_batch_signer_test PRIVATE kythira_ec2_fleet)

# Task 2, Requirements 1.1, 1.3, 1.5, 1.6: VPC stream records in
# dependency order, cuts with the coalescing window, too-big deltas
# skipped to a snapshot, snapshots in parts, one signature per delta,
# and followers that stay reference-consistent across leader changes.
kythira_ec2_test(ec2_vpc_stream_test "${_ec2_dir}tests/ec2_vpc_stream_test.cpp")
target_link_libraries(ec2_vpc_stream_test PRIVATE kythira_ec2_fleet)

# Task 3, Requirements 1.2, 1.4, 3.1-3.3, 3.5: stream references in
# outboxes (newest per server and VPC), frames for a member from its
# applied sequence, the frame store's cache and per-server token
# buckets, inline frames and FrameNotice, and moving between co-located
# and split tiers.
kythira_ec2_test(ec2_stream_refs_test "${_ec2_dir}tests/ec2_stream_refs_test.cpp")
target_link_libraries(ec2_stream_refs_test PRIVATE kythira_ec2_fleet)

# Task 5, Requirements 4.1-4.2: VTEP credentials (per-cell serials,
# reuse until renewal, rotation revoking older key epochs), revocation
# lists and their limit, and TunnelPeers retired while every peer is
# certified.
kythira_ec2_test(ec2_credentials_test "${_ec2_dir}tests/ec2_credentials_test.cpp")
target_link_libraries(ec2_credentials_test PRIVATE kythira_ec2_fleet)

# Task 10, Requirement 7: the usage stream (the module's segment log and
# the Kinesis variant), metering deltas and exactly-once totals across
# crashes, usage acknowledged after the stream write, the inventory
# digest short-circuit, and migration between Raft and the stream.
kythira_ec2_test(ec2_usage_stream_test "${_ec2_dir}tests/ec2_usage_stream_test.cpp")
target_link_libraries(ec2_usage_stream_test PRIVATE kythira_ec2_fleet)
