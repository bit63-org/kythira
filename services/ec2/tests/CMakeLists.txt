# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# The EC2 module's tests (.kiro/specs/ec2-compatible-api/).
#
# Every module test carries `ec2` and `ec2-module`. `ec2` alone is kept for
# core suites the module builds on, which rightly exist with the module off;
# ec2-module.yml asserts that no `ec2-module` test exists in a module-off
# build.

include(kythira_test_helpers)
# Test targets here compile at KYTHIRA_TEST_OPTIMIZATION's level, and so
# does every directory below this one (cmake/kythira_test_optimization.cmake).
kythira_apply_test_optimization()
find_package(Python3 REQUIRED COMPONENTS Interpreter)

# The module root, set by ../CMakeLists.txt.
set(_ec2_dir "${KYTHIRA_EC2_SOURCE_DIR}/")

# Task 1, Requirement 2.1: every operation of the pinned model is implemented
# or listed in doc/unsupported.md.
add_test(NAME ec2_model_coverage
    COMMAND "${Python3_EXECUTABLE}" "${_ec2_dir}tools/check_coverage.py"
            "${_ec2_dir}model/service-2.json"
            "${_ec2_dir}implemented-operations.txt"
            "${_ec2_dir}doc/unsupported.md")
add_test(NAME ec2_model_coverage_checker
    COMMAND "${Python3_EXECUTABLE}" "${_ec2_dir}tools/test_check_coverage.py")

# Task 1: the checked-in operation table matches the model, so a model
# upgrade carries its regenerated header in the same change.
add_test(NAME ec2_operations_up_to_date
    COMMAND "${Python3_EXECUTABLE}" "${_ec2_dir}tools/gen_operations.py"
            "${_ec2_dir}model/service-2.json"
            "${_ec2_dir}include/kythira/ec2/model/operations.hpp" --check)

# Task 3: the action table matches the pinned Service Authorization
# Reference entry, so a reference upgrade carries its regenerated header.
add_test(NAME ec2_actions_up_to_date
    COMMAND "${Python3_EXECUTABLE}" "${_ec2_dir}tools/gen_ec2_actions.py"
            "${_ec2_dir}tools/ec2-service-reference.json"
            "${_ec2_dir}include/kythira/ec2/ec2_actions.hpp" --check)

# Task 1: the recorded wire evidence (tests/evidence/README.md) is
# well-formed, uses only model actions, and decodes to one scenario across
# every client.
add_test(NAME ec2_wire_evidence
    COMMAND "${Python3_EXECUTABLE}" "${_ec2_dir}tests/evidence/check_evidence.py"
            "${_ec2_dir}model/service-2.json"
            "${_ec2_dir}tests/evidence/data")

# Task 1: ec2_node links and runs.
add_test(NAME ec2_node_self_test COMMAND ec2_node --self-test)

set_tests_properties(
    ec2_model_coverage
    ec2_model_coverage_checker
    ec2_operations_up_to_date
    ec2_actions_up_to_date
    ec2_wire_evidence
    ec2_node_self_test
    PROPERTIES LABELS "unit;ec2;ec2-module" TIMEOUT 60)

# A C++ module test: Boost.Test through add_raft_completion_test, linked to
# the module's headers.
function(kythira_ec2_test test_name source_file)
    add_raft_completion_test(${test_name} ${source_file})
    target_link_libraries(${test_name} PRIVATE kythira_ec2)
    set_target_properties(${test_name} PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests")
    set_tests_properties(${test_name} PROPERTIES
        WORKING_DIRECTORY "${CMAKE_BINARY_DIR}/tests"
        LABELS "unit;ec2;ec2-module"
        TIMEOUT 120)
endfunction()

# Task 2, Requirement 3.1: every recorded client request through the core
# EC2 query codec (include/raft/aws_ec2_protocol.hpp), which must decode them
# all to one scenario.
kythira_ec2_test(ec2_protocol_evidence_test ec2_protocol_evidence_test.cpp)
target_compile_definitions(ec2_protocol_evidence_test PRIVATE
    KYTHIRA_EC2_EVIDENCE_DIR="${_ec2_dir}tests/evidence/data")

# Task 3, Requirements 2.2, 2.3 and 3.2-3.5: the front end (SigV4, the
# codec's errors, authorization on every resource, DryRun, encoded
# authorization messages, admission) and what it is configured with (the
# action table, throttling buckets, the aws profile).
kythira_ec2_test(ec2_front_end_test ec2_front_end_test.cpp)
kythira_ec2_test(ec2_gateway_inputs_test ec2_gateway_inputs_test.cpp)

# Task 4, Requirements 2.4 and 4.1-4.5: the catalog group (ID blocks,
# VNIs, MACs, the ClientToken index, with property tests across leader
# changes and group splits), tags, filters, paging and the region,
# zone and instance-type describes.
kythira_ec2_test(ec2_catalog_test ec2_catalog_test.cpp)
kythira_ec2_test(ec2_describe_test ec2_describe_test.cpp)
kythira_ec2_test(ec2_vpc_service_test ec2_vpc_service_test.cpp)
kythira_ec2_test(ec2_key_pairs_test ec2_key_pairs_test.cpp)
kythira_ec2_test(ec2_account_settings_test ec2_account_settings_test.cpp)
kythira_ec2_test(ec2_volumes_test ec2_volumes_test.cpp)
# Task 12: CreateSnapshot, DeleteSnapshot, DescribeSnapshots, restores,
# fast snapshot restores and CopyVolumes over a fake backend; hold refuses snapshots, the router sends them to
# khold.
kythira_ec2_test(ec2_snapshots_test ec2_snapshots_test.cpp)
# Task 12: RegisterImage, DescribeImages, DeregisterImage, launch
# permissions and image attributes; images hold their snapshots.
kythira_ec2_test(ec2_images_test ec2_images_test.cpp)
kythira_ec2_test(ec2_instance_images_test ec2_instance_images_test.cpp)
# Task 13, Requirements 5.6, 7.5, 7.7 and 7.8: the instance records
# (guarded transitions, attributes, purge, snapshots), DescribeInstances
# grouped by reservation with the network group's addresses,
# DescribeInstanceStatus from the server's health, and the attribute calls.
kythira_ec2_test(ec2_instances_test ec2_instances_test.cpp)
# Task 13, Requirement 14.2: the read-only calls of refused features
# (transit gateways, Spot, dedicated hosts, placement groups) answer empty
# lists, checked against the pinned model's shapes.
kythira_ec2_test(ec2_empty_describes_test ec2_empty_describes_test.cpp)
target_compile_definitions(ec2_empty_describes_test PRIVATE
    KYTHIRA_EC2_MODEL="${_ec2_dir}model/service-2.json")
kythira_ec2_test(ec2_kms_client_test ec2_kms_client_test.cpp)
# khold-block-service task 21, Requirement 18.3: EC2_VOLUME_BACKENDS
# (each class's backend, hold by default), the router (new volumes by
# class, the rest by the backend that holds the volume) and the volume
# group's record space per backend, version 1 still read as hold's.
kythira_ec2_test(ec2_volume_router_test ec2_volume_router_test.cpp)
# What ec2_node serves before the data layer is hosted: its settings, and
# the region describes over core's Beast server with SigV4 end to end.
find_package(Threads REQUIRED)
kythira_ec2_test(ec2_node_serve_test ec2_node_serve_test.cpp)
target_link_libraries(ec2_node_serve_test PRIVATE OpenSSL::SSL Threads::Threads)

# Tasks 1 and 4, Requirements 1.4 and 4.1: EC2 IDs render and parse through
# antikythera's proto::ec2_id (every toolchain: that header needs nothing
# newer than C++20).
kythira_ec2_test(ec2_ids_test ec2_ids_test.cpp)

# Task 7, Requirements 7.2, 7.9 and 7a: placement's spread across cells,
# spines, racks and hosts, by one call and by many; capacity first;
# MinCount / MaxCount; defaulted levels; the footprint rebuilt. Needs no
# antikythera types, so it runs on every toolchain.
kythira_ec2_test(ec2_placement_test ec2_placement_test.cpp)

# Task 10, Requirements 11.1-11.11: the network group (VPC blocks,
# subnets and their address pools, route tables, routes, associations,
# interfaces and attachments with EC2's refusals; config and map versions,
# members and convergence) and a property test across leader changes. Needs
# no antikythera types, so it runs on every toolchain.
kythira_ec2_test(ec2_network_group_test ec2_network_group_test.cpp)

# Task 17b, Requirements 20.1-20.5 and 20.8-20.10: security groups in the
# network group (rule normalisation, default groups, rules, memberships,
# quotas, frame bounds before the commit) and a property test across leader
# changes. Needs no antikythera types.
kythira_ec2_test(ec2_security_groups_test ec2_security_groups_test.cpp)

# The tests below use antikythera's link codecs, which need std::expected:
# only where the top level set KYTHIRA_EC2_FLEET (GCC 13+, Clang 19+).
if(KYTHIRA_EC2_FLEET)
    # Task 1, Requirement 1.4: antikythera's signing test vectors reproduce
    # byte for byte through the overlay port, signed with OpenSSL.
    kythira_ec2_test(ec2_proto_vectors_test ec2_proto_vectors_test.cpp)
    target_link_libraries(ec2_proto_vectors_test PRIVATE kythira_ec2_fleet)

    # antikythera cardless-host-option task 8, its Requirement 7: the
    # storage acceptance policy in the server group (each storage mode
    # against each setting, refusing new servers, cordoning servers in
    # service, the audit) and the profile switches the build pins.
    kythira_ec2_test(ec2_storage_policy_test ec2_storage_policy_test.cpp)
    target_link_libraries(ec2_storage_policy_test PRIVATE kythira_ec2_fleet)

    # Task 5, Requirements 5.1-5.4, 5.6, 5.7, 6.4, 17.1, 17.2: the server
    # group, link sessions over the real link codecs, simulated helms (with
    # the seeded exactly-once property test) and storage-role enrollment
    # through the storage CA; then the TLS 1.3 link listener end to end.
    if(TARGET certificate_authority)
        kythira_ec2_test(ec2_fleet_test ec2_fleet_test.cpp)
        target_link_libraries(ec2_fleet_test PRIVATE kythira_ec2_fleet certificate_authority)
        kythira_ec2_test(ec2_link_listener_test ec2_link_listener_test.cpp)
        target_link_libraries(ec2_link_listener_test PRIVATE kythira_ec2_fleet
            certificate_authority OpenSSL::SSL)
    else()
        message(STATUS "ec2_fleet_test, ec2_link_listener_test: skipped (needs certificate_authority)")
    endif()

    # Task 6, Requirements 5.5 and 6.1-6.4: the signing key table and
    # rotation, KMS / HSM signers checked against the table, the outbox
    # (sequence numbers, envelopes, frames, outcomes) and a property test
    # for sequence holes and reuse under leader changes.
    kythira_ec2_test(ec2_signer_test ec2_signer_test.cpp)
    target_link_libraries(ec2_signer_test PRIVATE kythira_ec2_fleet)

    # metal-host-lifecycle task 16b: host_power orders through the outbox
    # (signed HostPower frames sent as link record host_power), helm's
    # identity, service VM and sanitize reports kept per server, and the
    # JSON relay metal's helm driver calls.
    kythira_ec2_test(ec2_helm_relay_test ec2_helm_relay_test.cpp)
    target_link_libraries(ec2_helm_relay_test PRIVATE kythira_ec2_fleet boost_json)

    # Task 7, Requirements 7.1, 7.2, 7a and 16.4: the workflow record, the
    # launch workflow on simulated helms with a refusal at each step, and
    # a property test (lost proposals, leader changes, link cuts, refused
    # commands): every launch finishes or compensates, cleanly.
    kythira_ec2_test(ec2_workflow_test ec2_workflow_test.cpp)
    target_link_libraries(ec2_workflow_test PRIVATE kythira_ec2_fleet)

    # Task 13, Requirements 7.1-7.4 and 14.1: RunInstances, Stop-, Start-
    # and TerminateInstances through the front end, the launch and
    # lifecycle workflows on simulated helms (compensation, the sweep
    # that starts a lost workflow, interfaces cleaned up), and the
    # server group's storage functions.
    kythira_ec2_test(ec2_instance_lifecycle_test ec2_instance_lifecycle_test.cpp)
    target_link_libraries(ec2_instance_lifecycle_test PRIVATE kythira_ec2_fleet)

    # Task 9, Requirements 9.3-9.5 and 16.2: the volume group's committed
    # state, the adapter around antikythera's volume master (decisions
    # committed before release, lost and stale commits, the lease rule
    # after a takeover) and property tests on simulated holds: epochs only
    # grow, one lease holder at a time across leader changes and
    # failovers, no failover from a planned fleet drain.
    kythira_ec2_test(ec2_volume_master_test ec2_volume_master_test.cpp)
    target_link_libraries(ec2_volume_master_test PRIVATE kythira_ec2_fleet)

    # Task 10, Requirements 11.7, 11.9 and 11.10: VpcConfig and MapUpdate
    # built from the network group decode through antikythera's codecs, at
    # every bound and from every state a random sequence reaches.
    kythira_ec2_test(ec2_network_frames_test ec2_network_frames_test.cpp)
    target_link_libraries(ec2_network_frames_test PRIVATE kythira_ec2_fleet)

    # Task 10, Requirements 11.9-11.12: the network publisher. Members get
    # CREATE_NETWORK once and their signed VpcConfig before the MapUpdate,
    # leavers DELETE_NETWORK and no stale frames, VTEPs their TunnelPeers;
    # lost answers converge without duplicates.
    kythira_ec2_test(ec2_network_publisher_test ec2_network_publisher_test.cpp)
    target_link_libraries(ec2_network_publisher_test PRIVATE kythira_ec2_fleet)

    # Task 12a-1, Requirement 15.6: the data groups' kinds and IDs, the
    # state machine of parts (routing, snapshots whole or refused), the
    # services through the replicated stores, and the forward scheme.
    kythira_ec2_test(ec2_data_groups_test ec2_data_groups_test.cpp)
    target_link_libraries(ec2_data_groups_test PRIVATE kythira_ec2_fleet)

    # Task 12a-3c: the volume master's link side. Configs and ops reach the
    # members' outboxes signed, lease grants wait for the primary's report
    # and go on its link uncommitted, a fleet node passes on only committed
    # volume reports, storage servers register through the admin call.
    kythira_ec2_test(ec2_volume_link_test ec2_volume_link_test.cpp)
    target_link_libraries(ec2_volume_link_test PRIVATE kythira_ec2_fleet)

    # Task 12a-2a: the fleet layer over the data groups (admin calls, key
    # rotation checks, the leader's fleet pass) and the PKCS#11 Ed25519
    # signer, on a SoftHSM2 token where one is installed.
    if(TARGET certificate_authority)
        kythira_ec2_test(ec2_fleet_layer_test ec2_fleet_layer_test.cpp)
        target_link_libraries(ec2_fleet_layer_test PRIVATE kythira_ec2_fleet
            certificate_authority ${CMAKE_DL_LIBS})
    endif()
endif()

# SoftHSM2, where installed, gives the signer tests a real token.
find_library(KYTHIRA_EC2_SOFTHSM2_LIBRARY NAMES softhsm2 PATH_SUFFIXES softhsm)
find_program(KYTHIRA_EC2_SOFTHSM2_UTIL softhsm2-util)

# Tasks 12a-1 and 12a-2a: the data and fleet layers as whole in-process members over
# kythira_node's Beast Raft transport (cmd/ec2_node/ec2_module.hpp): writes
# on each member forwarded to the groups' leaders, read back on another,
# a leader stopped, every member restarted from its data directory, the
# settings a member refuses; servers registered over the admin listener,
# helm linking to another member, a command signed on the token. Built where the daemon has the data layer
# (KYTHIRA_EC2_DATA_LAYER_AVAILABLE, cmd/); add_beast_test is tests/'s
# helper, defined before this directory, and pools the compile in heavy_tu.
if(KYTHIRA_EC2_DATA_LAYER_AVAILABLE)
    add_beast_test(ec2_module_test ec2_module_test.cpp)
    target_link_libraries(ec2_module_test PRIVATE kythira_ec2_node_common
        kythira_ec2_module_stack kythira_test_support)
    set_target_properties(ec2_module_test PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests")
    set_tests_properties(ec2_module_test PROPERTIES
        WORKING_DIRECTORY "${CMAKE_BINARY_DIR}/tests"
        LABELS "integration;ec2;ec2-module" TIMEOUT 300)
endif()

foreach(t ec2_fleet_layer_test ec2_module_test)
    if(TARGET ${t} AND KYTHIRA_EC2_SOFTHSM2_LIBRARY AND KYTHIRA_EC2_SOFTHSM2_UTIL)
        target_compile_definitions(${t} PRIVATE
            KYTHIRA_SOFTHSM2_LIBRARY="${KYTHIRA_EC2_SOFTHSM2_LIBRARY}"
            KYTHIRA_SOFTHSM2_UTIL="${KYTHIRA_EC2_SOFTHSM2_UTIL}")
    endif()
endforeach()

# The controller-scale spec (.kiro/specs/ec2-controller-scale/): the scale
# harness, its CI baseline and the spec's tests, listed in ../scale/.
add_subdirectory("${_ec2_dir}scale" "${CMAKE_CURRENT_BINARY_DIR}/scale")

# The fleet-cells spec (.kiro/specs/fleet-cells/): its tests, listed in
# ../cells/.
add_subdirectory("${_ec2_dir}cells" "${CMAKE_CURRENT_BINARY_DIR}/cells")

kythira_scale_test_timeouts()
