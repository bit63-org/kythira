# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# The SNS module's tests (.kiro/specs/sns-compatible-notifications/).
#
# Every module test carries `sns` and `sns-module`. `sns` alone is kept for
# core suites the module builds on, which rightly exist with the module off;
# sns-module.yml asserts that no `sns-module` test exists in a module-off
# build.

include(kythira_test_helpers)
# Test targets here compile at KYTHIRA_TEST_OPTIMIZATION's level, and so
# does every directory below this one (cmake/kythira_test_optimization.cmake).
kythira_apply_test_optimization()
find_package(Python3 REQUIRED COMPONENTS Interpreter)

# The module root, set by ../CMakeLists.txt.
set(_sns_dir "${KYTHIRA_SNS_SOURCE_DIR}/")

# Task 1, Requirement 2.1: every operation of the pinned model is implemented
# or listed in doc/unsupported.md.
add_test(NAME sns_model_coverage
    COMMAND "${Python3_EXECUTABLE}" "${_sns_dir}tools/check_coverage.py"
            "${_sns_dir}model/service-2.json"
            "${_sns_dir}implemented-operations.txt"
            "${_sns_dir}doc/unsupported.md")
add_test(NAME sns_model_coverage_checker
    COMMAND "${Python3_EXECUTABLE}" "${_sns_dir}tools/test_check_coverage.py")

# Task 1: the checked-in operation table matches the model, so a model
# upgrade carries its regenerated header in the same change.
add_test(NAME sns_operations_up_to_date
    COMMAND "${Python3_EXECUTABLE}" "${_sns_dir}tools/gen_operations.py"
            "${_sns_dir}model/service-2.json"
            "${_sns_dir}include/kythira/sns/sns_operations.hpp" --check)

# Task 1: the checked-in wire evidence (evidence/README.md) is well formed,
# and every client's recording decodes to the same scenario.
add_test(NAME sns_wire_evidence
    COMMAND "${Python3_EXECUTABLE}" "${_sns_dir}tests/evidence/check_evidence.py"
            "${_sns_dir}model/service-2.json"
            "${_sns_dir}tests/evidence/data")

# Task 1: the real SNS HTTP deliveries (evidence/deliveries/README.md):
# headers agree with bodies and every signature verifies against the saved
# certificate. The checker's self-test signs with a throwaway key.
add_test(NAME sns_real_deliveries
    COMMAND "${Python3_EXECUTABLE}" "${_sns_dir}tests/evidence/deliveries/check_deliveries.py"
            "${_sns_dir}tests/evidence/deliveries/deliveries.json")
add_test(NAME sns_real_deliveries_checker
    COMMAND "${Python3_EXECUTABLE}" "${_sns_dir}tests/evidence/deliveries/check_deliveries.py"
            --self-test)

# Task 12: the differential tool's normaliser and comparison, offline (the
# replay against sns_node runs in sns-module.yml's client job).
add_test(NAME sns_differential_tool
    COMMAND "${Python3_EXECUTABLE}" "${_sns_dir}tests/differential/test_sns_differential.py")

# Task 1: sns_node links and runs.
add_test(NAME sns_node_self_test COMMAND sns_node --self-test)

set_tests_properties(
    sns_model_coverage
    sns_model_coverage_checker
    sns_operations_up_to_date
    sns_wire_evidence
    sns_real_deliveries
    sns_real_deliveries_checker
    sns_differential_tool
    sns_node_self_test
    PROPERTIES LABELS "unit;sns;sns-module" TIMEOUT 60)

# A C++ module test: Boost.Test through add_raft_completion_test, linked to
# the module's headers.
function(kythira_sns_test test_name source_file)
    add_raft_completion_test(${test_name} ${source_file})
    target_link_libraries(${test_name} PRIVATE kythira_sns)
    set_target_properties(${test_name} PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests")
    set_tests_properties(${test_name} PROPERTIES
        WORKING_DIRECTORY "${CMAKE_BINARY_DIR}/tests"
        LABELS "unit;sns;sns-module"
        TIMEOUT 120)
endfunction()

# Task 2: the topic state machine (topics, subscriptions, the publish log in
# the record segment store, FIFO dedup, leases with fencing, cursors and
# retry state; property tests across replicas and a snapshot restore).
kythira_sns_test(sns_topic_state_machine_test sns_topic_state_machine_test.cpp)

# Task 3, Requirements 2.2, 2.3, 3.1 and 3.2: the query inputs as the
# recorded clients send them, errors, topic ARNs and policies
# (AddPermission, RemovePermission), the compatibility switches and limits,
# and the `sns` action table; then the front end itself, with real SigV4
# through the static-key authorizer and a recording authorizer for the
# resources, condition keys and extra actions each request is checked on.
kythira_sns_test(sns_gateway_inputs_test sns_gateway_inputs_test.cpp)
kythira_sns_test(sns_front_end_test sns_front_end_test.cpp)

# Task 4, Requirements 4.1, 4.2 and 5.1-5.4: every implemented operation end
# to end through the front end and a local topic store (attributes,
# policies, tags, pages, data protection, deletion and ids that are never
# reused, confirmation tokens, endpoints, subscription attributes, and
# Publish and PublishBatch with FIFO deduplication).
kythira_sns_test(sns_service_test sns_service_test.cpp)

# Task 5, Requirement 6.2: filter policies, every operator in both scopes,
# $or, arrays, attribute data types, and the grammar and limit errors.
kythira_sns_test(sns_filter_policy_test sns_filter_policy_test.cpp)

# Task 6, Requirements 6.3 and 6.4: delivery documents rebuilt byte for byte
# from the recorded SNS deliveries, the headers SNS sends, per-protocol
# bodies, and the retry phases and DeliveryPolicy grammar.
kythira_sns_test(sns_delivery_format_test sns_delivery_format_test.cpp)
target_compile_definitions(sns_delivery_format_test PRIVATE
    SNS_DELIVERIES_JSON="${CMAKE_CURRENT_SOURCE_DIR}/evidence/deliveries/deliveries.json")

# Task 8, Requirement 8.1: a FIFO topic's archive tiered to object storage:
# upload and apply, fetch-back that never skips a segment it lacks,
# eviction, object deletion on trim and topic deletion, snapshots, and the
# SigV4 S3 client.
kythira_sns_test(sns_tiering_test sns_tiering_test.cpp)

# Task 6, Requirements 6.1 and 6.3-6.7: leased delivery workers end to end
# through the service and a real publish log: the SQS envelope and raw
# delivery, filters, HTTP headers, retries and dead-letter queues, FIFO
# order per group, pending subscriptions, throttling, lease fencing and
# drains, email with and without a relay, and confirmation messages.
kythira_sns_test(sns_delivery_test sns_delivery_test.cpp)

# Task 9, Requirement 10.1: topics spread over several groups: every
# command routed to one group, ids that name their group, and the service
# and a delivery worker over three local groups answering as one would.
kythira_sns_test(sns_topic_groups_test sns_topic_groups_test.cpp)

# Task 6, Requirements 6.3-6.5: the HTTP, SigV4 SQS and SMTP clients behind
# the delivery targets, each against a loopback server on a free port.
kythira_sns_test(sns_transports_test sns_transports_test.cpp)
# kythira_test_support: tests/test_ports.hpp.
target_link_libraries(sns_transports_test PRIVATE kythira_test_support)

# Task 7, Requirements 7.1-7.3: the recorded real SNS signatures verify
# over the strings to sign built here; generated keys, PEM round trips, and
# the keyring's rotation overlap and certificate route.
kythira_sns_test(sns_signing_test sns_signing_test.cpp)
target_compile_definitions(sns_signing_test PRIVATE
    SNS_DELIVERIES_JSON="${CMAKE_CURRENT_SOURCE_DIR}/evidence/deliveries/deliveries.json")

# Task 9: sns_node's single-node mode. Its settings and refusals, the API
# over core's Beast server with real SigV4, a subscription confirmed by
# opening its SubscribeURL unsigned, signed notifications from the delivery
# thread checked against the certificate the listener serves, the link
# route's limits, and the delivery runner.
kythira_sns_test(sns_node_test sns_node_test.cpp)
target_link_libraries(sns_node_test PRIVATE OpenSSL::SSL Threads::Threads)

# Task 9: the durable store over a multi_raft host (a fake host: proposals
# on the leader, a follower forwarding and waiting for its replica, the
# failure modes, delivery workers on a follower) and the peer wire (the
# forwarded answer, segment requests, the HMAC and its clock window).
kythira_sns_test(sns_raft_store_test sns_raft_store_test.cpp)

# Task 9, Requirement 10.2: a node without the data role. The remote store
# commits and reads through three played data nodes (one down, one lagging,
# the leader) over one real topic state; the whole API and a delivery
# worker run on it, and every named read round-trips the wire.
kythira_sns_test(sns_remote_store_test sns_remote_store_test.cpp)

# Task 9, Requirements 10.1 and 10.5: a gateway apart from front ends. The
# authenticated call's wire form, the front end's admit / handle_as split,
# and the forwarder against an in-process front end (refusals at the
# gateway, unsigned GETs passed on whole, front ends in turn, a failed call
# answered as InternalError and never sent twice).
kythira_sns_test(sns_gateway_test sns_gateway_test.cpp)

# Task 9: the module on multi_raft as whole in-process nodes over the Beast
# Raft transport: restarts that replay the Raft log over the publish log,
# three nodes answering and forwarding with one delivery per notification,
# every layer apart (a gateway, a front end and three data nodes), the data
# role moved to a joining node and back under publishing (task 10), and the
# settings a cluster refuses. Built where the module is
# (KYTHIRA_SNS_MODULE_AVAILABLE, services/sns/cmd); add_beast_test is
# tests/'s helper. In the heavy_tu pool, like the module and sns_node: it
# instantiates whole nodes, the shape that measured 10-12 GiB of compiler
# RSS for the Redis gateway's cluster tests.
if(KYTHIRA_SNS_MODULE_AVAILABLE)
    add_beast_test(sns_module_test sns_module_test.cpp)
    # sns_module.hpp calls the capacity loop's factory, defined in its own
    # unit beside the module.
    target_sources(sns_module_test PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/../cmd/sns_node/sns_delivery_capacity_docker.cpp")
    target_link_libraries(sns_module_test PRIVATE
        kythira_sns_node_common kythira_test_support Threads::Threads)
    set_target_properties(sns_module_test PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests"
        JOB_POOL_COMPILE heavy_tu)
    set_tests_properties(sns_module_test PROPERTIES
        WORKING_DIRECTORY "${CMAKE_BINARY_DIR}/tests"
        LABELS "integration;sns;sns-module" TIMEOUT 300)

    # Task 10: the whole path again, in containers under Docker and rootless
    # Podman, with a node of every layer killed on the way (docker/; its
    # targets are docker-sns-node-image and docker-sns-node-tests).
    add_subdirectory(docker)
endif()

# Task 10, Requirement 11.1: the data role's membership calls. The evacuate
# and status bodies, their refusals and random bytes, the routes, the left
# marker, and the signature over the path.
kythira_sns_test(sns_membership_test sns_membership_test.cpp)

# Task 9, Requirement 10.4: the delivery layer's capacity loop on the topic
# group's leader, against the scripted quorum manager (a sustained backlog
# or latency adds a delivery node, a quiet layer drains one through the
# member list before its machine goes, only the leader acts, other layers'
# members do not count).
kythira_sns_test(sns_delivery_capacity_test sns_delivery_capacity_test.cpp)
target_link_libraries(sns_delivery_capacity_test PRIVATE kythira_test_support)  # the mock manager

# Task 3: the checked-in action table is what tools/gen_sns_actions.py makes
# of the pinned service reference.
add_test(NAME sns_actions_up_to_date
    COMMAND "${Python3_EXECUTABLE}" "${_sns_dir}tools/gen_sns_actions.py"
            "${_sns_dir}tools/sns-service-reference.json"
            "${_sns_dir}include/kythira/sns/sns_actions.hpp" --check)
set_tests_properties(sns_actions_up_to_date PROPERTIES
    LABELS "unit;sns;sns-module" TIMEOUT 60)

kythira_scale_test_timeouts()
