# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# The S3 module's tests (.kiro/specs/s3-compatible-storage/).
#
# Every module test carries `s3` and `s3-module`. `s3` alone will also mark
# core suites the module builds on (the chunk store from task 2, the
# REST-XML codec from task 3), which rightly exist with the module off;
# s3-module.yml asserts that no `s3-module` test exists in a module-off
# build.

include(kythira_test_helpers)
# Test targets here compile at KYTHIRA_TEST_OPTIMIZATION's level, and so
# does every directory below this one (cmake/kythira_test_optimization.cmake).
kythira_apply_test_optimization()
find_package(Python3 REQUIRED COMPONENTS Interpreter)

# The module root, set by ../CMakeLists.txt.
set(_s3_dir "${KYTHIRA_S3_SOURCE_DIR}/")

# Task 1, Requirement 2.2: every operation of the pinned model is
# implemented or listed in doc/unsupported.md.
add_test(NAME s3_model_coverage
    COMMAND "${Python3_EXECUTABLE}" "${_s3_dir}tools/check_coverage.py"
            "${_s3_dir}model/s3-2006-03-01.json"
            "${_s3_dir}implemented-operations.txt"
            "${_s3_dir}doc/unsupported.md")
add_test(NAME s3_model_coverage_checker
    COMMAND "${Python3_EXECUTABLE}" "${_s3_dir}tools/test_check_coverage.py")

# Task 1, Requirement 2.3: the checked-in operation table matches the model,
# so a model upgrade carries its regenerated header in the same change.
add_test(NAME s3_operations_up_to_date
    COMMAND "${Python3_EXECUTABLE}" "${_s3_dir}tools/gen_operations.py"
            "${_s3_dir}model/s3-2006-03-01.json"
            "${_s3_dir}include/kythira/s3/model/operations.hpp" --check)

# Task 6, Requirement 5.1: the action table is what tools/gen_s3_actions.py
# makes of the pinned service reference, so an upgrade carries its
# regenerated header and its diff.
add_test(NAME s3_actions_up_to_date
    COMMAND "${Python3_EXECUTABLE}" "${_s3_dir}tools/gen_s3_actions.py"
            "${_s3_dir}tools/s3-service-reference.json"
            "${_s3_dir}include/kythira/s3/s3_actions.hpp" --check)

# Task 1: the checked-in wire evidence (tests/evidence/README.md) names only
# model operations, shows every scenario finishing, and matches the
# addressing and upload framing the README claims for each client.
add_test(NAME s3_wire_evidence
    COMMAND "${Python3_EXECUTABLE}" "${_s3_dir}tests/evidence/check_evidence.py"
            "${_s3_dir}model/s3-2006-03-01.json"
            "${_s3_dir}tests/evidence/data")

# Task 22: the differential tool's normaliser and comparison, offline (the
# replay against a layout runs in s3-module.yml's clients job).
add_test(NAME s3_differential_tool
    COMMAND "${Python3_EXECUTABLE}" "${_s3_dir}tests/differential/test_s3_differential.py")
set_tests_properties(s3_differential_tool PROPERTIES
    LABELS "unit;s3;s3-module" TIMEOUT 60)

# Task 22: the AWS interop bundle's pure parts, offline (the bundle itself
# runs only in s3-aws-interop.yml, on Clark's go).
add_test(NAME s3_aws_interop_tool
    COMMAND "${Python3_EXECUTABLE}" "${_s3_dir}aws-interop/test_interop.py")
set_tests_properties(s3_aws_interop_tool PROPERTIES
    LABELS "unit;s3;s3-module" TIMEOUT 60)

# Task 23: the measurement tool's arithmetic, offline (measure_layouts.sh
# runs the load by hand; the last run is in doc/layers.md).
add_test(NAME s3_measure_tool
    COMMAND "${Python3_EXECUTABLE}" "${_s3_dir}tools/measure/test_s3_measure.py")
set_tests_properties(s3_measure_tool PROPERTIES
    LABELS "unit;s3;s3-module" TIMEOUT 60)

# Task 1: s3_gateway_node links and runs. Task 16: it serves, co-located
# and split (s3_gateway_node_test.py, standard-library SigV4, openssl for
# the split layout's layer identity certificates). The daemon needs a
# future backend and Boost.Beast; without them it is not built
# (../cmd/CMakeLists.txt).
set(_s3_node_tests)
if(TARGET s3_gateway_node)
    add_test(NAME s3_gateway_node_self_test COMMAND s3_gateway_node --self-test)
    add_test(NAME s3_gateway_node_test
        COMMAND "${Python3_EXECUTABLE}" "${_s3_dir}tests/s3_gateway_node_test.py"
                $<TARGET_FILE:s3_gateway_node>)
    set(_s3_node_tests s3_gateway_node_self_test s3_gateway_node_test)
    # Task 20: every migration path both ways under load, one test per
    # path so they run side by side (s3_migration_path_test.py; skipped
    # without RocksDB, as the index then cannot run on Raft).
    set(_s3_migration_paths gateway front_end metadata blobs whole)
    foreach(_path IN LISTS _s3_migration_paths)
        add_test(NAME s3_migration_path_${_path}
            COMMAND "${Python3_EXECUTABLE}" "${_s3_dir}tests/s3_migration_path_test.py"
                    $<TARGET_FILE:s3_gateway_node> ${_path})
        set_tests_properties(s3_migration_path_${_path} PROPERTIES
            # slow: Build & Test (ci.yml) leaves these to the S3 module
            # workflow, which builds the daemon with RocksDB.
            LABELS "integration;slow;s3;s3-module"
            # Up to ten daemons; a blob move takes a minute each way.
            TIMEOUT 900)
    endforeach()
    # Co-located to four-way and back, with a reversal midway.
    set_tests_properties(s3_migration_path_whole PROPERTIES TIMEOUT 1800)

    # Task 20: the whole path again, in containers under Docker and rootless
    # Podman, with a node of every layer killed on the way (docker/; its
    # targets are docker-s3-node-image and docker-s3-node-tests).
    add_subdirectory(docker)
endif()

# Task 3: S3's route table over the core REST-XML router. Every request the
# recorded clients sent (tests/evidence/data/) must route to the operation
# the recording names. The Boost.Test lookup is tests/CMakeLists.txt's.
find_package(Boost REQUIRED COMPONENTS unit_test_framework)
add_executable(s3_routing_test s3_routing_test.cpp)
target_link_libraries(s3_routing_test PRIVATE kythira_s3 Boost::unit_test_framework)
if(TARGET boost_json)
    target_link_libraries(s3_routing_test PRIVATE boost_json)
elseif(TARGET Boost::json)
    target_link_libraries(s3_routing_test PRIVATE Boost::json)
endif()
target_compile_definitions(s3_routing_test PRIVATE
    KYTHIRA_S3_EVIDENCE_DIR_DEFAULT="${_s3_dir}tests/evidence/data")
add_test(NAME s3_routing_test COMMAND s3_routing_test)

# Task 4: the object index state machine (buckets, versioning, conditions
# in apply, copies, multipart uploads, listings, reference counts with
# grace) and its replica, snapshot and recount properties. It includes the
# persistent state machine contract (raft/types.hpp), hence the shared test
# PCH target like the other modules' state machine tests.
add_raft_completion_test(s3_index_state_machine_test s3_index_state_machine_test.cpp)
target_link_libraries(s3_index_state_machine_test PRIVATE kythira_s3)

# Task 5: the write and read path for object bytes (placement, chunking,
# write quorum, commit after durability, verified reads with repair), on
# in-memory copies and on real chunk stores.
find_package(Threads REQUIRED)
add_executable(s3_data_path_test s3_data_path_test.cpp)
target_link_libraries(s3_data_path_test PRIVATE
    kythira_s3 Boost::unit_test_framework Threads::Threads)
add_test(NAME s3_data_path_test COMMAND s3_data_path_test)

# Task 6: the actions, resources and condition keys each request asks the
# authorizer for, against the reference's operation table.
add_executable(s3_authz_test s3_authz_test.cpp)
target_link_libraries(s3_authz_test PRIVATE kythira_s3 Boost::unit_test_framework)
add_test(NAME s3_authz_test COMMAND s3_authz_test)

# Task 6: SigV4 in headers and query strings, every payload mode including
# signed and unsigned streaming bodies, refused SigV2 and SigV4a, anonymous
# requests.
add_executable(s3_auth_test s3_auth_test.cpp)
target_link_libraries(s3_auth_test PRIVATE kythira_s3 Boost::unit_test_framework)
add_test(NAME s3_auth_test COMMAND s3_auth_test)

# Task 6: Object Ownership, canned and header ACLs, ACL XML, Block Public
# Access, policy publicness, and the decision combining the authorizer,
# ACLs and anonymous access.
add_executable(s3_access_test s3_access_test.cpp)
target_link_libraries(s3_access_test PRIVATE kythira_s3 Boost::unit_test_framework)
if(TARGET boost_json)
    target_link_libraries(s3_access_test PRIVATE boost_json)
elseif(TARGET Boost::json)
    target_link_libraries(s3_access_test PRIVATE Boost::json)
endif()
add_test(NAME s3_access_test COMMAND s3_access_test)

# Task 6: browser POST uploads: the streaming multipart/form-data parser,
# the policy document and its conditions, the policy's SigV4 signature.
add_executable(s3_post_policy_test s3_post_policy_test.cpp)
target_link_libraries(s3_post_policy_test PRIVATE kythira_s3 Boost::unit_test_framework)
if(TARGET boost_json)
    target_link_libraries(s3_post_policy_test PRIVATE boost_json)
elseif(TARGET Boost::json)
    target_link_libraries(s3_post_policy_test PRIVATE Boost::json)
endif()
add_test(NAME s3_post_policy_test COMMAND s3_post_policy_test)

# Task 8: additional checksums: check values, streaming, CRC combination
# for multipart full-object checksums, composite checksums, and what a
# request's checksum headers ask for.
add_executable(s3_checksums_test s3_checksums_test.cpp)
target_link_libraries(s3_checksums_test PRIVATE kythira_s3 Boost::unit_test_framework)
if(TARGET boost_json)
    target_link_libraries(s3_checksums_test PRIVATE boost_json)
elseif(TARGET Boost::json)
    target_link_libraries(s3_checksums_test PRIVATE Boost::json)
endif()
add_test(NAME s3_checksums_test COMMAND s3_checksums_test)

# Task 11: server-side encryption: chunk sealing, the data path over sealed
# chunks, the local key provider, the SSE headers, bucket default
# encryption, and object keys for SSE-S3, SSE-KMS with bucket keys and
# SSE-C.
add_executable(s3_encryption_test s3_encryption_test.cpp)
target_link_libraries(s3_encryption_test PRIVATE
    kythira_s3 Boost::unit_test_framework Threads::Threads)
if(TARGET boost_json)
    target_link_libraries(s3_encryption_test PRIVATE boost_json)
elseif(TARGET Boost::json)
    target_link_libraries(s3_encryption_test PRIVATE Boost::json)
endif()
add_test(NAME s3_encryption_test COMMAND s3_encryption_test)

# Task 12: chunk collection with tombstones, the orphan sweep and placement
# repair, on real chunk stores and the in-process metadata layer. Like the
# service test it includes the persistent state machine contract, hence the
# shared test PCH target.
add_raft_completion_test(s3_sweeps_test s3_sweeps_test.cpp)
target_link_libraries(s3_sweeps_test PRIVATE kythira_s3)
if(TARGET boost_json)
    target_link_libraries(s3_sweeps_test PRIVATE boost_json)
elseif(TARGET Boost::json)
    target_link_libraries(s3_sweeps_test PRIVATE Boost::json)
endif()

# Task 18: the placement map in the catalog, the placement view and the
# mover that moves chunks between maps, on real chunk stores.
add_raft_completion_test(s3_placement_move_test s3_placement_move_test.cpp)
target_link_libraries(s3_placement_move_test PRIVATE kythira_s3)
if(TARGET boost_json)
    target_link_libraries(s3_placement_move_test PRIVATE boost_json)
elseif(TARGET Boost::json)
    target_link_libraries(s3_placement_move_test PRIVATE Boost::json)
endif()

# Task 24: blob nodes on metal hosts (host fields, power domains, cordons)
# and S3's half of metal's host link, on real chunk stores.
add_raft_completion_test(s3_host_link_test s3_host_link_test.cpp)
target_link_libraries(s3_host_link_test PRIVATE kythira_s3)
if(TARGET boost_json)
    target_link_libraries(s3_host_link_test PRIVATE boost_json)
elseif(TARGET Boost::json)
    target_link_libraries(s3_host_link_test PRIVATE Boost::json)
endif()

# Task 19: the live migration admin calls (placement switch, evacuation).
add_raft_completion_test(s3_migration_test s3_migration_test.cpp)
target_link_libraries(s3_migration_test PRIVATE kythira_s3)
if(TARGET boost_json)
    target_link_libraries(s3_migration_test PRIVATE boost_json)
elseif(TARGET Boost::json)
    target_link_libraries(s3_migration_test PRIVATE Boost::json)
endif()

# Task 13: lifecycle configurations (XML both ways, S3's checks, timing)
# and the lifecycle worker over the in-process metadata layer. It includes
# the persistent state machine contract, hence the shared test PCH target.
add_raft_completion_test(s3_lifecycle_test s3_lifecycle_test.cpp)
target_link_libraries(s3_lifecycle_test PRIVATE kythira_s3)
if(TARGET boost_json)
    target_link_libraries(s3_lifecycle_test PRIVATE boost_json)
elseif(TARGET Boost::json)
    target_link_libraries(s3_lifecycle_test PRIVATE Boost::json)
endif()

# Task 14: notification configurations (XML, S3's checks, the deprecated
# form), event JSON, each destination's API request, and the notification
# worker over the change log on the in-process metadata layer. It includes
# the persistent state machine contract, hence the shared test PCH target.
add_raft_completion_test(s3_notifications_test s3_notifications_test.cpp)
target_link_libraries(s3_notifications_test PRIVATE kythira_s3)
if(TARGET boost_json)
    target_link_libraries(s3_notifications_test PRIVATE boost_json)
elseif(TARGET Boost::json)
    target_link_libraries(s3_notifications_test PRIVATE Boost::json)
endif()

# Task 15: CORS and website configurations (XML both ways, S3's checks,
# rule matching, redirects, the website endpoint's HTML error pages). The
# rules headers need only the REST-XML codec.
add_executable(s3_website_rules_test s3_website_rules_test.cpp)
target_link_libraries(s3_website_rules_test PRIVATE kythira_s3 Boost::unit_test_framework)
add_test(NAME s3_website_rules_test COMMAND s3_website_rules_test)

# Task 7: the request pipeline end to end (routing, SigV4, the access check,
# bucket, object and listing handlers) over the in-process metadata layer.
# It includes the persistent state machine contract, hence the shared test
# PCH target like the index state machine test.
add_raft_completion_test(s3_service_test s3_service_test.cpp)
target_link_libraries(s3_service_test PRIVATE kythira_s3)
if(TARGET boost_json)
    target_link_libraries(s3_service_test PRIVATE boost_json)
elseif(TARGET Boost::json)
    target_link_libraries(s3_service_test PRIVATE Boost::json)
endif()
target_compile_definitions(s3_service_test PRIVATE KYTHIRA_S3_DIR_DEFAULT="${_s3_dir}")

# Task 16: roles and layouts, the internal route rules, the metadata layer
# over the wire (remote, hybrid, the pipeline on remote metadata), the
# leader-gated worker runner, outbound SigV4 calls and the daemon's
# settings. It includes the persistent state machine contract, hence the
# shared test PCH target.
add_raft_completion_test(s3_layers_test s3_layers_test.cpp)
target_link_libraries(s3_layers_test PRIVATE kythira_s3)
if(TARGET boost_json)
    target_link_libraries(s3_layers_test PRIVATE boost_json)
elseif(TARGET Boost::json)
    target_link_libraries(s3_layers_test PRIVATE Boost::json)
endif()

# Task 17: the gateway apart from the front end. The authenticated call on
# the wire, gateways verifying signatures and bodies before any front end
# sees them, prefix affinity holding a prefix's rate bucket on one front
# end, fail-over only while a call cannot have run, and the route rule
# that admits only gateways.
add_raft_completion_test(s3_gateway_test s3_gateway_test.cpp)
target_link_libraries(s3_gateway_test PRIVATE kythira_s3)
if(TARGET boost_json)
    target_link_libraries(s3_gateway_test PRIVATE boost_json)
elseif(TARGET Boost::json)
    target_link_libraries(s3_gateway_test PRIVATE Boost::json)
endif()

# Task 16a: the object index on Raft. Three metadata nodes on the
# in-process message fabric (tests/multi_raft_test_fabric.hpp) vote in one
# index group: followers forward entries and read barriers to the leader,
# a leader lost during PUTs loses no acknowledged write, workers follow
# leadership, change log cursors survive a new leader, restarted members
# keep their replicas, and a member restored from a snapshot fetches the
# change log segment it names. multi_raft needs a future backend.
if(KYTHIRA_FUTURE_BACKEND_AVAILABLE)
    add_raft_completion_test(s3_raft_metadata_test s3_raft_metadata_test.cpp)
    target_link_libraries(s3_raft_metadata_test PRIVATE kythira_s3 kythira_test_support)
    if(TARGET boost_json)
        target_link_libraries(s3_raft_metadata_test PRIVATE boost_json)
    elseif(TARGET Boost::json)
        target_link_libraries(s3_raft_metadata_test PRIVATE Boost::json)
    endif()
    set_tests_properties(s3_raft_metadata_test PROPERTIES
        LABELS "integration;s3;s3-module" TIMEOUT 300)
endif()

set_tests_properties(
    s3_model_coverage
    s3_model_coverage_checker
    s3_operations_up_to_date
    s3_wire_evidence
    ${_s3_node_tests}
    s3_routing_test
    s3_index_state_machine_test
    s3_data_path_test
    s3_actions_up_to_date
    s3_authz_test
    s3_auth_test
    s3_access_test
    s3_post_policy_test
    s3_checksums_test
    s3_encryption_test
    s3_sweeps_test
    s3_placement_move_test
    s3_host_link_test
    s3_migration_test
    s3_lifecycle_test
    s3_notifications_test
    s3_website_rules_test
    s3_service_test
    s3_layers_test
    s3_gateway_test
    PROPERTIES LABELS "unit;s3;s3-module" TIMEOUT 60)
if(TARGET s3_gateway_node)
    # Up to five daemons, certificates, and nodes stopped mid-test; the
    # metal case (task 24) waits out six placement moves of about 35 s.
    set_tests_properties(s3_gateway_node_test PROPERTIES TIMEOUT 900)
endif()

kythira_scale_test_timeouts()
