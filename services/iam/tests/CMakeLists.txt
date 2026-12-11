# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# The IAM module's tests (.kiro/specs/iam-compatible-auth/).

include(kythira_test_helpers)
# Test targets here compile at KYTHIRA_TEST_OPTIMIZATION's level, and so
# does every directory below this one (cmake/kythira_test_optimization.cmake).
kythira_apply_test_optimization()

# add_raft_completion_test plus the module's headers. Binaries and working
# directories go to build/tests/, which the coverage job collects test
# binaries from, as the Redis module's do.
function(kythira_iam_test test_name source_file)
    add_raft_completion_test(${test_name} ${source_file})
    target_link_libraries(${test_name} PRIVATE kythira_iam)
    set_target_properties(${test_name} PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests")
    set_tests_properties(${test_name} PROPERTIES
        WORKING_DIRECTORY "${CMAKE_BINARY_DIR}/tests")
endfunction()

# Every module test carries `iam` (shared with core's IAM tests: the JWT,
# OIDC and SigV4 suites) and `iam-module`, which only module tests carry;
# iam-module.yml checks that no `iam-module` test exists with the module off.

# Task 10: the policy parser and matchers, run against the policy corpus
# (corpus/README.md has the format; tasks 11 and 12 grow it).
kythira_iam_test(iam_policy_test iam_policy_test.cpp)
target_compile_definitions(iam_policy_test PRIVATE
    KYTHIRA_IAM_CORPUS_DIR="${CMAKE_CURRENT_SOURCE_DIR}/corpus")
set_tests_properties(iam_policy_test PROPERTIES LABELS "unit;iam;iam-module" TIMEOUT 120)

# Task 12: the policy evaluator, one named case per INV-EVAL-* invariant;
# its corpus cases (corpus/evaluate/) run in iam_policy_test.
kythira_iam_test(iam_evaluator_test iam_evaluator_test.cpp)
set_tests_properties(iam_evaluator_test PROPERTIES LABELS "unit;iam;iam-module" TIMEOUT 60)

# Task 13: the authorizer hook (AKIA authentication, authorization through
# evaluate(), the audit trail) and the service registry.
kythira_iam_test(iam_authorizer_test iam_authorizer_test.cpp)
set_tests_properties(iam_authorizer_test PROPERTIES LABELS "unit;iam;iam-module" TIMEOUT 60)
# An embedded read replica over the network simulator: a policy change
# reaches it within 5 s, and cut off past its bound it fails closed.
kythira_iam_test(iam_replica_test iam_replica_test.cpp)
set_tests_properties(iam_replica_test PROPERTIES LABELS "unit;iam;iam-module" TIMEOUT 120)

# Task 14: the IAM Query API's user, group, access-key and account-alias
# actions over a stand-in cluster (the AWS CLI v2 run is in docker/).
kythira_iam_test(iam_query_api_test iam_query_api_test.cpp)
# Task 16: the simulation calls are checked against corpus/evaluate/.
target_compile_definitions(iam_query_api_test PRIVATE
    KYTHIRA_IAM_CORPUS_DIR="${CMAKE_CURRENT_SOURCE_DIR}/corpus")
set_tests_properties(iam_query_api_test PROPERTIES LABELS "unit;iam;iam-module" TIMEOUT 60)

# Task 17: STS AssumeRole, GetSessionToken, GetCallerIdentity and
# GetAccessKeyInfo, and the sealed session tokens they mint, over a
# stand-in cluster with a real clock.
kythira_iam_test(iam_sts_test iam_sts_test.cpp)
set_tests_properties(iam_sts_test PROPERTIES LABELS "unit;iam;iam-module" TIMEOUT 60)

# Task 21: the Redis gateway's AUTH with ElastiCache IAM auth tokens, against
# a token botocore made (tools/gen_redis_iam_token.py) and tokens presigned
# in the test.
kythira_iam_test(iam_redis_verifier_test iam_redis_verifier_test.cpp)
set_tests_properties(iam_redis_verifier_test PROPERTIES LABELS "unit;iam;iam-module" TIMEOUT 60)

# Task 8: the IAM state machine and its secret sealing, with property tests
# that replicas and snapshot restores agree and no plaintext secret reaches
# the log or a snapshot.
kythira_iam_test(iam_state_machine_test iam_state_machine_test.cpp)
set_tests_properties(iam_state_machine_test PROPERTIES LABELS "unit;iam;iam-module" TIMEOUT 120)

# The request-parameter rules of AWS's IAM and STS API references
# (iam_validation.hpp), one case per invariant group in
# .kiro/specs/iam-compatible-auth/invariants.md.
kythira_iam_test(iam_validation_test iam_validation_test.cpp)
set_tests_properties(iam_validation_test PROPERTIES LABELS "unit;iam;iam-module" TIMEOUT 60)

# DynamoDB spec task 28: the KYTHIRA_IAM_* settings an AWS-protocol
# gateway's embedded replica reads (iam_gateway_auth.hpp). The replica's
# TLS RPC needs KYTHIRA_HAS_OPENSSL, which certificate_authority carries,
# as for the gateways that use it.
if(TARGET certificate_authority)
    kythira_iam_test(iam_gateway_auth_test iam_gateway_auth_test.cpp)
    target_link_libraries(iam_gateway_auth_test PRIVATE certificate_authority kythira_host_node_id)
    set_tests_properties(iam_gateway_auth_test PROPERTIES LABELS "unit;iam;iam-module" TIMEOUT 30)
else()
    message(STATUS "iam_gateway_auth_test: skipped (needs certificate_authority)")
endif()

# Task 9: the admin operations behind iam_node's /v1/admin/* routes, and
# the request routing, against a bare state machine.
kythira_iam_test(iam_admin_test iam_admin_test.cpp)
set_tests_properties(iam_admin_test PROPERTIES LABELS "unit;iam;iam-module" TIMEOUT 120)

# Task 9: the throwaway PKI the iam_node tests use. iam_test_certs writes it
# for the compose scenario (docker/); iam_node_test builds it in process.
if(TARGET certificate_authority)
    add_executable(iam_test_certs iam_test_certs.cpp)
    target_link_libraries(iam_test_certs PRIVATE
        kythira_iam certificate_authority kythira_host_node_id)
    target_compile_features(iam_test_certs PRIVATE cxx_std_23)
    set_target_properties(iam_test_certs PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests")
endif()

# Task 9: iam_node and kythira-iam as processes: a three-node cluster over
# mutual-TLS Raft (Beast since service-colocation task 8), a read replica, leader loss, and a member with the
# wrong unseal passphrase. Ports come from test_ports.hpp (the test fabric).
if(TARGET iam_node AND TARGET kythira-iam AND TARGET certificate_authority)
    kythira_iam_test(iam_node_test iam_node_test.cpp)
    target_link_libraries(iam_node_test PRIVATE
        kythira_test_support certificate_authority kythira_host_node_id)
    target_compile_definitions(iam_node_test PRIVATE
        IAM_NODE_PATH="$<TARGET_FILE:iam_node>"
        KYTHIRA_IAM_PATH="$<TARGET_FILE:kythira-iam>")
    add_dependencies(iam_node_test iam_node kythira-iam)
    set_tests_properties(iam_node_test PROPERTIES
        LABELS "integration;iam;iam-module" TIMEOUT 600)
else()
    message(STATUS "iam_node_test: skipped (needs iam_node, kythira-iam and certificate_authority)")
endif()

# kythira-iam keeps --timeout-secs on every step of a request
# (beast_deadline.hpp): a dial nothing answers and a node that never
# answers both end at the timeout, not at the kernel's SYN retries.
if(TARGET iam_node AND TARGET kythira-iam AND TARGET certificate_authority)
    kythira_iam_test(iam_cli_deadline_test iam_cli_deadline_test.cpp)
    target_link_libraries(iam_cli_deadline_test PRIVATE
        kythira_test_support certificate_authority kythira_host_node_id)
    target_compile_definitions(iam_cli_deadline_test PRIVATE
        IAM_NODE_PATH="$<TARGET_FILE:iam_node>"
        KYTHIRA_IAM_PATH="$<TARGET_FILE:kythira-iam>")
    add_dependencies(iam_cli_deadline_test kythira-iam)
    set_tests_properties(iam_cli_deadline_test PROPERTIES
        LABELS "unit;iam;iam-module" TIMEOUT 120)
endif()

# Service colocation task 8b: iam_node --convert-data-dir moves a member's
# plain Raft state into the IAM group's layout on the multi-raft host.
if(TARGET iam_node)
    kythira_iam_test(iam_node_convert_test iam_node_convert_test.cpp)
    target_include_directories(iam_node_convert_test PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/../cmd/iam_node")
    target_link_libraries(iam_node_convert_test PRIVATE
        kythira_test_support certificate_authority kythira_host_node_id)
    set_tests_properties(iam_node_convert_test PROPERTIES
        LABELS "unit;iam;iam-module" TIMEOUT 60)
endif()

# Task 21: the replica a front end embeds (iam_embedded_replica.hpp), in
# this process, beside three iam_node processes, checking Redis IAM auth
# tokens as policies change.
if(TARGET iam_node AND TARGET kythira-iam AND TARGET certificate_authority)
    kythira_iam_test(iam_embedded_replica_test iam_embedded_replica_test.cpp)
    target_link_libraries(iam_embedded_replica_test PRIVATE
        kythira_test_support certificate_authority kythira_host_node_id)
    target_compile_definitions(iam_embedded_replica_test PRIVATE
        IAM_NODE_PATH="$<TARGET_FILE:iam_node>"
        KYTHIRA_IAM_PATH="$<TARGET_FILE:kythira-iam>")
    add_dependencies(iam_embedded_replica_test iam_node kythira-iam)
    set_tests_properties(iam_embedded_replica_test PROPERTIES
        LABELS "integration;iam;iam-module" TIMEOUT 420)
else()
    message(STATUS "iam_embedded_replica_test: skipped (needs iam_node, kythira-iam and certificate_authority)")
endif()

# DynamoDB spec task 28: cross-account access by ARN under IAM, with a
# resource policy, end to end: three iam_node members and a
# dynamodb_gateway_node with its embedded replica, all as processes.
# dynamodb_gateway_node is defined by services/dynamodb/, which the top
# level enters after this module, so `if(TARGET ...)` cannot see it yet:
# the guard repeats the conditions services/dynamodb/cmd/CMakeLists.txt
# builds the daemon with IAM under, and a mismatch fails at generate time
# on the generator expression rather than silently dropping the test.
if(TARGET iam_node AND TARGET kythira-iam AND TARGET certificate_authority
   AND KYTHIRA_BUILD_DYNAMODB AND KCONFIG_DYNAMODB_GATEWAY_IAM
   AND KYTHIRA_FUTURE_BACKEND_AVAILABLE AND Boost_FOUND)
    kythira_iam_test(iam_dynamodb_cross_account_test iam_dynamodb_cross_account_test.cpp)
    target_link_libraries(iam_dynamodb_cross_account_test PRIVATE
        kythira_test_support certificate_authority kythira_host_node_id)
    target_compile_definitions(iam_dynamodb_cross_account_test PRIVATE
        IAM_NODE_PATH="$<TARGET_FILE:iam_node>"
        KYTHIRA_IAM_PATH="$<TARGET_FILE:kythira-iam>"
        DYNAMODB_GATEWAY_NODE_PATH="$<TARGET_FILE:dynamodb_gateway_node>")
    add_dependencies(iam_dynamodb_cross_account_test iam_node kythira-iam dynamodb_gateway_node)
    set_tests_properties(iam_dynamodb_cross_account_test PROPERTIES
        LABELS "integration;iam;iam-module;dynamodb" TIMEOUT 600)
else()
    message(STATUS "iam_dynamodb_cross_account_test: skipped (needs iam_node, kythira-iam, "
                   "certificate_authority and dynamodb_gateway_node with IAM)")
endif()

# Task 20: the Kythira CA as the identity provider, end to end. A
# ca_cluster_node issues a workload certificate and an OIDC token; iam_node
# reads the issuer's keys from that member directly and exchanges both the
# token and the certificate itself for role credentials.
if(TARGET iam_node AND TARGET kythira-iam AND TARGET certificate_authority
   AND TARGET ca_cluster_node)
    kythira_iam_test(iam_kythira_issuer_test iam_kythira_issuer_test.cpp)
    target_link_libraries(iam_kythira_issuer_test PRIVATE
        kythira_test_support certificate_authority kythira_host_node_id httplib::httplib)
    target_compile_definitions(iam_kythira_issuer_test PRIVATE
        IAM_NODE_PATH="$<TARGET_FILE:iam_node>"
        KYTHIRA_IAM_PATH="$<TARGET_FILE:kythira-iam>"
        CA_CLUSTER_NODE_PATH="$<TARGET_FILE:ca_cluster_node>")
    add_dependencies(iam_kythira_issuer_test iam_node kythira-iam ca_cluster_node)
    set_tests_properties(iam_kythira_issuer_test PROPERTIES
        LABELS "integration;iam;iam-module" TIMEOUT 420)
else()
    message(STATUS "iam_kythira_issuer_test: skipped (needs iam_node, kythira-iam, certificate_authority and ca_cluster_node)")
endif()

# Task 9: the same cluster in containers (docker/), by service name only,
# under Docker or rootless Podman. Custom targets, not CTest entries.
add_subdirectory(docker)
