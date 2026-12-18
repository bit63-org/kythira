# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# The DynamoDB module's tests (.kiro/specs/dynamodb-compatible-api/).

include(kythira_test_helpers)
# Test targets here compile at KYTHIRA_TEST_OPTIMIZATION's level, and so
# does every directory below this one (cmake/kythira_test_optimization.cmake).
kythira_apply_test_optimization()

# dynamodb_test_fixture.hpp's constructors, which register every API's
# handlers over local_backend: compiled once here instead of in each of the
# ~20 tests that use the fixture (.kiro/specs/heavy-translation-unit-split/
# task 8 follow-up). STATIC, so a test that does not use the fixture pulls
# nothing from it.
add_library(kythira_dynamodb_test_fixture STATIC dynamodb_test_fixture.cpp)
target_link_libraries(kythira_dynamodb_test_fixture PUBLIC kythira_test_pch kythira_dynamodb)
target_precompile_headers(kythira_dynamodb_test_fixture REUSE_FROM kythira_test_pch)

# add_raft_completion_test plus the module's headers and the fixture.
# Binaries and working directories go to build/tests/, which the coverage
# job collects test binaries from, as the other modules' do.
function(kythira_dynamodb_test test_name source_file)
    add_raft_completion_test(${test_name} ${source_file})
    target_link_libraries(${test_name} PRIVATE kythira_dynamodb kythira_dynamodb_test_fixture)
    target_compile_definitions(${test_name} PRIVATE
        KYTHIRA_DYNAMODB_SOURCE_DIR="${KYTHIRA_DYNAMODB_SOURCE_DIR}")
    set_target_properties(${test_name} PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests")
    set_tests_properties(${test_name} PROPERTIES
        WORKING_DIRECTORY "${CMAKE_BINARY_DIR}/tests")
endfunction()

# Every module test carries `dynamodb` and `dynamodb-module`;
# dynamodb-module.yml checks that no `dynamodb-module` test exists with the
# module off.

# Task 1: every operation in the pinned models is implemented or listed in
# doc/unsupported.md (Requirement 2.1, 2.2), and the generated shape tables
# load into the core codec.
kythira_dynamodb_test(dynamodb_model_coverage_test dynamodb_model_coverage_test.cpp)
set_tests_properties(dynamodb_model_coverage_test PROPERTIES
    LABELS "unit;dynamodb;dynamodb-module" TIMEOUT 60)

# Task 1: every request the recorded clients sent (evidence/) frames and
# validates against the pinned model, unknown members refused
# (Requirement 2.3).
kythira_dynamodb_test(dynamodb_wire_evidence_test dynamodb_wire_evidence_test.cpp)
set_tests_properties(dynamodb_wire_evidence_test PROPERTIES
    LABELS "unit;dynamodb;dynamodb-module" TIMEOUT 60)

# Task 3: the exact decimal (vector suite, Requirement 21.2; CI runs it on
# x86-64 and arm64) and the item codec (Requirement 6).
kythira_dynamodb_test(dynamodb_decimal_test dynamodb_decimal_test.cpp)
set_tests_properties(dynamodb_decimal_test PROPERTIES
    LABELS "unit;dynamodb;dynamodb-module" TIMEOUT 60)
kythira_dynamodb_test(dynamodb_item_codec_test dynamodb_item_codec_test.cpp)
set_tests_properties(dynamodb_item_codec_test PROPERTIES
    LABELS "unit;dynamodb;dynamodb-module" TIMEOUT 60)

# Task 4: the front end (SigV4, authorization, dispatch, DescribeEndpoints),
# the generated action table and static-key roles, and the compatibility
# profile.
foreach(_ddb_test IN ITEMS dynamodb_front_end_test dynamodb_actions_test
        dynamodb_compat_profile_test)
    kythira_dynamodb_test(${_ddb_test} ${_ddb_test}.cpp)
    set_tests_properties(${_ddb_test} PROPERTIES
        LABELS "unit;dynamodb;dynamodb-module" TIMEOUT 60)
endforeach()

# Task 5: the expression language. The corpus test replays every case of
# tests/data/expression_corpus.jsonl, recorded against DynamoDB Local by
# tools/expr-corpus/record.sh, and must answer as DynamoDB Local did
# (Requirement 21.3); the fuzz test runs seeded mutations of the same
# expressions and of their binary form.
foreach(_ddb_test IN ITEMS dynamodb_expression_corpus_test dynamodb_expression_fuzz_test)
    kythira_dynamodb_test(${_ddb_test} ${_ddb_test}.cpp)
    target_compile_definitions(${_ddb_test} PRIVATE
        KYTHIRA_EXPRESSION_CORPUS="${KYTHIRA_DYNAMODB_SOURCE_DIR}/tests/data/expression_corpus.jsonl")
    set_tests_properties(${_ddb_test} PROPERTIES
        LABELS "unit;dynamodb;dynamodb-module" TIMEOUT 300)
endforeach()

# Task 6: the item state machine (conditions in apply(), versions,
# ReturnValues, splits only between item collections, the bounded drop of a
# deleted table) and the catalog with the disk guard (Requirements 7.2-7.4,
# 8.2, 20.1, 20.2), on memory_kv_engine.
foreach(_ddb_test IN ITEMS dynamodb_item_state_machine_test dynamodb_catalog_test)
    kythira_dynamodb_test(${_ddb_test} ${_ddb_test}.cpp)
    set_tests_properties(${_ddb_test} PROPERTIES
        LABELS "unit;dynamodb;dynamodb-module" TIMEOUT 60)
endforeach()

# Task 7: the control plane and single-item handlers through the front end
# on local_backend (Requirements 7.1, 8.1, 8.6, 20.2).
kythira_dynamodb_test(dynamodb_api_test dynamodb_api_test.cpp)
set_tests_properties(dynamodb_api_test PROPERTIES
    LABELS "unit;dynamodb;dynamodb-module" TIMEOUT 60)

# Task 7: dynamodb_gateway_node's configuration from the environment, and
# the gateway serving signed requests over a socket on a free port.
find_package(Threads REQUIRED)
kythira_dynamodb_test(dynamodb_gateway_test dynamodb_gateway_test.cpp)
target_link_libraries(dynamodb_gateway_test PRIVATE Threads::Threads)
# In the `heavy_tu` pool (top-level CMakeLists.txt) with
# dynamodb_raft_backend_test: Beast, asio and the whole backend in one TU.
# The two measure 4,072 and 3,927 MiB of compiler RSS under g++-13 -O2 on
# the Boost future backend, against 2,445 for the next DynamoDB test, and
# the stdexec backend multiplies TUs like these by 1.9 to 3.4x. When a
# shared header change made every DynamoDB test miss the compiler cache,
# compiling side by side they got the 16 GiB runners of the g++ arm64,
# g++-14 and stdexec full-suite legs killed mid-build.
set_target_properties(dynamodb_gateway_test PROPERTIES JOB_POOL_COMPILE heavy_tu)
set_tests_properties(dynamodb_gateway_test PROPERTIES
    LABELS "unit;dynamodb;dynamodb-module" TIMEOUT 60)

# The forward client keeps its deadline: a dial nothing answers and a peer
# that never answers both end at its timeout, plain and TLS. And a forwarded
# write whose answer was lost is answered with an error, not run again.
kythira_dynamodb_test(dynamodb_forward_link_test dynamodb_forward_link_test.cpp)
set_tests_properties(dynamodb_forward_link_test PROPERTIES
    LABELS "unit;dynamodb;dynamodb-module" TIMEOUT 60)

# dynamodb_gateway_node as a three-node cluster in one process: the daemon's
# run_cluster() on the memory engine, Raft and gateways on free loopback
# ports, requests on every node crossing the forward link (task 7). Only
# where the daemon itself builds.
if(TARGET dynamodb_gateway_node)
    # run_cluster<memory_storage>, which every test below runs, compiled
    # once here instead of in each of them: run_cluster.hpp declares it
    # `extern` (.kiro/specs/heavy-translation-unit-split/ task 5). It is
    # built in this directory, so it gets the tests' flags and optimization
    # level, and links what the tests link. Measured on clang++-18 (-O3):
    # dynamodb_gateway_cluster_test 456 s / 4.3 GiB -> 270 s / 3.0 GiB,
    # this TU 402 s / 4.2 GiB, so it stays in `heavy_tu` and so do they.
    add_library(kythira_dynamodb_run_cluster_memory OBJECT
        "${KYTHIRA_DYNAMODB_SOURCE_DIR}/cmd/dynamodb_gateway_node/run_cluster_memory.cpp")
    target_include_directories(kythira_dynamodb_run_cluster_memory PUBLIC
        "${KYTHIRA_DYNAMODB_SOURCE_DIR}/cmd/dynamodb_gateway_node")
    target_link_libraries(kythira_dynamodb_run_cluster_memory PUBLIC
        kythira_test_pch kythira_dynamodb kythira_host_node_id)
    set_target_properties(kythira_dynamodb_run_cluster_memory PROPERTIES
        JOB_POOL_COMPILE heavy_tu)
    kythira_dynamodb_test(dynamodb_gateway_cluster_test dynamodb_gateway_cluster_test.cpp)
    target_include_directories(dynamodb_gateway_cluster_test PRIVATE
        "${KYTHIRA_DYNAMODB_SOURCE_DIR}/cmd/dynamodb_gateway_node")
    # kythira_test_support: tests/test_ports.hpp.
    target_link_libraries(dynamodb_gateway_cluster_test PRIVATE
        kythira_test_support kythira_host_node_id kythira_dynamodb_run_cluster_memory)
    set_target_properties(dynamodb_gateway_cluster_test PROPERTIES JOB_POOL_COMPILE heavy_tu)
    set_tests_properties(dynamodb_gateway_cluster_test PROPERTIES
        LABELS "integration;dynamodb;dynamodb-module" TIMEOUT 300)
    # Task 27: three regions' one-node clusters over one strong host, with
    # links between regions through relays a test can cut.
    kythira_dynamodb_test(dynamodb_strong_cluster_test dynamodb_strong_cluster_test.cpp)
    target_include_directories(dynamodb_strong_cluster_test PRIVATE
        "${KYTHIRA_DYNAMODB_SOURCE_DIR}/cmd/dynamodb_gateway_node")
    target_link_libraries(dynamodb_strong_cluster_test PRIVATE
        kythira_test_support kythira_host_node_id kythira_dynamodb_run_cluster_memory)
    set_target_properties(dynamodb_strong_cluster_test PROPERTIES JOB_POOL_COMPILE heavy_tu)
    set_tests_properties(dynamodb_strong_cluster_test PROPERTIES
        LABELS "integration;dynamodb;dynamodb-module" TIMEOUT 600)
    # Independent layers task 7: the live migration operations, each on its
    # own: the held-replica refusal, joining nodes' id ranges, the merged
    # evacuation views, and four nodes in process evacuating a founding voter
    # to a joining node and back under writes.
    kythira_dynamodb_test(dynamodb_migration_test dynamodb_migration_test.cpp)
    target_include_directories(dynamodb_migration_test PRIVATE
        "${KYTHIRA_DYNAMODB_SOURCE_DIR}/cmd/dynamodb_gateway_node")
    target_link_libraries(dynamodb_migration_test PRIVATE
        kythira_test_support kythira_host_node_id kythira_dynamodb_run_cluster_memory)
    set_target_properties(dynamodb_migration_test PROPERTIES JOB_POOL_COMPILE heavy_tu)
    set_tests_properties(dynamodb_migration_test PROPERTIES
        LABELS "integration;dynamodb;dynamodb-module" TIMEOUT 900)
    # Independent layers task 6: data nodes without the segments role keep
    # their change logs in volumes on segment nodes, in process; losing a
    # segment node moves its volume to a spare while writes go on.
    kythira_dynamodb_test(dynamodb_segment_layer_test dynamodb_segment_layer_test.cpp)
    target_include_directories(dynamodb_segment_layer_test PRIVATE
        "${KYTHIRA_DYNAMODB_SOURCE_DIR}/cmd/dynamodb_gateway_node")
    target_link_libraries(dynamodb_segment_layer_test PRIVATE
        kythira_test_support kythira_host_node_id kythira_dynamodb_run_cluster_memory)
    set_target_properties(dynamodb_segment_layer_test PROPERTIES JOB_POOL_COMPILE heavy_tu)
    set_tests_properties(dynamodb_segment_layer_test PROPERTIES
        LABELS "integration;dynamodb;dynamodb-module" TIMEOUT 600)
    # Independent layers task 8: every migration path, in process, both
    # ways under a put/conditional/transaction/Streams/GSI workload.
    kythira_dynamodb_test(dynamodb_migration_paths_test dynamodb_migration_paths_test.cpp)
    target_include_directories(dynamodb_migration_paths_test PRIVATE
        "${KYTHIRA_DYNAMODB_SOURCE_DIR}/cmd/dynamodb_gateway_node")
    target_link_libraries(dynamodb_migration_paths_test PRIVATE
        kythira_test_support kythira_host_node_id kythira_dynamodb_run_cluster_memory)
    set_target_properties(dynamodb_migration_paths_test PROPERTIES JOB_POOL_COMPILE heavy_tu)
    set_tests_properties(dynamodb_migration_paths_test PROPERTIES
        LABELS "integration;dynamodb;dynamodb-module" TIMEOUT 1200)
    # Service colocation task 6: the module's settings in kythira_node, the
    # node's KYTHIRA_NODE_* filling in what the module's variables leave
    # unset.
    kythira_dynamodb_test(dynamodb_node_config_test dynamodb_node_config_test.cpp)
    target_include_directories(dynamodb_node_config_test PRIVATE
        "${KYTHIRA_DYNAMODB_SOURCE_DIR}/cmd/dynamodb_gateway_node")
    set_tests_properties(dynamodb_node_config_test PROPERTIES
        LABELS "unit;dynamodb;dynamodb-module" TIMEOUT 60)
endif()
# Task 8: Query, Scan and the batch operations at their limits (1 MB pages,
# segments, the 16 MB BatchGetItem response), and the operations corpus,
# tests/data/ops_corpus.jsonl, recorded against DynamoDB Local by
# tools/ops-corpus/record.sh, replayed through the handlers (Requirements
# 9.1, 9.2, 10.1, 10.2, 21.1).
kythira_dynamodb_test(dynamodb_query_test dynamodb_query_test.cpp)
set_tests_properties(dynamodb_query_test PROPERTIES
    LABELS "unit;dynamodb;dynamodb-module" TIMEOUT 120)
# Local secondary indexes beyond the corpus: engine entries, the item
# collection limit, ItemCollectionMetrics, drops and stored forms
# (Requirements 11.1, 11.5).
kythira_dynamodb_test(dynamodb_lsi_test dynamodb_lsi_test.cpp)
set_tests_properties(dynamodb_lsi_test PROPERTIES
    LABELS "unit;dynamodb;dynamodb-module" TIMEOUT 120)
# The Raft-hosted backend over three in-process multi_raft hosts: requests on
# any node, the catalog leader's follow-on work, range reads across a split,
# and an item group losing its leader (task 7). The in-process fabric comes
# from kythira_test_support.
kythira_dynamodb_test(dynamodb_raft_backend_test dynamodb_raft_backend_test.cpp)
target_link_libraries(dynamodb_raft_backend_test PRIVATE kythira_test_support)
# In the `heavy_tu` pool: see dynamodb_gateway_test above.
set_target_properties(dynamodb_raft_backend_test PROPERTIES JOB_POOL_COMPILE heavy_tu)
set_tests_properties(dynamodb_raft_backend_test PROPERTIES
    LABELS "integration;dynamodb;dynamodb-module" TIMEOUT 300)
# The invariants services/dynamodb/doc/invariants.md collects from the AWS
# developer guide and API reference, one case per invariant, driven through
# the front end on the local backend.
kythira_dynamodb_test(dynamodb_invariants_test dynamodb_invariants_test.cpp)
set_tests_properties(dynamodb_invariants_test PROPERTIES
    LABELS "unit;dynamodb;dynamodb-module" TIMEOUT 120)
# Transactions below the API (task 10): the validate hook, one entry's
# writes staged into one batch, and a group under core's transaction wrapper.
kythira_dynamodb_test(dynamodb_txn_test dynamodb_txn_test.cpp)
set_tests_properties(dynamodb_txn_test PROPERTIES
    LABELS "unit;dynamodb;dynamodb-module" TIMEOUT 120)
# Global secondary indexes in the item machine (task 11): entry versions,
# pending changes and their acks, and the propagation plan.
kythira_dynamodb_test(dynamodb_gsi_test dynamodb_gsi_test.cpp)
set_tests_properties(dynamodb_gsi_test PROPERTIES
    LABELS "unit;dynamodb;dynamodb-module" TIMEOUT 120)
# Capacity (task 12): token buckets per table, index and partition key,
# throttling on by default and its switch, and AWS's consumed-capacity
# formulas.
kythira_dynamodb_test(dynamodb_capacity_test dynamodb_capacity_test.cpp)
set_tests_properties(dynamodb_capacity_test PROPERTIES
    LABELS "unit;dynamodb;dynamodb-module" TIMEOUT 120)
# Time to live (task 13): UpdateTimeToLive and DescribeTimeToLive, the
# hourly limit and its switch, and the sweeper.
kythira_dynamodb_test(dynamodb_ttl_test dynamodb_ttl_test.cpp)
set_tests_properties(dynamodb_ttl_test PROPERTIES
    LABELS "unit;dynamodb;dynamodb-module" TIMEOUT 120)
# PartiQL (task 14): ExecuteStatement, BatchExecuteStatement and
# ExecuteTransaction with DynamoDB Local's answers.
kythira_dynamodb_test(dynamodb_partiql_test dynamodb_partiql_test.cpp)
set_tests_properties(dynamodb_partiql_test PROPERTIES
    LABELS "unit;dynamodb;dynamodb-module" TIMEOUT 120)
# The change log (task 15): records, stream lineage across splits and
# merges, restart, and a snapshot install that fetches the active segment.
kythira_dynamodb_test(dynamodb_change_log_test dynamodb_change_log_test.cpp)
set_tests_properties(dynamodb_change_log_test PROPERTIES
    LABELS "unit;dynamodb;dynamodb-module" TIMEOUT 120)
# DynamoDB Streams (task 16): StreamSpecification, the four Streams
# actions with DynamoDB Local's answers, view types, retention.
kythira_dynamodb_test(dynamodb_streams_test dynamodb_streams_test.cpp)
set_tests_properties(dynamodb_streams_test PROPERTIES
    LABELS "unit;dynamodb;dynamodb-module" TIMEOUT 120)
# Backups and restore (task 18): the five actions, the worker, the object
# layout and the stores.
kythira_dynamodb_test(dynamodb_backup_test dynamodb_backup_test.cpp)
# kythira_test_support: tests/mock_object_store.hpp.
target_link_libraries(dynamodb_backup_test PRIVATE kythira_test_support)
set_tests_properties(dynamodb_backup_test PROPERTIES
    LABELS "unit;dynamodb;dynamodb-module" TIMEOUT 120)
# Point-in-time recovery (task 19): the three actions, the archive, bases,
# the window, and restores to chosen times.
kythira_dynamodb_test(dynamodb_pitr_test dynamodb_pitr_test.cpp)
set_tests_properties(dynamodb_pitr_test PROPERTIES
    LABELS "unit;dynamodb;dynamodb-module" TIMEOUT 120)
# Table keys (.kiro/specs/kms-compatible-api/ task 16): SSESpecification
# on CreateTable, UpdateTable and restores over a fake key provider, the
# owned key default, SSEDescription, re-wrapping, the previous provider,
# catalog format 13, and the KYTHIRA_DYNAMODB_KMS settings.
kythira_dynamodb_test(dynamodb_table_keys_test dynamodb_table_keys_test.cpp)
set_tests_properties(dynamodb_table_keys_test PROPERTIES
    LABELS "unit;dynamodb;dynamodb-module" TIMEOUT 60)
# Item sealing (KMS task 16): sealed values, the key ring, the item
# state machine sealing what a sealed command writes, a replica without
# the key, re-sealing, and the command format.
kythira_dynamodb_test(dynamodb_item_sealing_test dynamodb_item_sealing_test.cpp)
set_tests_properties(dynamodb_item_sealing_test PROPERTIES
    LABELS "unit;dynamodb;dynamodb-module" TIMEOUT 60)
# Exports and imports (task 20): the formats (Ion, CSV, gzip, zstd, MD5),
# full, point-in-time and incremental exports, imports of each format.
kythira_dynamodb_test(dynamodb_export_import_test dynamodb_export_import_test.cpp)
set_tests_properties(dynamodb_export_import_test PROPERTIES
    LABELS "unit;dynamodb;dynamodb-module" TIMEOUT 120)
# Bulk put (task 20): conditions, reports, the rate limit, resume, cancel.
kythira_dynamodb_test(dynamodb_bulk_put_test dynamodb_bulk_put_test.cpp)
set_tests_properties(dynamodb_bulk_put_test PROPERTIES
    LABELS "unit;dynamodb;dynamodb-module" TIMEOUT 120)
# Resource policies and Contributor Insights (task 21): the calls,
# revisions, what the authorizer is handed, the counters and the report.
kythira_dynamodb_test(dynamodb_policy_insights_test dynamodb_policy_insights_test.cpp)
set_tests_properties(dynamodb_policy_insights_test PROPERTIES
    LABELS "unit;dynamodb;dynamodb-module" TIMEOUT 120)
# Vector indexes and SearchVectors (task 26): definitions, updates and the
# worker, the distance functions, partitions, filters, projections.
kythira_dynamodb_test(dynamodb_vector_test dynamodb_vector_test.cpp)
set_tests_properties(dynamodb_vector_test PROPERTIES
    LABELS "unit;dynamodb;dynamodb-module" TIMEOUT 120)
# Global tables (task 22): replicas in linked in-process clusters,
# backfill, both directions, last-writer-wins under clock skew, a
# three-region mesh, deletion, statuses and refusals.
kythira_dynamodb_test(dynamodb_global_table_test dynamodb_global_table_test.cpp)
set_tests_properties(dynamodb_global_table_test PROPERTIES
    LABELS "unit;dynamodb;dynamodb-module" TIMEOUT 120)
# Multi-region strong consistency (task 27): the strong catalog's ids and
# the backend that routes each call to the host owning its table.
kythira_dynamodb_test(dynamodb_strong_test dynamodb_strong_test.cpp)
set_tests_properties(dynamodb_strong_test PROPERTIES
    LABELS "unit;dynamodb;dynamodb-module" TIMEOUT 120)
# Kinesis streaming destinations (task 17): the four actions, the
# publisher's record format, order and resends, and the SigV4 sink.
# The forward link and the Kinesis destination's POST keep their deadline
# on every step (beast_deadline.hpp): a dial nothing answers and a peer that
# never answers both end at the deadline, not at the kernel's SYN retries.
kythira_dynamodb_test(dynamodb_peer_deadline_test dynamodb_peer_deadline_test.cpp)
target_link_libraries(dynamodb_peer_deadline_test PRIVATE kythira_test_support Threads::Threads)
set_tests_properties(dynamodb_peer_deadline_test PROPERTIES
    LABELS "unit;dynamodb;dynamodb-module" TIMEOUT 60)
kythira_dynamodb_test(dynamodb_kinesis_destination_test dynamodb_kinesis_destination_test.cpp)
set_tests_properties(dynamodb_kinesis_destination_test PROPERTIES
    LABELS "unit;dynamodb;dynamodb-module" TIMEOUT 120)
kythira_dynamodb_test(dynamodb_ops_corpus_test dynamodb_ops_corpus_test.cpp)
target_compile_definitions(dynamodb_ops_corpus_test PRIVATE
    KYTHIRA_OPS_CORPUS="${KYTHIRA_DYNAMODB_SOURCE_DIR}/tests/data/ops_corpus.jsonl")
set_tests_properties(dynamodb_ops_corpus_test PROPERTIES
    LABELS "unit;dynamodb;dynamodb-module" TIMEOUT 120)

# The checked-in shape tables are what core's scripts/gen_aws_json_shapes.py
# (KYTHIRA_AWS_JSON_SHAPES_GENERATOR) makes of the pinned models, so a model
# upgrade carries its regenerated tables and their diff (Requirement 2.4).
# tools/regen_models.sh writes them; these run the same commands with
# --check. Skipped when configure found no Python, like core's
# aws_json_fixture_model_fresh.
if(Python3_EXECUTABLE)
foreach(_ddb_model IN ITEMS dynamodb dynamodbstreams)
    add_test(NAME ${_ddb_model}_model_header_fresh
        COMMAND ${Python3_EXECUTABLE} "${KYTHIRA_AWS_JSON_SHAPES_GENERATOR}"
            model/${_ddb_model}-2012-08-10.json
            include/kythira/dynamodb/model/${_ddb_model}_model.hpp
            --namespace kythira::dynamodb::${_ddb_model}_model
            --label services/dynamodb/model/${_ddb_model}-2012-08-10.json
            --check
        WORKING_DIRECTORY "${KYTHIRA_DYNAMODB_SOURCE_DIR}")
    set_tests_properties(${_ddb_model}_model_header_fresh PROPERTIES
        LABELS "unit;dynamodb;dynamodb-module" TIMEOUT 60)
endforeach()
# The action table is what tools/gen_dynamodb_actions.py makes of the pinned
# service reference.
add_test(NAME dynamodb_actions_header_fresh
    COMMAND ${Python3_EXECUTABLE} tools/gen_dynamodb_actions.py
        tools/dynamodb-service-reference.json
        include/kythira/dynamodb/dynamodb_actions.hpp --check
    WORKING_DIRECTORY "${KYTHIRA_DYNAMODB_SOURCE_DIR}")
set_tests_properties(dynamodb_actions_header_fresh PROPERTIES
    LABELS "unit;dynamodb;dynamodb-module" TIMEOUT 60)
# The recorded expression corpus is the case list cases.py makes, so an
# edited case is re-recorded with it.
add_test(NAME dynamodb_expression_corpus_fresh
    COMMAND ${Python3_EXECUTABLE} tools/expr-corpus/cases.py --check
        tests/data/expression_corpus.jsonl
    WORKING_DIRECTORY "${KYTHIRA_DYNAMODB_SOURCE_DIR}")
set_tests_properties(dynamodb_expression_corpus_fresh PROPERTIES
    LABELS "unit;dynamodb;dynamodb-module" TIMEOUT 60)
endif()

kythira_scale_test_timeouts()
