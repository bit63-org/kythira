# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# The Kinesis module's tests (.kiro/specs/kinesis-compatible-streams/).
#
# Every module test carries `kinesis` and `kinesis-module`. `kinesis` alone
# also marks core suites the module builds on (record_segment_store_test),
# which rightly exist with the module off; kinesis-module.yml asserts that
# no `kinesis-module` test exists in a module-off build.

include(kythira_test_helpers)
# Test targets here compile at KYTHIRA_TEST_OPTIMIZATION's level, and so
# does every directory below this one (cmake/kythira_test_optimization.cmake).
kythira_apply_test_optimization()
find_package(Python3 REQUIRED COMPONENTS Interpreter)

# The module root, set by ../CMakeLists.txt.
set(_kinesis_dir "${KYTHIRA_KINESIS_SOURCE_DIR}/")

# Task 1, Requirement 2.2: every operation of the pinned model is
# implemented or listed in doc/unsupported.md.
add_test(NAME kinesis_model_coverage
    COMMAND "${Python3_EXECUTABLE}" "${_kinesis_dir}tools/check_coverage.py"
            "${_kinesis_dir}model/service-2.json"
            "${_kinesis_dir}implemented-operations.txt"
            "${_kinesis_dir}doc/unsupported.md")
add_test(NAME kinesis_model_coverage_checker
    COMMAND "${Python3_EXECUTABLE}" "${_kinesis_dir}tools/test_check_coverage.py")

# Task 1, Requirement 2.4: the checked-in operation table matches the model,
# so a model upgrade carries its regenerated header in the same change.
add_test(NAME kinesis_operations_up_to_date
    COMMAND "${Python3_EXECUTABLE}" "${_kinesis_dir}tools/gen_operations.py"
            "${_kinesis_dir}model/service-2.json"
            "${_kinesis_dir}include/kythira/kinesis/kinesis_operations.hpp" --check)

# Task 1: the checked-in wire evidence (evidence/README.md) is well formed,
# names only model operations, and shows each client's scenario finishing.
add_test(NAME kinesis_wire_evidence
    COMMAND "${Python3_EXECUTABLE}" "${_kinesis_dir}tests/evidence/check_evidence.py"
            "${_kinesis_dir}model/service-2.json"
            "${_kinesis_dir}tests/evidence/data")

set_tests_properties(
    kinesis_model_coverage
    kinesis_model_coverage_checker
    kinesis_operations_up_to_date
    kinesis_wire_evidence
    PROPERTIES LABELS "unit;kinesis;kinesis-module" TIMEOUT 60)

# Task 6: kinesis_gateway_node links, checks its tables, and reads its
# configuration: a complete one is printed with the secret elided, and the
# refusals name the variable (cmd/kinesis_gateway_node/config.cpp). The
# daemon is skipped in coverage builds and without folly, and so are these.
if(TARGET kinesis_gateway_node)
    add_test(NAME kinesis_gateway_node_self_test COMMAND kinesis_gateway_node --self-test)
    set(_kinesis_env
        KYTHIRA_NODE_ID=1
        "KYTHIRA_PEERS=1=http://127.0.0.1:7001,2=http://127.0.0.1:7002"
        KYTHIRA_RAFT_BIND=127.0.0.1
        KINESIS_ALLOW_PLAINTEXT=true
        KINESIS_STATIC_KEYS_FILE=/nonexistent/keys
        KINESIS_DATA_DIR=/nonexistent/data
        KINESIS_FORWARD_SECRET=0123456789abcdef0123)
    add_test(NAME kinesis_gateway_node_config
        COMMAND "${CMAKE_COMMAND}" -E env ${_kinesis_env}
                $<TARGET_FILE:kinesis_gateway_node> --check-config)
    set_tests_properties(kinesis_gateway_node_config PROPERTIES
        PASS_REGULAR_EXPRESSION "forward_secret=set\niterator_keys=derived from the forward secret\npeer_gateway 1=127.0.0.1:4567\npeer_gateway 2=127.0.0.1:4567"
        FAIL_REGULAR_EXPRESSION "0123456789abcdef0123")
    # Two voters and no secret: refused, naming the variable.
    add_test(NAME kinesis_gateway_node_config_needs_secret
        COMMAND "${CMAKE_COMMAND}" -E env ${_kinesis_env} KINESIS_FORWARD_SECRET=
                $<TARGET_FILE:kinesis_gateway_node> --check-config)
    set_tests_properties(kinesis_gateway_node_config_needs_secret PROPERTIES
        PASS_REGULAR_EXPRESSION "KINESIS_FORWARD_SECRET")
    # No TLS and no plaintext opt-in: refused.
    add_test(NAME kinesis_gateway_node_config_needs_tls
        COMMAND "${CMAKE_COMMAND}" -E env ${_kinesis_env} KINESIS_ALLOW_PLAINTEXT=false
                $<TARGET_FILE:kinesis_gateway_node> --check-config)
    set_tests_properties(kinesis_gateway_node_config_needs_tls PROPERTIES
        PASS_REGULAR_EXPRESSION "KINESIS_TLS_CERT and KINESIS_TLS_KEY are required")
    # KINESIS_AUTH (DynamoDB spec task 28): iam takes no keys file, both
    # and static need one, and anything else is named.
    add_test(NAME kinesis_gateway_node_config_auth_iam
        COMMAND "${CMAKE_COMMAND}" -E env ${_kinesis_env} KINESIS_AUTH=iam
                KINESIS_STATIC_KEYS_FILE= $<TARGET_FILE:kinesis_gateway_node> --check-config)
    set_tests_properties(kinesis_gateway_node_config_auth_iam PROPERTIES
        PASS_REGULAR_EXPRESSION "auth=iam\nstatic_keys_file=\n")
    add_test(NAME kinesis_gateway_node_config_auth_iam_no_keys
        COMMAND "${CMAKE_COMMAND}" -E env ${_kinesis_env} KINESIS_AUTH=iam
                $<TARGET_FILE:kinesis_gateway_node> --check-config)
    set_tests_properties(kinesis_gateway_node_config_auth_iam_no_keys PROPERTIES
        PASS_REGULAR_EXPRESSION "KINESIS_AUTH=iam takes no KINESIS_STATIC_KEYS_FILE")
    add_test(NAME kinesis_gateway_node_config_auth_both_needs_keys
        COMMAND "${CMAKE_COMMAND}" -E env ${_kinesis_env} KINESIS_AUTH=both
                KINESIS_STATIC_KEYS_FILE= $<TARGET_FILE:kinesis_gateway_node> --check-config)
    set_tests_properties(kinesis_gateway_node_config_auth_both_needs_keys PROPERTIES
        PASS_REGULAR_EXPRESSION "KINESIS_STATIC_KEYS_FILE")
    add_test(NAME kinesis_gateway_node_config_auth_unknown
        COMMAND "${CMAKE_COMMAND}" -E env ${_kinesis_env} KINESIS_AUTH=password
                $<TARGET_FILE:kinesis_gateway_node> --check-config)
    set_tests_properties(kinesis_gateway_node_config_auth_unknown PROPERTIES
        PASS_REGULAR_EXPRESSION "KINESIS_AUTH: static, iam or both, not 'password'")
    # Independent layers task 13: KINESIS_VOTERS lists the founding
    # voters, and a peer left out joins as an evacuation target; an id
    # outside KYTHIRA_PEERS is refused. `--admin` takes GET or POST only.
    add_test(NAME kinesis_gateway_node_config_voters
        COMMAND "${CMAKE_COMMAND}" -E env ${_kinesis_env} KYTHIRA_NODE_ID=2 KINESIS_VOTERS=1
                $<TARGET_FILE:kinesis_gateway_node> --check-config)
    set_tests_properties(kinesis_gateway_node_config_voters PROPERTIES
        PASS_REGULAR_EXPRESSION "voters=1 \\(1\\) joining")
    add_test(NAME kinesis_gateway_node_config_voters_unknown
        COMMAND "${CMAKE_COMMAND}" -E env ${_kinesis_env} KINESIS_VOTERS=1,9
                $<TARGET_FILE:kinesis_gateway_node> --check-config)
    set_tests_properties(kinesis_gateway_node_config_voters_unknown PROPERTIES
        PASS_REGULAR_EXPRESSION "KINESIS_VOTERS: 9 is not in KYTHIRA_PEERS")
    add_test(NAME kinesis_gateway_node_admin_method
        COMMAND "${CMAKE_COMMAND}" -E env ${_kinesis_env}
                $<TARGET_FILE:kinesis_gateway_node> --admin PUT evacuate)
    set_tests_properties(kinesis_gateway_node_admin_method PROPERTIES
        PASS_REGULAR_EXPRESSION "METHOD is GET or POST, not PUT")
    # Service colocation task 5: the module's settings in kythira_node,
    # filled in from the node's (cmd/kinesis_gateway_node/config.cpp).
    add_raft_completion_test(kinesis_node_config_test kinesis_node_config_test.cpp)
    target_link_libraries(kinesis_node_config_test PRIVATE kythira_kinesis_node_common)
    set_target_properties(kinesis_node_config_test PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests")
    set_tests_properties(kinesis_node_config_test PROPERTIES
        WORKING_DIRECTORY "${CMAKE_BINARY_DIR}/tests")
    set_tests_properties(
        kinesis_gateway_node_self_test
        kinesis_gateway_node_config
        kinesis_gateway_node_config_needs_secret
        kinesis_gateway_node_config_needs_tls
        kinesis_gateway_node_config_auth_iam
        kinesis_gateway_node_config_auth_iam_no_keys
        kinesis_gateway_node_config_auth_both_needs_keys
        kinesis_gateway_node_config_auth_unknown
        kinesis_gateway_node_config_voters
        kinesis_gateway_node_config_voters_unknown
        kinesis_gateway_node_admin_method
        kinesis_node_config_test
        PROPERTIES LABELS "unit;kinesis;kinesis-module" TIMEOUT 60)
endif()

# add_raft_completion_test plus the module's headers. Binaries and working
# directories go to build/tests/, which the coverage job collects test
# binaries from, as the IAM and Redis modules' do.
function(kythira_kinesis_test test_name source_file)
    add_raft_completion_test(${test_name} ${source_file})
    target_link_libraries(${test_name} PRIVATE kythira_kinesis)
    set_target_properties(${test_name} PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests")
    set_tests_properties(${test_name} PROPERTIES
        WORKING_DIRECTORY "${CMAKE_BINARY_DIR}/tests"
        LABELS "unit;kinesis;kinesis-module"
        TIMEOUT 120)
endfunction()

# kinesis-independent-layers task 7 (Requirement 15.1): the in-process
# service tests again, the same binary with its front end in each other
# role layout (KINESIS_TEST_LAYOUT, tests/kinesis_layouts.hpp): apart from
# the data layer over the real internal transport, and mixed (a replica of
# the catalog group here, the stream groups on a data node).
#
# The layouts compile once, here, rather than in every suite: the HTTPS
# listener, peer client and remote access they instantiate took
# kinesis_service_test from 1.3 GB to 4.1 GB of compiler memory as a
# header, enough to get arm64 runners killed. They are two TUs, the data
# node's gateway and listener (kinesis_layouts_node.cpp, about 4.5 GB at
# -O2) apart from the remote and hybrid access (kinesis_layouts.cpp, about
# 3 GB), since one TU holding both took 5.4 GB; the pair goes in the
# `heavy_tu` pool (top-level CMakeLists.txt).
add_library(kythira_kinesis_layouts STATIC kinesis_layouts.cpp kinesis_layouts_node.cpp)
target_link_libraries(kythira_kinesis_layouts PUBLIC kythira_kinesis kythira_test_pch)
target_precompile_headers(kythira_kinesis_layouts REUSE_FROM kythira_test_pch)
set_target_properties(kythira_kinesis_layouts PROPERTIES JOB_POOL_COMPILE heavy_tu)
function(kythira_kinesis_layout_tests test_name)
    target_link_libraries(${test_name} PRIVATE kythira_kinesis_layouts)
    foreach(layout IN ITEMS front_end_apart mixed)
        add_test(NAME ${test_name}_${layout} COMMAND ${test_name})
        set_tests_properties(${test_name}_${layout} PROPERTIES
            ENVIRONMENT "KINESIS_TEST_LAYOUT=${layout}"
            WORKING_DIRECTORY "${CMAKE_BINARY_DIR}/tests"
            LABELS "unit;kinesis;kinesis-module;kinesis-layouts"
            TIMEOUT 180)
    endforeach()
endfunction()

# Task 5: hash keys, sequence numbers, routing keys and catalog records.
kythira_kinesis_test(kinesis_catalog_test kinesis_catalog_test.cpp)
# Task 5: the stream state machine (catalog commands, counters, segment
# index, split hook, split/absorb law, snapshot restore).
kythira_kinesis_test(kinesis_stream_state_machine_test kinesis_stream_state_machine_test.cpp)
# kinesis-independent-layers task 10: the catalog's segment volume
# assignments, seeded and moved off a lost segment node by the leader.
kythira_kinesis_test(kinesis_volume_keeper_test kinesis_volume_keeper_test.cpp)

# Task 4: the front end (SigV4, JSON and CBOR, authorization, dispatch), the
# generated action table and static-key roles, and the compatibility
# profile.
kythira_kinesis_test(kinesis_front_end_test kinesis_front_end_test.cpp)
kythira_kinesis_test(kinesis_actions_test kinesis_actions_test.cpp)
kythira_kinesis_test(kinesis_compat_profile_test kinesis_compat_profile_test.cpp)

# Task 6: stream lifecycle and writes, through the front end over the
# in-process cluster.
kythira_kinesis_test(kinesis_service_test kinesis_service_test.cpp)
kythira_kinesis_layout_tests(kinesis_service_test)
# Task 7: shard iterators, the shard reader, GetShardIterator and
# GetRecords.
kythira_kinesis_test(kinesis_reads_test kinesis_reads_test.cpp)
kythira_kinesis_layout_tests(kinesis_reads_test)
# Independent layers task 2: the named data-layer queries
# (local_data_access), unreachable groups, records as stored, and the
# service over a data_access it is handed.
kythira_kinesis_test(kinesis_data_access_test kinesis_data_access_test.cpp)
# Independent layers task 6: the data-layer API, a front-end-only node over
# two layouts of data nodes, remote and hybrid access.
kythira_kinesis_test(kinesis_data_api_test kinesis_data_api_test.cpp)
# Independent layers task 7: the front-end role split off and folded back
# (both ways, and stopping at a mixed layout) under one client's writes,
# reads and leases; the mixed layout's per-call choice; no data node.
kythira_kinesis_test(kinesis_layouts_test kinesis_layouts_test.cpp)
target_link_libraries(kinesis_layouts_test PRIVATE kythira_kinesis_layouts kythira_test_support)
# Independent layers task 8: the gateway apart from the front end (the
# authenticated call, affinity, failover, trust, Lease API, EFO relay,
# drain); kinesis_layouts_test covers the gateway role's migration paths.
kythira_kinesis_test(kinesis_gateway_apart_test kinesis_gateway_apart_test.cpp)
target_link_libraries(kinesis_gateway_apart_test PRIVATE kythira_test_support)
# Independent layers tasks 11 and 12: the layer membership group's route,
# a member's client and round (announce, load, the live lists, drain), and
# core's capacity loop on the group's leader over a scripted quorum manager.
kythira_kinesis_test(kinesis_membership_test kinesis_membership_test.cpp)
target_link_libraries(kinesis_membership_test PRIVATE kythira_test_support)
# Independent layers task 17: traceparent between layers, span nesting,
# and the OTLP/JSON export, which sends with cpp-httplib.
if(httplib_FOUND)
    kythira_kinesis_test(kinesis_tracing_test kinesis_tracing_test.cpp)
    target_link_libraries(kinesis_tracing_test PRIVATE httplib::httplib)
endif()
# Independent layers task 3: which layer may call each internal route,
# and a node's check of its own layer identity at start (certificates from
# the test CA).
if(TARGET certificate_authority)
    kythira_kinesis_test(kinesis_layer_rules_test kinesis_layer_rules_test.cpp)
    target_link_libraries(kinesis_layer_rules_test PRIVATE certificate_authority)
endif()
# Both gateway tests instantiate the HTTPS listener, the peer client and
# the gateway (kinesis_gateway_layouts.hpp): about 4 GB per TU with g++-13
# -O3, so they compile in the `heavy_tu` pool.
set_target_properties(kinesis_layouts_test kinesis_gateway_apart_test
    PROPERTIES JOB_POOL_COMPILE heavy_tu)
# Independent layers task 14: every migration path between role layouts
# (gateway, front end, data evacuation, segments to volumes and back, the
# whole way to the four-way split), both ways, under a producer, a
# GetRecords consumer and an EFO consumer. The Kinesis module workflow runs
# it with the rest of the `kinesis` label on every Kinesis change. Same
# listener and gateway instantiations as kinesis_layouts_test, so heavy_tu.
kythira_kinesis_test(kinesis_migration_test kinesis_migration_test.cpp)
target_link_libraries(kinesis_migration_test PRIVATE kythira_kinesis_layouts kythira_test_support)
set_target_properties(kinesis_migration_test PROPERTIES JOB_POOL_COMPILE heavy_tu)
set_tests_properties(kinesis_migration_test PROPERTIES
    LABELS "unit;kinesis;kinesis-module;kinesis-migration"
    TIMEOUT 300)
# Task 6: forwarding proposals to the group leader (wire, HMAC) and the
# multi-raft cluster adapter.
kythira_kinesis_test(kinesis_forward_test kinesis_forward_test.cpp)
# Task 8: per-shard token buckets, leader-side write admission and the
# throttling errors on the API.
kythira_kinesis_test(kinesis_throttle_test kinesis_throttle_test.cpp)
kythira_kinesis_layout_tests(kinesis_throttle_test)
# Task 9: lease records (versions, conditions, pages, snapshots) and the
# Lease API over them.
kythira_kinesis_test(kinesis_leases_test kinesis_leases_test.cpp)
kythira_kinesis_layout_tests(kinesis_leases_test)
# Task 10: retention calls, the seal/tier/trim entries, the maintenance pass
# (trim, tier, fetch-back, eviction) and the disk guard.
kythira_kinesis_test(kinesis_retention_test kinesis_retention_test.cpp)
# Task 11: SplitShard, MergeShards and UpdateShardCount (lineage, routing,
# refusals, tiling) and the repair of an abandoned reshard.
kythira_kinesis_test(kinesis_reshard_test kinesis_reshard_test.cpp)
kythira_kinesis_layout_tests(kinesis_reshard_test)
# Task 12: UpdateStreamMode and the on-demand capacity controller.
kythira_kinesis_test(kinesis_on_demand_test kinesis_on_demand_test.cpp)
# Task 15: tags (both forms), resource policies, enhanced monitoring, the
# account calls and the Prometheus metrics.
kythira_kinesis_test(kinesis_tags_test kinesis_tags_test.cpp)
kythira_kinesis_layout_tests(kinesis_tags_test)
# Task 19: channels (catalog records, the five Channel operations, tags
# on channel ARNs, no deleting a stream that feeds a channel).
kythira_kinesis_test(kinesis_channels_test kinesis_channels_test.cpp)
kythira_kinesis_layout_tests(kinesis_channels_test)
# Task 19: channel delivery to general purpose S3 (freshness and size
# triggers, record formats, GZIP/ZSTD, the dead-letter location, parents
# before children, FAILED for a compression the node cannot write).
kythira_kinesis_test(kinesis_channel_delivery_test kinesis_channel_delivery_test.cpp)
# Task 19: assuming a channel's service execution role (SigV4 requests that
# verify server side, STS AssumeRole against a fake STS, the credential
# cache's refresh and refusal windows).
kythira_kinesis_test(kinesis_channel_role_test kinesis_channel_role_test.cpp)
# Task 19: the S3 Tables destination's building blocks (snappy, Avro
# container files, the Parquet writer, Iceberg metadata, rows, partition
# transforms, manifests and the Iceberg REST client with SigV4 or a token).
kythira_kinesis_test(kinesis_iceberg_test kinesis_iceberg_test.cpp)
# Task 19: delivering a channel into an Iceberg table through a fake REST
# catalog (appends, partitions, dedup across retries, commit conflicts,
# DLQ rows, FAILED tables). Set KINESIS_TABLES_TEST_EXPORT to export a
# table for tests/iceberg/read_exported_table.py.
kythira_kinesis_test(kinesis_channel_tables_test kinesis_channel_tables_test.cpp)
# Task 19, Requirement 18.4: encrypted channels (objects and dead letters
# sealed through the local, AWS and Kythira key providers as the execution
# role, data key reuse, refused keys, no provider, SSE-KMS mode).
kythira_kinesis_test(kinesis_channel_encryption_test kinesis_channel_encryption_test.cpp)
# Task 14: encryption at rest (the local key provider, sealed records, the
# AWS KMS adapter against a fake KMS, Start/StopStreamEncryption).
kythira_kinesis_test(kinesis_encryption_test kinesis_encryption_test.cpp)
kythira_kinesis_layout_tests(kinesis_encryption_test)
# KMS task 15: KINESIS_KMS=kythira against a fake kms.client: each caller's
# own GenerateDataKey and Decrypt, the caller TTL, producer generations.
kythira_kinesis_test(kinesis_kms_kythira_test kinesis_kms_kythira_test.cpp)
# Virtual HSM task 13: KINESIS_KMS=pkcs11 against a software token.
kythira_kinesis_test(kinesis_kms_pkcs11_test kinesis_kms_pkcs11_test.cpp)
# Task 13: enhanced fan-out (consumers, SubscribeToShard events pulled
# directly, over HTTP/1.1 chunked and, with nghttp2, over HTTP/2 through
# the nghttp2 client in tests/h2_test_client.hpp).
# Service colocation task 5: kinesis.put_records, the producer calls a
# co-located module makes without a network hop.
kythira_kinesis_test(kinesis_in_process_test kinesis_in_process_test.cpp)
kythira_kinesis_test(kinesis_fanout_test kinesis_fanout_test.cpp)
target_link_libraries(kinesis_fanout_test PRIVATE kythira_test_support)
kythira_kinesis_layout_tests(kinesis_fanout_test)
# Task 6: the gateway's HTTP surface on a real listener (API, internal
# propose and segment endpoints, health) and the peer client over plain
# HTTP and verified TLS. certificate_authority issues the test PKI.
if(TARGET certificate_authority)
    kythira_kinesis_test(kinesis_gateway_test kinesis_gateway_test.cpp)
    target_link_libraries(kinesis_gateway_test PRIVATE certificate_authority)
endif()

# The checked-in shape tables are what core's scripts/gen_aws_json_shapes.py
# (KYTHIRA_AWS_JSON_SHAPES_GENERATOR) makes of the pinned model, and the
# action table what tools/gen_kinesis_actions.py makes of the pinned service
# reference, so an upgrade carries its regenerated headers and their diff
# (Requirement 2.4).
add_test(NAME kinesis_model_header_fresh
    COMMAND "${Python3_EXECUTABLE}" "${KYTHIRA_AWS_JSON_SHAPES_GENERATOR}"
            model/service-2.json
            include/kythira/kinesis/model/kinesis_model.hpp
            --namespace kythira::kinesis::kinesis_model
            --label services/kinesis/model/service-2.json
            --check
    WORKING_DIRECTORY "${KYTHIRA_KINESIS_SOURCE_DIR}")
add_test(NAME kinesis_actions_header_fresh
    COMMAND "${Python3_EXECUTABLE}" tools/gen_kinesis_actions.py
            tools/kinesis-service-reference.json
            include/kythira/kinesis/kinesis_actions.hpp --check
    WORKING_DIRECTORY "${KYTHIRA_KINESIS_SOURCE_DIR}")
set_tests_properties(kinesis_model_header_fresh kinesis_actions_header_fresh PROPERTIES
    LABELS "unit;kinesis;kinesis-module" TIMEOUT 60)

# Task 17: the differential tool's normaliser and comparison, offline
# (no boto3, no network). The recordings themselves are replayed by the
# container scenario case.
add_test(NAME kinesis_differential_tool
    COMMAND "${Python3_EXECUTABLE}"
            "${_kinesis_dir}tests/differential/test_kinesis_differential.py")
set_tests_properties(kinesis_differential_tool PROPERTIES
    LABELS "unit;kinesis;kinesis-module" TIMEOUT 60)

kythira_scale_test_timeouts()

# Task 7: the cluster in containers (docker/), by service name only, with
# the AWS CLI v2 and boto3, under Docker or rootless Podman. Custom
# targets, not CTest entries.
add_subdirectory(docker)
