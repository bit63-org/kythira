# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# redis_gateway_node — the Redis-compatible cache daemon
# (.kiro/specs/redis-compatible-kv/ task 10).
#
# Gated on CONFIG_REDIS_GATEWAY (services/redis/Kconfig) by the top-level
# CMakeLists.txt, which enters services/redis/ only with it on, so a build
# with the gateway off has no target here at all (Requirement 18.1). Not in
# any install target: like multi_raft_node it is run from the build tree and
# from the container images under services/redis/docker/.

if(NOT Boost_FOUND OR NOT OpenSSL_FOUND)
    message(STATUS "redis_gateway_node: skipped (needs Boost and OpenSSL)")
    return()
endif()

# One multi_raft stack per translation unit — cmd/multi_raft_node's lesson:
# run_cbor*.cpp and run_json.cpp each instantiate one serving stack
# (redis_serving.hpp), the *_group_*.cpp files one group host each;
# run_cbor_node.cpp and main.cpp none.
#
# .kiro/specs/heavy-translation-unit-split/ task 4 sorts them by who uses
# them and by what they cost, because the heavy_tu pool compiles its
# members one at a time:
#   - _REDIS_GATEWAY_SHARED_STACKS: the CBOR wire's stacks and group hosts.
#     The daemon's CBOR host IS kythira_node's host (serving_factories.hpp
#     checks it), so kythira_redis_module links these same objects instead
#     of compiling five files of its own that instantiated exactly the same
#     code (about 21 min of a cold clang++-18 build, 40 under g++-13
#     stdexec: inventory-2026-12-11.md beside that spec). Pooled.
#   - _REDIS_GATEWAY_SHARED_HEAVY: layer_capacity_docker.cpp and, with
#     CONFIG_REDIS_GATEWAY_IAM, iam_auth.cpp (the IAM replica's Raft stack,
#     8.9 GiB under g++-13 stdexec); both targets compiled each of them
#     before, with the same definitions. Pooled.
#   - _REDIS_GATEWAY_SHARED_LIGHT: config.cpp, the option table and its
#     parsers, shared the same way. Outside the pool.
#   - _REDIS_GATEWAY_DAEMON_STACKS: what only the daemon has, the JSON
#     wire's stack and group hosts and run_cbor_node.cpp (3.2 GiB under
#     g++-13 stdexec). Pooled.
#   - main.cpp: option parsing and process setup only. Outside the pool.
set(_REDIS_GATEWAY_SHARED_STACKS
    run_cbor.cpp
    run_cbor_file.cpp
    membership_group_cbor.cpp
    catalog_group_cbor.cpp
)
set(_REDIS_GATEWAY_SHARED_HEAVY layer_capacity_docker.cpp)
set(_REDIS_GATEWAY_SHARED_LIGHT config.cpp)
set(_REDIS_GATEWAY_DAEMON_STACKS
    run_cbor_node.cpp
    run_json.cpp
    membership_group_json.cpp
    catalog_group_json.cpp
)
# Every source, for the snapshot variant below, which compiles all of them
# again with its own definitions.
set(_REDIS_GATEWAY_SOURCES
    main.cpp
    ${_REDIS_GATEWAY_SHARED_LIGHT}
    ${_REDIS_GATEWAY_SHARED_STACKS}
    ${_REDIS_GATEWAY_SHARED_HEAVY}
    ${_REDIS_GATEWAY_DAEMON_STACKS}
)

# IAM authentication (.kiro/specs/iam-compatible-auth/ task 21): the
# composition root wires in the IAM module's embedded replica and verifier.
# Without CONFIG_REDIS_GATEWAY_IAM the daemon has no IAM code and no
# KYTHIRA_IAM_* variables (checked by redis_gateway_node_iam_switch below).
set(_REDIS_GATEWAY_IAM OFF)
if(KCONFIG_REDIS_GATEWAY_IAM AND KYTHIRA_BUILD_IAM AND TARGET certificate_authority)
    set(_REDIS_GATEWAY_IAM ON)
endif()
# persistent-state-machine task 7: KYTHIRA_CACHE_PERSISTENCE=engine keeps
# values in a RocksDB database per node. Its stack is one more translation
# unit, built only when Kconfig asks, so other builds never compile or link
# RocksDB.
if(KCONFIG_REDIS_GATEWAY_ENGINE AND NOT TARGET raft_rocksdb_engine)
    message(FATAL_ERROR
        "CONFIG_REDIS_GATEWAY_ENGINE needs CONFIG_ENGINE_ROCKSDB and the vcpkg feature rocksdb")
endif()

# What the daemon and the kythira_node module share: the include path,
# the libraries, and the Kconfig choices, which change the state machine's
# snapshot format and so must match on every node of a cluster.
function(_kythira_redis_gateway_settings target scope)
    target_include_directories(${target} ${scope}
        "${CMAKE_CURRENT_SOURCE_DIR}"
        # No tests/: the transport handles and the Types bundle come from the
        # public <raft/multi_raft_transport_handles.hpp>.
    )
    target_link_libraries(${target} ${scope}
        kythira_redis       # <kythira/redis/...> and the core headers
        network_simulator   # the future backend (and Folly where found), Boost::system/thread
        boost_json
        OpenSSL::SSL
        OpenSSL::Crypto
        kythira_host_node_id   # KYTHIRA_NODE_ID_KIND
    )
    target_compile_definitions(${target} ${scope} KYTHIRA_BENCH_HAS_BEAST)
    target_compile_features(${target} ${scope} cxx_std_23)
endfunction()

# The Kconfig-selected build: CONFIG_REDIS_GATEWAY_TRANSACTIONS wraps the KV
# state machine for cross-shard transactions (.kiro/specs/
# multi-raft-transactions/ task 9), CONFIG_REDIS_GATEWAY_SNAPSHOT_ISOLATION
# adds a multi-versioned KV and a timestamp oracle group (task 14), each
# off unless Kconfig turns it on explicitly; CONFIG_REDIS_GATEWAY_BLOCKING
# (on by default) accepts the blocking list commands (redis-general-data-
# types task 24), CONFIG_REDIS_GATEWAY_SCRIPTING (on by default) the
# scripting commands (task 26) and CONFIG_REDIS_GATEWAY_PUBSUB (on by
# default) pub/sub (task 29), CONFIG_REDIS_GATEWAY_JSON (on by default)
# the JSON commands (task 49), CONFIG_REDIS_GATEWAY_PROBABILISTIC (on by
# default) the probabilistic types (task 50); IAM and the engine stack as
# above.
function(_kythira_redis_gateway_kconfig target scope)
    # CONFIG_REDIS_GATEWAY_DATA_TYPES (redis-general-data-types
    # Requirement 37.1, default y): off, the gateway serves only the
    # commands from before that spec. A negative define, so targets built
    # outside Kconfig (the chaos images' variant) keep the data types.
    if(DEFINED KCONFIG_REDIS_GATEWAY_DATA_TYPES AND NOT KCONFIG_REDIS_GATEWAY_DATA_TYPES)
        target_compile_definitions(${target} ${scope} KYTHIRA_REDIS_GATEWAY_NO_DATA_TYPES)
    endif()
    if(KCONFIG_REDIS_GATEWAY_TRANSACTIONS)
        target_compile_definitions(${target} ${scope} KYTHIRA_REDIS_GATEWAY_TRANSACTIONS)
    endif()
    if(KCONFIG_REDIS_GATEWAY_SNAPSHOT_ISOLATION)
        target_compile_definitions(${target} ${scope} KYTHIRA_REDIS_GATEWAY_SNAPSHOT_ISOLATION)
    endif()
    if(KCONFIG_REDIS_GATEWAY_BLOCKING)
        target_compile_definitions(${target} ${scope} KYTHIRA_REDIS_GATEWAY_BLOCKING)
    endif()
    if(KCONFIG_REDIS_GATEWAY_SCRIPTING)
        target_compile_definitions(${target} ${scope} KYTHIRA_REDIS_GATEWAY_SCRIPTING)
    endif()
    if(KCONFIG_REDIS_GATEWAY_PUBSUB)
        target_compile_definitions(${target} ${scope} KYTHIRA_REDIS_GATEWAY_PUBSUB)
    endif()
    if(KCONFIG_REDIS_GATEWAY_JSON)
        target_compile_definitions(${target} ${scope} KYTHIRA_REDIS_GATEWAY_JSON)
    endif()
    if(KCONFIG_REDIS_GATEWAY_PROBABILISTIC)
        target_compile_definitions(${target} ${scope} KYTHIRA_REDIS_GATEWAY_PROBABILISTIC)
    endif()
    # CONFIG_REDIS_MIGRATION (redis-migration-tooling Requirement 16.1).
    if(KCONFIG_REDIS_MIGRATION)
        target_compile_definitions(${target} ${scope} KYTHIRA_REDIS_GATEWAY_MIGRATION)
    endif()
    if(KCONFIG_REDIS_GATEWAY_REPLICATED_ACL)
        target_compile_definitions(${target} ${scope} KYTHIRA_REDIS_GATEWAY_REPLICATED_ACL)
    endif()
    if(KCONFIG_REDIS_GATEWAY_CLUSTER)
        target_compile_definitions(${target} ${scope} KYTHIRA_REDIS_GATEWAY_CLUSTER)
    endif()
    if(KCONFIG_REDIS_CLUSTER_MEMBER)
        target_compile_definitions(${target} ${scope} KYTHIRA_REDIS_CLUSTER_MEMBER)
    endif()
    if(_REDIS_GATEWAY_IAM)
        target_compile_definitions(${target} ${scope} KYTHIRA_REDIS_GATEWAY_IAM)
        # kythira_iam is defined by services/iam/, which the top level
        # enters after this module; CMake resolves the name when it
        # generates. certificate_authority carries KYTHIRA_HAS_OPENSSL,
        # which the IAM replica's TLS RPC headers need, as for iam_node.
        target_link_libraries(${target} ${scope} kythira_iam certificate_authority)
    endif()
    if(KCONFIG_REDIS_GATEWAY_ENGINE)
        target_compile_definitions(${target} ${scope} KYTHIRA_REDIS_GATEWAY_ENGINE)
        target_link_libraries(${target} ${scope} raft_rocksdb_engine)
    endif()
endfunction()

# What the daemon and the module share, compiled once with the Kconfig
# choices both of them carry. OBJECT libraries, so their objects go
# straight into redis_gateway_node and into kythira_redis_module's archive
# (and through it, whole-archive, into kythira_node) exactly as when each
# target listed its own files.
add_library(redis_gateway_shared_stacks OBJECT ${_REDIS_GATEWAY_SHARED_STACKS}
                                               ${_REDIS_GATEWAY_SHARED_HEAVY})
if(_REDIS_GATEWAY_IAM)
    target_sources(redis_gateway_shared_stacks PRIVATE iam_auth.cpp)
endif()
if(KCONFIG_REDIS_GATEWAY_ENGINE)
    target_sources(redis_gateway_shared_stacks PRIVATE run_cbor_engine.cpp)
endif()
add_library(redis_gateway_shared_light OBJECT ${_REDIS_GATEWAY_SHARED_LIGHT})
# What only the daemon has.
add_library(redis_gateway_node_stacks OBJECT ${_REDIS_GATEWAY_DAEMON_STACKS})
foreach(_part redis_gateway_shared_stacks redis_gateway_shared_light redis_gateway_node_stacks)
    _kythira_redis_gateway_settings(${_part} PRIVATE)
    _kythira_redis_gateway_kconfig(${_part} PRIVATE)
endforeach()
set_target_properties(redis_gateway_shared_stacks redis_gateway_node_stacks PROPERTIES
    JOB_POOL_COMPILE heavy_tu)

add_executable(redis_gateway_node main.cpp)
_kythira_redis_gateway_settings(redis_gateway_node PRIVATE)
_kythira_redis_gateway_kconfig(redis_gateway_node PRIVATE)
target_link_libraries(redis_gateway_node PRIVATE
    redis_gateway_node_stacks
    redis_gateway_shared_stacks
    redis_gateway_shared_light
)
set_target_properties(redis_gateway_node PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}"
)

# The snapshot-isolation variant for the transaction chaos image
# (.kiro/specs/multi-raft-transactions/ task 15), whatever Kconfig selects
# for redis_gateway_node above: services/redis/docker/txn-chaos/Dockerfile
# copies it.
# EXCLUDE_FROM_ALL, so only that image's target pays for its compile.
add_executable(redis_gateway_node_snapshot EXCLUDE_FROM_ALL ${_REDIS_GATEWAY_SOURCES})
_kythira_redis_gateway_settings(redis_gateway_node_snapshot PRIVATE)
set_target_properties(redis_gateway_node_snapshot PROPERTIES JOB_POOL_COMPILE heavy_tu)
# It carries the options Kconfig turns on by default as well (blocking
# lists, scripts, replicated ACL, cluster mode and pub/sub) and the
# migration tooling the migration path scenario needs, so the images
# built from it serve the same commands a default build does: the client
# suites' phase 2 case needs cluster mode, scripts and pub/sub. Each only
# changes what is accepted (cluster mode and the catalog ACL stay off until
# a node asks), so the chaos and differential suites see no difference.
# Redis Cluster membership too (off by default until its container
# scenario, which runs on this image, has passed on every pinned version):
# it only lets KYTHIRA_REDIS_CLUSTER_BUS_PORT be set.
target_compile_definitions(redis_gateway_node_snapshot PRIVATE
    KYTHIRA_REDIS_GATEWAY_TRANSACTIONS
    KYTHIRA_REDIS_GATEWAY_SNAPSHOT_ISOLATION
    KYTHIRA_REDIS_GATEWAY_BLOCKING
    KYTHIRA_REDIS_GATEWAY_SCRIPTING
    KYTHIRA_REDIS_GATEWAY_REPLICATED_ACL
    KYTHIRA_REDIS_GATEWAY_CLUSTER
    KYTHIRA_REDIS_GATEWAY_PUBSUB
    KYTHIRA_REDIS_GATEWAY_JSON
    KYTHIRA_REDIS_GATEWAY_PROBABILISTIC
    KYTHIRA_REDIS_CLUSTER_MEMBER
    KYTHIRA_REDIS_GATEWAY_MIGRATION
)
set_target_properties(redis_gateway_node_snapshot PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}"
)

# The Redis module for kythira_node (.kiro/specs/service-colocation/
# task 7): its registrar and one serving stack per storage over the node's
# Beast transport, with the Kconfig choices redis_gateway_node has, linked
# whole-archive through KYTHIRA_NODE_MODULES (cmd/kythira_node/). Not in a
# coverage build, which has no kythira_node to link it into.
if(KYTHIRA_BUILD_BOOST_BEAST_TRANSPORT AND KYTHIRA_FUTURE_BACKEND_AVAILABLE
   AND NOT ENABLE_COVERAGE)
    # Its own source is the registrar alone (3.2 GiB under g++-13 stdexec,
    # pooled); the stacks, group hosts, configuration and IAM wiring are
    # the shared objects above.
    add_library(kythira_redis_module STATIC redis_module_registrar.cpp)
    _kythira_redis_gateway_settings(kythira_redis_module PUBLIC)
    _kythira_redis_gateway_kconfig(kythira_redis_module PUBLIC)
    target_link_libraries(kythira_redis_module PRIVATE
        redis_gateway_shared_stacks
        redis_gateway_shared_light
    )
    set_target_properties(kythira_redis_module PROPERTIES JOB_POOL_COMPILE heavy_tu)
    set_property(GLOBAL APPEND PROPERTY KYTHIRA_NODE_MODULES kythira_redis_module)
    set_property(GLOBAL APPEND PROPERTY KYTHIRA_NODE_MODULE_NAMES redis)
endif()

# A build with CONFIG_REDIS_GATEWAY_IAM off has no IAM variables, and one
# with it on documents them (iam-compatible-auth task 21).
add_test(NAME redis_gateway_node_iam_switch COMMAND redis_gateway_node --help)
if(_REDIS_GATEWAY_IAM)
    set_tests_properties(redis_gateway_node_iam_switch PROPERTIES
        PASS_REGULAR_EXPRESSION "KYTHIRA_IAM_VOTERS")
else()
    set_tests_properties(redis_gateway_node_iam_switch PROPERTIES
        FAIL_REGULAR_EXPRESSION "KYTHIRA_IAM_")
endif()
set_tests_properties(redis_gateway_node_iam_switch PROPERTIES LABELS "unit;redis" TIMEOUT 30)
