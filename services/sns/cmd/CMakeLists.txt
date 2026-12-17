# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# The SNS module's composition root (.kiro/specs/sns-compatible-notifications/).
# sns_node serves the whole API on core's Beast HTTPS server: a single node
# with every layer in the process and its topics in memory
# (KYTHIRA_SNS_NODE_SERVE), or the durable module below; --self-test runs in
# every build. Like the other module daemons it runs from the build tree
# and is in no install target. The module requires OpenSSL and Boost, which
# is all the listener and the delivery clients need besides threads.

find_package(Threads REQUIRED)
add_executable(sns_node sns_node/main.cpp)
# network_simulator: the publish log is core's record segment store, whose
# headers include the future backend (Folly, and with it glog's compile
# definitions, or Boost.Thread).
target_link_libraries(sns_node PRIVATE kythira_sns network_simulator OpenSSL::SSL
    Threads::Threads)
target_compile_definitions(sns_node PRIVATE KYTHIRA_SNS_NODE_SERVE=1)
target_compile_features(sns_node PRIVATE cxx_std_23)
set_target_properties(sns_node PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")

# The durable module on multi_raft (task 9), where the node's stack can be
# built: a future backend (network_simulator) and the Beast transport. The
# topic state machine persists through binary_file_persistence, so unlike
# SQS it needs no RocksDB. kythira_sns_module registers it for kythira_node
# (KYTHIRA_SERVICES=sns), linked whole-archive through KYTHIRA_NODE_MODULES;
# sns_node runs the same module stand-alone when KYTHIRA_NODE_DATA_DIR is
# set (KYTHIRA_SNS_NODE_DURABLE). Elsewhere sns_node keeps its in-memory
# mode only.
set(KYTHIRA_SNS_MODULE_AVAILABLE OFF PARENT_SCOPE)
if(TARGET network_simulator AND TARGET kythira_host_node_id
   AND KYTHIRA_BUILD_BOOST_BEAST_TRANSPORT AND KYTHIRA_FUTURE_BACKEND_AVAILABLE
   AND NOT ENABLE_COVERAGE)
    add_library(kythira_sns_node_common INTERFACE)
    target_include_directories(kythira_sns_node_common INTERFACE
        "${CMAKE_CURRENT_SOURCE_DIR}/sns_node")
    target_link_libraries(kythira_sns_node_common INTERFACE
        kythira_sns
        network_simulator       # the future backend, Boost.Thread
        kythira_host_node_id    # KYTHIRA_NODE_ID_KIND
        boost_json
        OpenSSL::SSL            # the listener, forwarding and deliveries
        Threads::Threads)

    # sns_module<kythira_node_host>, compiled once for sns_node and
    # kythira_node (sns_node/sns_module_factory.hpp;
    # .kiro/specs/heavy-translation-unit-split/ task 3). An OBJECT library,
    # so its object goes straight into sns_node and into
    # kythira_sns_module's archive. Pooled: it is the whole SNS stack.
    # The delivery layer's capacity loop with the Docker quorum manager is a
    # unit of its own (sns_node/sns_delivery_capacity_factory.hpp), so the
    # controller is compiled once beside the module rather than inside it.
    add_library(kythira_sns_module_stack OBJECT sns_node/sns_module_kythira_node.cpp
                                                sns_node/sns_delivery_capacity_docker.cpp)
    target_link_libraries(kythira_sns_module_stack PRIVATE kythira_sns_node_common)
    target_compile_features(kythira_sns_module_stack PRIVATE cxx_std_23)
    set_target_properties(kythira_sns_module_stack PROPERTIES JOB_POOL_COMPILE heavy_tu)
    # The registrar alone; the module itself is kythira_sns_module_stack.
    add_library(kythira_sns_module STATIC sns_node/sns_module_registrar.cpp)
    target_link_libraries(kythira_sns_module PUBLIC kythira_sns_node_common)
    target_link_libraries(kythira_sns_module PRIVATE kythira_sns_module_stack)
    target_compile_features(kythira_sns_module PUBLIC cxx_std_23)
    set_property(GLOBAL APPEND PROPERTY KYTHIRA_NODE_MODULES kythira_sns_module)
    set_property(GLOBAL APPEND PROPERTY KYTHIRA_NODE_MODULE_NAMES sns)

    target_link_libraries(sns_node PRIVATE kythira_sns_node_common kythira_sns_module_stack)
    target_compile_definitions(sns_node PRIVATE KYTHIRA_SNS_NODE_DURABLE=1)
    set_target_properties(sns_node PROPERTIES JOB_POOL_COMPILE heavy_tu)
    set(KYTHIRA_SNS_MODULE_AVAILABLE ON PARENT_SCOPE)
    message(STATUS "sns_node: durable (multi_raft) and in-memory modes")
else()
    message(STATUS "sns_node: in-memory mode only (the durable module needs a future backend, "
                   "the Beast transport and a non-coverage build)")
endif()
