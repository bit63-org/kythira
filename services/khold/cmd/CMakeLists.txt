# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# The khold module's composition root (.kiro/specs/khold-block-service/).
# khold_node is the daemon (task 13): kythira_node with only the khold
# module. Like the other module daemons it runs from the build tree and is
# in no install target.

# What the module needs beyond its headers: the node's Beast transport
# (Raft, the peer service), OpenSSL (TLS, controller keys) and a future
# backend. Without them khold_node is the self-test only.
find_package(Threads REQUIRED)
set(KYTHIRA_KHOLD_NODE_DAEMON OFF)
if(KYTHIRA_BUILD_BOOST_BEAST_TRANSPORT AND OpenSSL_FOUND AND Boost_FOUND
   AND KYTHIRA_FUTURE_BACKEND_AVAILABLE AND TARGET kythira_host_node_id)
    set(KYTHIRA_KHOLD_NODE_DAEMON ON)
    add_library(kythira_khold_node_common INTERFACE)
    target_include_directories(kythira_khold_node_common INTERFACE
        "${CMAKE_CURRENT_SOURCE_DIR}/khold_node")
    target_link_libraries(kythira_khold_node_common INTERFACE
        kythira_khold
        kythira_core_headers
        network_simulator       # the future backend's libraries
        kythira_host_node_id    # KYTHIRA_NODE_ID_KIND
        OpenSSL::SSL
        OpenSSL::Crypto
        Threads::Threads)
    if(TARGET boost_json)
        target_link_libraries(kythira_khold_node_common INTERFACE boost_json)  # node endpoint, peer service
    endif()
    # Snapshot uploads (task 27f): the S3 client the node writes columns
    # with. Without it the daemon still runs and refuses
    # KYTHIRA_KHOLD_SNAPSHOT_STORES.
    if(TARGET kythira_khold_ak_objstore)
        target_link_libraries(kythira_khold_node_common INTERFACE kythira_khold_ak_objstore)
        target_compile_definitions(kythira_khold_node_common INTERFACE KYTHIRA_KHOLD_HAS_OBJSTORE=1)
    endif()

    # khold_module<kythira_node_host>, compiled once and linked by both the
    # kythira_node registrar and khold_node (khold_module_factory.hpp). The
    # one heavy TU, so it stays in the heavy_tu pool.
    add_library(kythira_khold_module_stack OBJECT khold_node/khold_module_kythira_node.cpp)
    target_link_libraries(kythira_khold_module_stack PUBLIC kythira_khold_node_common)
    target_compile_features(kythira_khold_module_stack PUBLIC cxx_std_23)
    set_target_properties(kythira_khold_module_stack PROPERTIES JOB_POOL_COMPILE heavy_tu)

    add_library(kythira_khold_module STATIC khold_node/khold_module_registrar.cpp)
    target_link_libraries(kythira_khold_module PUBLIC kythira_khold_node_common)
    target_link_libraries(kythira_khold_module PRIVATE kythira_khold_module_stack)
    set_property(GLOBAL APPEND PROPERTY KYTHIRA_NODE_MODULES kythira_khold_module)
    set_property(GLOBAL APPEND PROPERTY KYTHIRA_NODE_MODULE_NAMES khold)
endif()

add_executable(khold_node khold_node/main.cpp)
target_compile_features(khold_node PRIVATE cxx_std_23)
set_target_properties(khold_node PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
if(KYTHIRA_KHOLD_NODE_DAEMON)
    target_link_libraries(khold_node PRIVATE kythira_khold_node_common kythira_khold_module_stack)
    target_compile_definitions(khold_node PRIVATE KYTHIRA_KHOLD_NODE_DAEMON=1)
    message(STATUS "khold_node: the daemon (kythira_node with only the khold module)")
else()
    target_link_libraries(khold_node PRIVATE kythira_khold)
    message(STATUS "khold_node: self-test only (the daemon needs the Beast transport, OpenSSL, "
                   "Boost and a future backend)")
endif()
set(KYTHIRA_KHOLD_NODE_DAEMON ${KYTHIRA_KHOLD_NODE_DAEMON} PARENT_SCOPE)

# khold_testctl (tasks 11 and 13): the stand-in controller, ak-khold and
# initiator for test clusters (services/khold/docker/cluster/run.sh). It
# needs OpenSSL (keys, certificates, TLS) and Boost.Asio.
if(OpenSSL_FOUND AND Boost_FOUND)
    add_executable(khold_testctl khold_testctl/main.cpp)
    target_compile_features(khold_testctl PRIVATE cxx_std_23)
    target_link_libraries(khold_testctl PRIVATE kythira_khold OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
    # Snapshots (task 27f): the S3 client the stand-in controller's host
    # assembles manifests and sweeps lineages with.
    if(TARGET kythira_khold_ak_objstore)
        target_link_libraries(khold_testctl PRIVATE kythira_khold_ak_objstore)
        target_compile_definitions(khold_testctl PRIVATE KYTHIRA_KHOLD_HAS_OBJSTORE=1)
    endif()
    set_target_properties(khold_testctl PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
    # Task 33: with the metal module in the build, `controller
    # --metal-listen` serves metal's host link and `metal` plays metal's
    # side (khold_testctl/metal_link.hpp, the one place khold includes a
    # metal header; boundary-allow.txt). The metal module is entered before
    # this one, so its target exists here when it is on.
    # metal's headers reach the Raft types, so the future backend
    # (network_simulator) and the node ID kind come too.
    if(TARGET kythira_metal AND TARGET kythira_https AND TARGET network_simulator
       AND TARGET kythira_host_node_id AND KYTHIRA_FUTURE_BACKEND_AVAILABLE)
        target_link_libraries(khold_testctl PRIVATE
            kythira_metal kythira_https network_simulator kythira_host_node_id)
        target_compile_definitions(khold_testctl PRIVATE KYTHIRA_KHOLD_TESTCTL_METAL=1)
    endif()
endif()
