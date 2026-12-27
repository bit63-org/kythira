# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# The metal module's composition roots (.kiro/specs/metal-host-lifecycle/).
# Like the other module daemons they run from the build tree and are in no
# install target.

add_executable(metal_node metal_node/main.cpp)
target_link_libraries(metal_node PRIVATE kythira_metal)
target_compile_features(metal_node PRIVATE cxx_std_23)
set_target_properties(metal_node PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")

# The daemon (task 4b): the module on kythira_node's multi-raft host and
# Raft transport, where they can be built: a future backend
# (network_simulator), the Beast transport and OpenSSL. The registry moves
# as one byte buffer, so no RocksDB. kythira_metal_module registers the
# same module for kythira_node (KYTHIRA_SERVICES=metal), linked
# whole-archive through KYTHIRA_NODE_MODULES. Elsewhere metal_node is the
# self-test only.
set(KYTHIRA_METAL_MODULE_AVAILABLE OFF PARENT_SCOPE)
if(TARGET network_simulator AND TARGET kythira_host_node_id AND TARGET OpenSSL::SSL
   AND KYTHIRA_BUILD_BOOST_BEAST_TRANSPORT AND KYTHIRA_FUTURE_BACKEND_AVAILABLE
   AND NOT ENABLE_COVERAGE)
    find_package(Threads REQUIRED)
    add_library(kythira_metal_node_common INTERFACE)
    target_include_directories(kythira_metal_node_common INTERFACE
        "${CMAKE_CURRENT_SOURCE_DIR}/metal_node")
    target_link_libraries(kythira_metal_node_common INTERFACE
        kythira_metal
        network_simulator       # the future backend, Boost.Thread
        kythira_host_node_id    # KYTHIRA_NODE_ID_KIND
        boost_json
        OpenSSL::SSL            # the admin API listener
        Threads::Threads)
    # Task 8b: with core's CA the data layer serves enrollment, issuing host
    # certificates with KYTHIRA_METAL_HOST_CA and its key; without it the
    # daemon refuses that key and enrollment.
    if(TARGET certificate_authority)
        target_link_libraries(kythira_metal_node_common INTERFACE certificate_authority)
        target_compile_definitions(kythira_metal_node_common INTERFACE
            KYTHIRA_METAL_HAS_HOST_CA=1)
    endif()

    # metal_module<kythira_node_host>, compiled once for metal_node and
    # kythira_node (metal_node/metal_module_factory.hpp;
    # .kiro/specs/heavy-translation-unit-split/ task 3). An OBJECT library,
    # so its object goes straight into metal_node and into
    # kythira_metal_module's archive. Pooled: it is the whole METAL stack.
    add_library(kythira_metal_module_stack OBJECT metal_node/metal_module_kythira_node.cpp)
    target_link_libraries(kythira_metal_module_stack PRIVATE kythira_metal_node_common)
    target_compile_features(kythira_metal_module_stack PRIVATE cxx_std_23)
    set_target_properties(kythira_metal_module_stack PROPERTIES JOB_POOL_COMPILE heavy_tu)
    # The registrar alone; the module itself is kythira_metal_module_stack.
    add_library(kythira_metal_module STATIC metal_node/metal_module_registrar.cpp)
    target_link_libraries(kythira_metal_module PUBLIC kythira_metal_node_common)
    target_link_libraries(kythira_metal_module PRIVATE kythira_metal_module_stack)
    target_compile_features(kythira_metal_module PUBLIC cxx_std_23)
    set_property(GLOBAL APPEND PROPERTY KYTHIRA_NODE_MODULES kythira_metal_module)
    set_property(GLOBAL APPEND PROPERTY KYTHIRA_NODE_MODULE_NAMES metal)

    target_link_libraries(metal_node PRIVATE kythira_metal_node_common kythira_metal_module_stack)
    target_compile_definitions(metal_node PRIVATE KYTHIRA_METAL_NODE_DAEMON=1)
    set_target_properties(metal_node PROPERTIES JOB_POOL_COMPILE heavy_tu)
    set(KYTHIRA_METAL_MODULE_AVAILABLE ON PARENT_SCOPE)
    message(STATUS "metal_node: the daemon (multi_raft registry, admin API, workflow engine)")
else()
    message(STATUS "metal_node: self-test only (the daemon needs a future backend, the Beast "
                   "transport, OpenSSL and a non-coverage build)")
endif()

# kythira-metal: the admin API's CLI (task 3, Requirement 2.4). It signs
# with SigV4 and talks HTTPS through core's blocking client
# (raft/mtls_https_client.hpp), which needs OpenSSL's TLS half and threads.
find_package(Threads REQUIRED)
add_executable(kythira-metal kythira_metal/main.cpp)
target_link_libraries(kythira-metal PRIVATE kythira_metal OpenSSL::SSL Threads::Threads)
target_compile_features(kythira-metal PRIVATE cxx_std_23)
set_target_properties(kythira-metal PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")

# kythira-metal-image: /init of the boot images (task 6b,
# image_init.hpp). It runs as PID 1 from an initramfs with nothing but
# its shared libraries beside it, so it links only the module's headers
# and OpenSSL; images/uki/build.sh stages it.
add_executable(kythira-metal-image metal_image/main.cpp)
target_link_libraries(kythira-metal-image PRIVATE kythira_metal OpenSSL::SSL)
target_compile_features(kythira-metal-image PRIVATE cxx_std_23)
set_target_properties(kythira-metal-image PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")

# kythira-metal-tpm.so: the OpenSSL provider a host image's node binary
# signs its TLS handshakes through (task 7b-2a, tpm_key_provider.hpp). A
# module OpenSSL loads by its configuration, so it is named without a
# `lib` prefix. Its own copy of libcrypto (static under vcpkg) stays
# inside it: --exclude-libs keeps those symbols out of its dynamic table
# and -Bsymbolic binds its references to them, so a node binary's
# libcrypto, of whatever version, is never interposed. images/uki/build.sh
# stages it.
add_library(kythira-metal-tpm MODULE metal_tpm_provider/provider.cpp)
target_link_libraries(kythira-metal-tpm PRIVATE kythira_metal OpenSSL::Crypto)
target_compile_features(kythira-metal-tpm PRIVATE cxx_std_23)
target_link_options(kythira-metal-tpm PRIVATE "LINKER:--exclude-libs,ALL" "LINKER:-Bsymbolic")
set_target_properties(kythira-metal-tpm PROPERTIES
    PREFIX ""
    CXX_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN ON
    LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
