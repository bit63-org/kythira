# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# The EC2 module's composition root (.kiro/specs/ec2-compatible-api/).
# ec2_node serves the EC2 API on core's Beast HTTPS server
# (KYTHIRA_EC2_NODE_SERVE) from in-process stores, and with KYTHIRA_NODE_ID
# set from the data layer's Raft groups where the build has it
# (KYTHIRA_EC2_DATA_LAYER, below); --self-test checks the operation table.
# Like the other module daemons it runs from the build tree and is in no
# install target. The module requires OpenSSL and Boost, which is all the
# listener needs besides threads.

find_package(Threads REQUIRED)
add_executable(ec2_node ec2_node/main.cpp)
target_link_libraries(ec2_node PRIVATE kythira_ec2 OpenSSL::SSL Threads::Threads)
target_compile_definitions(ec2_node PRIVATE KYTHIRA_EC2_NODE_SERVE=1)
target_compile_features(ec2_node PRIVATE cxx_std_23)
set_target_properties(ec2_node PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")

# Task 12a-1: the data layer (ec2_node/ec2_module.hpp), the module on
# kythira_node's multi-raft host and Beast Raft transport, where they can be
# built: the fleet toolchain (KYTHIRA_EC2_FLEET, so every member's groups
# hold the same parts), a future backend (network_simulator), the Beast
# transport and a non-coverage build, as for metal_node. The groups move
# as byte buffers, so no RocksDB. Elsewhere ec2_node runs the in-process
# stores only and refuses KYTHIRA_NODE_ID.
set(KYTHIRA_EC2_DATA_LAYER_AVAILABLE OFF PARENT_SCOPE)
if(KYTHIRA_EC2_FLEET AND TARGET network_simulator AND TARGET kythira_host_node_id
   AND TARGET certificate_authority AND KYTHIRA_BUILD_BOOST_BEAST_TRANSPORT AND KYTHIRA_FUTURE_BACKEND_AVAILABLE
   AND NOT ENABLE_COVERAGE)
    add_library(kythira_ec2_node_common INTERFACE)
    target_include_directories(kythira_ec2_node_common INTERFACE
        "${CMAKE_CURRENT_SOURCE_DIR}/ec2_node")
    target_link_libraries(kythira_ec2_node_common INTERFACE
        kythira_ec2_fleet       # the server group, key table, link and signer
        certificate_authority   # the storage CA (role certificates)
        network_simulator       # the future backend, Boost.Thread
        kythira_host_node_id    # KYTHIRA_NODE_ID_KIND
        boost_json
        OpenSSL::SSL
        Threads::Threads
        ${CMAKE_DL_LIBS})       # the PKCS#11 signer dlopens its module
    # khold's controller beside the hold volume master (task 12a-3d,
    # ec2_node/ec2_khold.hpp, the module-adapter in boundary-allow.txt),
    # where the khold module is built. kythira_khold is defined after this
    # directory (services/khold/ is entered later); the name resolves at
    # generation. Without it ec2_node refuses a khold volume class.
    if(KYTHIRA_BUILD_KHOLD)
        target_link_libraries(kythira_ec2_node_common INTERFACE kythira_khold)
        target_compile_definitions(kythira_ec2_node_common INTERFACE KYTHIRA_EC2_KHOLD=1)
        message(STATUS "ec2_node: khold's controller beside the hold volume master")
        # RegisterImage's ImageLocation reader (ec2_node/ec2_image_manifests.hpp,
        # task 12) uses antikythera's object store client, which khold
        # compiles where OpenSSL and its sources are there; without it
        # ec2_node refuses EC2_IMAGE_STORE. Resolved at generation, as
        # kythira_khold is.
        target_link_libraries(kythira_ec2_node_common INTERFACE
            $<TARGET_NAME_IF_EXISTS:kythira_khold_ak_objstore>)
        target_compile_definitions(kythira_ec2_node_common INTERFACE
            $<$<TARGET_EXISTS:kythira_khold_ak_objstore>:KYTHIRA_EC2_IMAGE_STORE=1>)
    endif()
    # ec2_module<kythira_node_host>, compiled once for ec2_node and
    # ec2_module_test (ec2_module.hpp's extern template;
    # .kiro/specs/heavy-translation-unit-split/). Instantiating it in each
    # made both of them among the build's largest translation units, and
    # with the other pooled ones beside them the stdexec leg ran out of
    # memory. An OBJECT library, linked into both. Pooled: it is the whole
    # EC2 stack with its multi_raft host.
    add_library(kythira_ec2_module_stack OBJECT ec2_node/ec2_module_kythira_node.cpp)
    target_link_libraries(kythira_ec2_module_stack PRIVATE kythira_ec2_node_common)
    target_compile_features(kythira_ec2_module_stack PRIVATE cxx_std_23)
    set_target_properties(kythira_ec2_module_stack PROPERTIES JOB_POOL_COMPILE heavy_tu)
    target_link_libraries(ec2_node PRIVATE kythira_ec2_node_common kythira_ec2_module_stack)
    target_compile_definitions(ec2_node PRIVATE KYTHIRA_EC2_DATA_LAYER=1)
    set_target_properties(ec2_node PROPERTIES JOB_POOL_COMPILE heavy_tu)
    set(KYTHIRA_EC2_DATA_LAYER_AVAILABLE ON PARENT_SCOPE)
    message(STATUS "ec2_node: the data and fleet layers (multi_raft data groups)")
else()
    message(STATUS "ec2_node: in-process stores only (the data layer needs the fleet "
                   "toolchain, certificate_authority, a future backend, the Beast transport and a non-coverage build)")
endif()
