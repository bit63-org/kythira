# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# The IAM module's composition roots (.kiro/specs/iam-compatible-auth/
# task 9): the iam_node daemon and the kythira-iam admin CLI. Their core
# *_impl.hpp includes, if any, are listed in ../boundary-allow.txt.
#
# Like redis_gateway_node they are run from the build tree and from the
# container image under ../docker/, and are in no install target.

# iam_node runs the IAM module (iam_node/iam_module.hpp) alone on a
# multi-raft host over its own Boost.Beast transport, the module kythira_node
# runs on its shared one (.kiro/specs/service-colocation/ task 8).
# certificate_authority carries the future backend (network_simulator) and
# KYTHIRA_HAS_OPENSSL, without which raft/tls_tcp_rpc.hpp (the trust policy)
# and raft/ca_http_helpers.hpp compile to nothing. The target exists only
# with OpenSSL, a future backend and the Beast transport.
if(TARGET certificate_authority AND KYTHIRA_BUILD_BOOST_BEAST_TRANSPORT
   AND KYTHIRA_FUTURE_BACKEND_AVAILABLE)
    # iam_module<kythira_node_host>, compiled once for iam_node and
    # kythira_node (iam_node/iam_module_factory.hpp;
    # .kiro/specs/heavy-translation-unit-split/ task 3). An OBJECT library,
    # so its object goes straight into iam_node and into kythira_iam_module's
    # archive, as when each compiled the module itself. Pooled: it is the
    # whole IAM stack.
    add_library(kythira_iam_module_stack OBJECT iam_node/iam_module_kythira_node.cpp)
    add_executable(iam_node iam_node/main.cpp)
    foreach(_iam_target kythira_iam_module_stack iam_node)
        target_include_directories(${_iam_target} PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/iam_node")
        target_link_libraries(${_iam_target} PRIVATE
            kythira_iam            # <kythira/iam/...> and the core headers
            certificate_authority  # KYTHIRA_HAS_OPENSSL, network_simulator (future backend)
            boost_json
            OpenSSL::SSL
            OpenSSL::Crypto
            kythira_host_node_id   # KYTHIRA_NODE_ID_KIND
        )
        target_compile_features(${_iam_target} PRIVATE cxx_std_23)
    endforeach()
    target_link_libraries(iam_node PRIVATE kythira_iam_module_stack)
    set_target_properties(kythira_iam_module_stack PROPERTIES JOB_POOL_COMPILE heavy_tu)
    set_target_properties(iam_node PROPERTIES
        JOB_POOL_COMPILE heavy_tu
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")

    # IAM as a module of kythira_node (.kiro/specs/service-colocation/
    # task 8): its registrar, linked whole-archive through
    # KYTHIRA_NODE_MODULES (cmd/kythira_node/CMakeLists.txt). It
    # instantiates the IAM group on the node's multi-raft host over the
    # node's Beast transport, so it is built where kythira_node is.
    if(NOT ENABLE_COVERAGE)
        # The registrar alone; the module itself is kythira_iam_module_stack.
        add_library(kythira_iam_module STATIC iam_node/iam_module_registrar.cpp)
        target_include_directories(kythira_iam_module PRIVATE
            "${CMAKE_CURRENT_SOURCE_DIR}/iam_node")
        target_link_libraries(kythira_iam_module PUBLIC
            kythira_iam
            certificate_authority
            boost_json
            OpenSSL::SSL
            OpenSSL::Crypto
            kythira_host_node_id
        )
        target_link_libraries(kythira_iam_module PRIVATE kythira_iam_module_stack)
        target_compile_features(kythira_iam_module PRIVATE cxx_std_23)
        set_property(GLOBAL APPEND PROPERTY KYTHIRA_NODE_MODULES kythira_iam_module)
        set_property(GLOBAL APPEND PROPERTY KYTHIRA_NODE_MODULE_NAMES iam)
    endif()
else()
    message(STATUS "iam_node: skipped (needs the certificate_authority target, OpenSSL, a future "
                   "backend and the Beast transport)")
endif()

# kythira-iam is a plain HTTPS client: Boost.Beast, Boost.JSON and OpenSSL.
find_package(Threads REQUIRED)
add_executable(kythira-iam kythira-iam/main.cpp)
target_link_libraries(kythira-iam PRIVATE
    kythira_core_headers   # <raft/private_file.hpp>
    boost_json
    OpenSSL::SSL
    OpenSSL::Crypto
    Threads::Threads
)
target_compile_features(kythira-iam PRIVATE cxx_std_23)
set_target_properties(kythira-iam PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
