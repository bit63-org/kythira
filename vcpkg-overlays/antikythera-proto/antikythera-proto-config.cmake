# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# antikythera::proto: antikythera's header-only wire formats, installed by
# kythira's antikythera-proto overlay port under include/antikythera/.
# Consumers include "proto/<name>.hpp" (and "helm/mailbox.hpp"); most
# headers need C++23 (std::expected), which GCC 13+ and Clang 19+ provide
# over libstdc++. ANTIKYTHERA_PROTO_MAILBOX_SOURCE names helm's mailbox
# codec source, and ANTIKYTHERA_PROTO_HOLD_MASTER_SOURCES the hold volume
# master's (hold/master/master.hpp), and ANTIKYTHERA_PROTO_OBJSTORE_SOURCES
# the object store client's (objstore/, OpenSSL), which a consumer compiles
# itself where std::expected exists.

if(NOT TARGET antikythera::proto)
    get_filename_component(_ak_proto_prefix "${CMAKE_CURRENT_LIST_DIR}/../.." ABSOLUTE)
    add_library(antikythera::proto INTERFACE IMPORTED)
    set_target_properties(antikythera::proto PROPERTIES
        INTERFACE_INCLUDE_DIRECTORIES "${_ak_proto_prefix}/include/antikythera"
        INTERFACE_COMPILE_FEATURES cxx_std_23)
    unset(_ak_proto_prefix)
endif()
set(ANTIKYTHERA_PROTO_MAILBOX_SOURCE "${CMAKE_CURRENT_LIST_DIR}/src/helm/mailbox.cpp")
set(ANTIKYTHERA_PROTO_HOLD_MASTER_SOURCES
    "${CMAKE_CURRENT_LIST_DIR}/src/hold/master/master.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/src/hold/master/master_state.cpp")
file(GLOB ANTIKYTHERA_PROTO_OBJSTORE_SOURCES "${CMAKE_CURRENT_LIST_DIR}/src/objstore/*.cpp")
set(antikythera-proto_FOUND TRUE)
