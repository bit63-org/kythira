# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

if(NOT TARGET certificate_authority)
    message(STATUS "ca_cluster_node: skipped (requires OpenSSL)")
    return()
endif()
if(NOT TARGET httplib::httplib OR NOT TARGET boost_json)
    message(STATUS "ca_cluster_node: skipped (requires httplib and boost_json)")
    return()
endif()
# No folly_FOUND: main() initialises Folly through raft/process_init.hpp only
# where it is linked; the parent CMakeLists.txt requires a future backend.
if(NOT Boost_FOUND)
    message(STATUS "ca_cluster_node: skipped (requires Boost)")
    return()
endif()

# The two Raft stacks, run_ca_cluster_node<> over plain TCP and over mutual
# TLS, compile in their own translation units beside main.cpp (see
# run_ca_cluster_node.hpp). Measured cold on clang++-18 (run 48850132762) the
# old single main.cpp was 111 s and 1.2 GiB, 90 s and 2.5 GiB on g++-14, so
# neither the stacks nor main.cpp needs the heavy_tu pool.
#
# Everything both halves compile and link against lives on this INTERFACE
# target, so the OIDC publish providers below reach the stacks (which call
# make_oidc_publish_store) and main.cpp alike.
add_library(ca_cluster_node_deps INTERFACE)
add_library(ca_cluster_node_stacks OBJECT run_plain.cpp run_tls.cpp)
target_link_libraries(ca_cluster_node_stacks PRIVATE ca_cluster_node_deps)

add_executable(ca_cluster_node main.cpp)
target_link_libraries(ca_cluster_node PRIVATE ca_cluster_node_stacks ca_cluster_node_deps)

target_include_directories(ca_cluster_node_deps INTERFACE
    "${CMAKE_SOURCE_DIR}/include"
    "${CMAKE_SOURCE_DIR}/cmd/ca_cluster_node"
)

target_link_libraries(ca_cluster_node_deps INTERFACE
    certificate_authority   # brings in network_simulator (the future backend)
    network_simulator
    boost_json
    httplib::httplib
    OpenSSL::SSL
    OpenSSL::Crypto
    kythira_host_node_id   # KYTHIRA_NODE_ID_KIND
    ${CMAKE_DL_LIBS}       # --ca-key-uri dlopens a PKCS#11 library
)

# --oidc-publish-url (iam-compatible-auth Requirement 1.9) writes through the
# existing object-store clients. Each KYTHIRA_OIDC_PUBLISH_* macro means the
# provider's dependency was found AND its persistence Kconfig gate is on,
# exactly as cmd/raft_object_backup decides which providers it offers; a
# build with none still runs, and refuses --oidc-publish-url at startup
# naming what would enable the provider asked for.
set(_KYTHIRA_OIDC_PUBLISH_ENABLED "")
if(AWSSDK_FOUND AND _KYTHIRA_GATE_AWS_S3_PERSISTENCE)
    target_compile_definitions(ca_cluster_node_deps INTERFACE
        KYTHIRA_OIDC_PUBLISH_S3 KYTHIRA_HAS_AWS_SDK)
    target_link_libraries(ca_cluster_node_deps INTERFACE ${AWSSDK_LINK_LIBRARIES})
    list(APPEND _KYTHIRA_OIDC_PUBLISH_ENABLED s3)
endif()
if(azure-core-cpp_FOUND AND azure-identity-cpp_FOUND AND _KYTHIRA_GATE_AZURE_BLOB_PERSISTENCE)
    target_compile_definitions(ca_cluster_node_deps INTERFACE
        KYTHIRA_OIDC_PUBLISH_AZURE KYTHIRA_HAS_AZURE_SDK)
    target_link_libraries(ca_cluster_node_deps INTERFACE Azure::azure-core Azure::azure-identity)
    list(APPEND _KYTHIRA_OIDC_PUBLISH_ENABLED azure-blob)
endif()
if(TARGET google-cloud-cpp::storage AND _KYTHIRA_GATE_GCP_STORAGE_PERSISTENCE)
    target_compile_definitions(ca_cluster_node_deps INTERFACE
        KYTHIRA_OIDC_PUBLISH_GCS KYTHIRA_HAS_GCP_STORAGE)
    target_link_libraries(ca_cluster_node_deps INTERFACE google-cloud-cpp::storage)
    list(APPEND _KYTHIRA_OIDC_PUBLISH_ENABLED gcs)
endif()
if(KYTHIRA_OCI_SHARED AND _KYTHIRA_GATE_OCI_OBJECT_PERSISTENCE)
    target_compile_definitions(ca_cluster_node_deps INTERFACE KYTHIRA_OIDC_PUBLISH_OCI)
    list(APPEND _KYTHIRA_OIDC_PUBLISH_ENABLED oci-objectstorage)
endif()
if(KYTHIRA_ALIBABA_SHARED AND _KYTHIRA_GATE_ALIBABA_OSS_PERSISTENCE)
    target_compile_definitions(ca_cluster_node_deps INTERFACE KYTHIRA_OIDC_PUBLISH_OSS)
    list(APPEND _KYTHIRA_OIDC_PUBLISH_ENABLED oss)
endif()
if(_KYTHIRA_OIDC_PUBLISH_ENABLED)
    list(JOIN _KYTHIRA_OIDC_PUBLISH_ENABLED ", " _KYTHIRA_OIDC_PUBLISH_TEXT)
    message(STATUS "ca_cluster_node: --oidc-publish-url providers: ${_KYTHIRA_OIDC_PUBLISH_TEXT}")
else()
    message(STATUS "ca_cluster_node: --oidc-publish-url has no providers in this build")
endif()

target_compile_features(ca_cluster_node_deps INTERFACE cxx_std_23)
set_target_properties(ca_cluster_node PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
message(STATUS "ca_cluster_node target: enabled")
