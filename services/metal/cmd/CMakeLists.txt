# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# The metal module's composition root (.kiro/specs/metal-host-lifecycle/).
# metal_node is a placeholder until the registry (task 2), the admin API
# (task 3) and the boot layer (task 5) make it the daemon. Like the other
# module daemons it runs from the build tree and is in no install target.

add_executable(metal_node metal_node/main.cpp)
target_link_libraries(metal_node PRIVATE kythira_metal)
target_compile_features(metal_node PRIVATE cxx_std_23)
set_target_properties(metal_node PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")

# kythira-metal: the admin API's CLI (task 3, Requirement 2.4). It signs
# with SigV4 and talks HTTPS through core's blocking client
# (raft/mtls_https_client.hpp), which needs OpenSSL's TLS half and threads.
find_package(Threads REQUIRED)
add_executable(kythira-metal kythira_metal/main.cpp)
target_link_libraries(kythira-metal PRIVATE kythira_metal OpenSSL::SSL Threads::Threads)
target_compile_features(kythira-metal PRIVATE cxx_std_23)
set_target_properties(kythira-metal PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
