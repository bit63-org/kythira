# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# The bare-metal host lifecycle module: metal_node, and later the host
# registry, admin API, workflow engine, enrollment and the LAN-side boot
# layer (.kiro/specs/metal-host-lifecycle/, services/README.md).
#
# Entered from the top level only when KYTHIRA_BUILD_METAL is on
# (CONFIG_METAL, services/metal/Kconfig), after the core targets and tests/,
# so every core target and helper used here already exists. The core targets
# and variables this file and its subdirectories use are listed in README.md.

# The module's headers, as <kythira/metal/...>. Header-only, like the other
# modules. OpenSSL for SigV4, TPM attestation and certificates
# (KYTHIRA_BUILD_METAL requires it); Boost.JSON for the enrollment messages
# (enrollment_json.hpp).
set(KYTHIRA_METAL_SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}")
set(KYTHIRA_METAL_INCLUDE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/include")
add_library(kythira_metal INTERFACE)
target_include_directories(kythira_metal INTERFACE "${KYTHIRA_METAL_INCLUDE_DIR}")
target_link_libraries(kythira_metal INTERFACE kythira_core_headers boost_json OpenSSL::Crypto)
target_compile_features(kythira_metal INTERFACE cxx_std_23)
# Support for antikythera hosts without a helm card (build_options.hpp).
target_compile_definitions(
    kythira_metal INTERFACE KYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS=$<BOOL:${KYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS}>)

# metal_node, the daemon, and kythira-metal, the CLI (cmd/), before
# the tests, which run it.
add_subdirectory(cmd)

# The tests, under the guard the top level enters tests/ with. tests/
# defines kythira_test_pch, which add_raft_completion_test links, so its
# presence is the check.
if(TARGET kythira_test_pch)
    add_subdirectory(tests)
endif()
