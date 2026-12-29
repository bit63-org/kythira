# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# The khold block service: khold_node, and later the block store, stripe
# group state machine, gateway and controller library
# (.kiro/specs/khold-block-service/, services/README.md).
#
# Entered from the top level only when KYTHIRA_BUILD_KHOLD is on
# (CONFIG_KHOLD, services/khold/Kconfig), after the core targets and tests/,
# so every core target and helper used here already exists. The core targets
# and variables this file and its subdirectories use are listed in README.md.

# The module's headers, as <kythira/khold/...>. Header-only, like the other
# modules. antikythera::proto (the antikythera-proto overlay port) carries
# hold wire versions 1 and 2, VolumeLayout and the reports; the top level
# found it before entering here.
set(KYTHIRA_KHOLD_SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}")
set(KYTHIRA_KHOLD_INCLUDE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/include")
add_library(kythira_khold INTERFACE)
target_include_directories(kythira_khold INTERFACE "${KYTHIRA_KHOLD_INCLUDE_DIR}")
target_link_libraries(kythira_khold INTERFACE kythira_core_headers antikythera::proto)
target_compile_features(kythira_khold INTERFACE cxx_std_23)
# Support for antikythera hosts without a helm card (top-level
# CMakeLists.txt). The khold service VM image, the one piece of it khold
# has, is built by metal's image init (image_khold_vm.hpp, gated there);
# the module carries the definition so every module reads the same value.
target_compile_definitions(
    kythira_khold INTERFACE KYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS=$<BOOL:${KYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS}>)

# antikythera's object store client (task 27b), compiled here from the
# sources the overlay port installs, for the same reason as the EC2
# module's mailbox codec: vcpkg would build it with the consumer's
# compiler, and it needs std::expected, which every khold build has. The
# snapshot upload (27e) and restore (28b) link it; the khold headers that
# only use its types (snapshot_geometry.hpp) need just antikythera::proto.
# antikythera's own tidy and fuzz legs check it.
find_package(Threads REQUIRED)
if(OpenSSL_FOUND AND ANTIKYTHERA_PROTO_OBJSTORE_SOURCES)
    add_library(kythira_khold_ak_objstore STATIC ${ANTIKYTHERA_PROTO_OBJSTORE_SOURCES})
    target_link_libraries(kythira_khold_ak_objstore
        PUBLIC antikythera::proto OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
    target_compile_features(kythira_khold_ak_objstore PUBLIC cxx_std_23)
    set_target_properties(kythira_khold_ak_objstore PROPERTIES CXX_CLANG_TIDY "")
endif()

# khold_node (task 1 placeholder; the daemon grows from task 13 on), before
# the tests, which run it.
add_subdirectory(cmd)

# The tests, under the guard the top level enters tests/ with. tests/
# defines kythira_test_pch, which add_raft_completion_test links, so its
# presence is the check.
if(TARGET kythira_test_pch)
    add_subdirectory(tests)
endif()
