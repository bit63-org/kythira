# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# The Amazon EC2-compatible module: the operation table from the pinned
# botocore model, ec2_node, and later the gateway, front end, data-layer
# state machines, workflows and the fleet link to antikythera's helm
# (.kiro/specs/ec2-compatible-api/, services/README.md).
#
# Entered from the top level only when KYTHIRA_BUILD_EC2 is on (CONFIG_EC2,
# services/ec2/Kconfig), after the core targets and tests/, so every core
# target and helper used here already exists. The core targets and variables
# this file and its subdirectories use are listed in README.md.

# The module's headers, as <kythira/ec2/...>. Header-only, like the other
# modules. OpenSSL for SigV4 and the link's TLS, antikythera::proto (the
# antikythera-proto overlay port) for proto::ec2_id and the link codecs; the
# top level found both before entering here.
set(KYTHIRA_EC2_SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}")
set(KYTHIRA_EC2_INCLUDE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/include")
add_library(kythira_ec2 INTERFACE)
target_include_directories(kythira_ec2 INTERFACE "${KYTHIRA_EC2_INCLUDE_DIR}")
target_link_libraries(kythira_ec2 INTERFACE kythira_core_headers OpenSSL::Crypto
                                            antikythera::proto)
target_compile_features(kythira_ec2 INTERFACE cxx_std_23)
# Support for antikythera hosts without a helm card (top-level
# CMakeLists.txt; ec2_helm_relay.hpp).
target_compile_definitions(
    kythira_ec2 INTERFACE KYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS=$<BOOL:${KYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS}>)
# EC2 may choose the host_storage card placement (top-level CMakeLists.txt).
target_compile_definitions(
    kythira_ec2 INTERFACE KYTHIRA_ANTIKYTHERA_HOST_STORAGE_VM=$<BOOL:${KYTHIRA_ANTIKYTHERA_HOST_STORAGE_VM}>)
# EC2 may use antikythera hosts' direct drives (top-level CMakeLists.txt).
target_compile_definitions(
    kythira_ec2 INTERFACE KYTHIRA_ANTIKYTHERA_DIRECT_DRIVES=$<BOOL:${KYTHIRA_ANTIKYTHERA_DIRECT_DRIVES}>)

# KYTHIRA_EC2_FLEET (top-level CMakeLists.txt): the toolchain has
# std::expected, so antikythera's link codecs compile. The headers that use
# them (the vectors test, signing, the fleet layer, the simulated backend,
# the volume master) are only included by targets built under this switch;
# on Clang 18 over libstdc++ 13 the rest of the module still builds and
# tests.
#
# Under it, kythira_ec2_fleet adds helm's mailbox slot codec (the commands
# inside an Envelope) and the hold volume master, compiled here from the
# sources the overlay port installs: the port cannot compile it, because vcpkg would build it with the
# consumer's compiler, Clang 18 included.
if(KYTHIRA_EC2_FLEET)
    target_compile_definitions(kythira_ec2 INTERFACE KYTHIRA_EC2_FLEET=1)
    add_library(kythira_ec2_ak_mailbox STATIC "${ANTIKYTHERA_PROTO_MAILBOX_SOURCE}")
    target_link_libraries(kythira_ec2_ak_mailbox PUBLIC antikythera::proto)
    target_compile_features(kythira_ec2_ak_mailbox PUBLIC cxx_std_23)
    # antikythera's code, checked by antikythera's own tidy and fuzz legs.
    set_target_properties(kythira_ec2_ak_mailbox PROPERTIES CXX_CLANG_TIDY "")
    # antikythera's hold volume master (task 9 links it rather than
    # porting it), likewise compiled here from the installed sources.
    add_library(kythira_ec2_ak_hold_master STATIC ${ANTIKYTHERA_PROTO_HOLD_MASTER_SOURCES})
    target_link_libraries(kythira_ec2_ak_hold_master PUBLIC antikythera::proto)
    target_compile_features(kythira_ec2_ak_hold_master PUBLIC cxx_std_23)
    set_target_properties(kythira_ec2_ak_hold_master PROPERTIES CXX_CLANG_TIDY "")
    add_library(kythira_ec2_fleet INTERFACE)
    target_link_libraries(kythira_ec2_fleet INTERFACE kythira_ec2 kythira_ec2_ak_mailbox
                                                      kythira_ec2_ak_hold_master)
endif()

# ec2_node (task 1 placeholder; the daemon grows from task 3 on), before the
# tests, which run it. cmd/ sets KYTHIRA_EC2_DATA_LAYER_AVAILABLE in this
# scope for tests/ (task 12a-1).
add_subdirectory(cmd)

# The tests, under the guard the top level enters tests/ with. tests/
# defines kythira_test_pch, which add_raft_completion_test links, so its
# presence is the check.
if(TARGET kythira_test_pch)
    add_subdirectory(tests)
endif()
