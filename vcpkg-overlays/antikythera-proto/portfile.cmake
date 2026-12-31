# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# Overlay port for antikythera's header-only wire formats
# (.kiro/specs/khold-block-service/ Requirement 1.4, and the overlay port
# .kiro/specs/ec2-compatible-api/ task 1 describes). See README.md.
#
# vcpkg_from_git rather than vcpkg_from_github: the commit id pins the
# content, so there is no archive hash to keep in step with GitHub's
# tarball generation (the same choice as the lua51 port).
vcpkg_from_git(
    OUT_SOURCE_PATH SOURCE_PATH
    URL https://github.com/bit63-org/antikythera.git
    # main on 2026-12-31 with bit63-org/antikythera#385 (hull task 13a:
    # the service_vm_layout link record 36 that metal now sends helm)
    # and the BlueField-2 host storage VM and direct-drive records after
    # it. Earlier pins: 0235015 (2026-12-30, #383, khold task 20: the
    # hold volume master's delete_migrated(), which removes a migration's
    # hold end without erasing the lineage the khold end still serves),
    # fd0a56a (2026-12-29, #371 and #372, khold task 19: SourceKind::mirror, the hold volume master's
    # mirror-target calls, and AttachmentState::mirroring), ddf098c
    # (2026-12-28, #364, #365 and #370: ObjectStore list/remove, S3
    # ListObjectsV2 and DELETE, the VolumeLayout source section, 2^24-chunk
    # manifests), 68b7afc (2026-12-28, #362, the service VM reports and
    # SERVICE_VM mailbox command), c3ff274 (2026-12-16, #224, the hold
    # volume master's export/restore interface).
    REF b99140d7bf127bc0db034868f6610e552923a2cc
    FETCH_REF main
)

# Only the headers src/proto/ includes: every proto header, and the two
# src/common/ helpers they use (wire.hpp, crc32c.hpp); plus helm's mailbox
# slot codec, whose signed slot is the command a controller sends inside an
# Envelope (helm/mailbox.hpp and the helm/device_pool.hpp numbering its
# source checks against). They keep their relative layout under
# include/antikythera/, so `#include "common/wire.hpp"` inside a proto header
# resolves against the one include directory the config file exports.
#
# The mailbox codec's source (helm/mailbox.cpp, standard library only) is
# installed as source under share/, not compiled here: it needs
# std::expected, which kythira's Clang 18 legs lack, and vcpkg builds ports
# with the consumer's compiler. kythira compiles it itself where the
# toolchain can (services/ec2/CMakeLists.txt, KYTHIRA_EC2_FLEET), from the
# path the config file exports as ANTIKYTHERA_PROTO_MAILBOX_SOURCE.
file(GLOB AK_PROTO_HEADERS "${SOURCE_PATH}/src/proto/*.hpp")
file(INSTALL ${AK_PROTO_HEADERS}
     DESTINATION "${CURRENT_PACKAGES_DIR}/include/antikythera/proto")
file(INSTALL
     "${SOURCE_PATH}/src/common/wire.hpp"
     "${SOURCE_PATH}/src/common/crc32c.hpp"
     DESTINATION "${CURRENT_PACKAGES_DIR}/include/antikythera/common")
file(INSTALL
     "${SOURCE_PATH}/src/helm/mailbox.hpp"
     "${SOURCE_PATH}/src/helm/device_pool.hpp"
     DESTINATION "${CURRENT_PACKAGES_DIR}/include/antikythera/helm")
file(INSTALL "${SOURCE_PATH}/src/helm/mailbox.cpp"
     DESTINATION "${CURRENT_PACKAGES_DIR}/share/${PORT}/src/helm")
# The hold volume master (ec2-compatible-api task 9 links it rather than
# porting it): its headers beside the proto ones, and its two sources
# (standard library and proto headers only) as source, for the same reason
# as the mailbox codec. kythira compiles them under KYTHIRA_EC2_FLEET from
# ANTIKYTHERA_PROTO_HOLD_MASTER_SOURCES.
file(INSTALL
     "${SOURCE_PATH}/src/hold/master/master.hpp"
     "${SOURCE_PATH}/src/hold/master/master_state.hpp"
     DESTINATION "${CURRENT_PACKAGES_DIR}/include/antikythera/hold/master")
file(INSTALL
     "${SOURCE_PATH}/src/hold/master/master.cpp"
     "${SOURCE_PATH}/src/hold/master/master_state.cpp"
     DESTINATION "${CURRENT_PACKAGES_DIR}/share/${PORT}/src/hold/master")

# antikythera's object store client (khold task 27b: snapshots upload
# chunks and column parts, restores fetch them): the image manifest,
# ObjectStore and its S3 client, SigV4, the HTTP response and
# ListObjectsV2 parsers, the streamed manifest reader, Fetcher and
# ChunkCache. Standard library, OpenSSL
# and common/wire.hpp only. Headers beside the proto ones, sources as
# source for the consumer to compile (std::expected, as for the mailbox
# codec), named in ANTIKYTHERA_PROTO_OBJSTORE_SOURCES.
file(GLOB AK_OBJSTORE_HEADERS "${SOURCE_PATH}/src/objstore/*.hpp")
file(GLOB AK_OBJSTORE_SOURCES "${SOURCE_PATH}/src/objstore/*.cpp")
file(INSTALL ${AK_OBJSTORE_HEADERS}
     DESTINATION "${CURRENT_PACKAGES_DIR}/include/antikythera/objstore")
file(INSTALL ${AK_OBJSTORE_SOURCES}
     DESTINATION "${CURRENT_PACKAGES_DIR}/share/${PORT}/src/objstore")

file(INSTALL "${CMAKE_CURRENT_LIST_DIR}/antikythera-proto-config.cmake"
     DESTINATION "${CURRENT_PACKAGES_DIR}/share/${PORT}")
file(INSTALL "${CMAKE_CURRENT_LIST_DIR}/usage"
     DESTINATION "${CURRENT_PACKAGES_DIR}/share/${PORT}")
vcpkg_install_copyright(FILE_LIST "${SOURCE_PATH}/LICENSE")

set(VCPKG_POLICY_EMPTY_PACKAGE enabled)
set(VCPKG_POLICY_HEADER_ONLY enabled)
