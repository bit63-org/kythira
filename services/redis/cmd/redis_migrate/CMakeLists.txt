# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# kythira-redis-migrate: the bulk-copy and RDB-file migration paths as a
# stand-alone tool (.kiro/specs/redis-migration-tooling/ task 8,
# Requirement 11.4). It speaks only RESP, so it needs no Raft stack and
# no future backend.
if(NOT KCONFIG_REDIS_MIGRATION)
    message(STATUS "kythira-redis-migrate: skipped (CONFIG_REDIS_MIGRATION is off)")
    return()
endif()
if(NOT Boost_FOUND OR NOT OpenSSL_FOUND)
    message(STATUS "kythira-redis-migrate: skipped (needs Boost and OpenSSL)")
    return()
endif()
find_package(Threads REQUIRED)

add_executable(kythira-redis-migrate main.cpp)
target_link_libraries(kythira-redis-migrate PRIVATE
    kythira_redis
    kythira_build_version
    Boost::system
    OpenSSL::SSL
    OpenSSL::Crypto
    Threads::Threads
)
target_compile_features(kythira-redis-migrate PRIVATE cxx_std_23)
set_target_properties(kythira-redis-migrate PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}"
)
