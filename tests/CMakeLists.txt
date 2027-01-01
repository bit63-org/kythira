# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# Test configuration
find_package(Boost REQUIRED COMPONENTS unit_test_framework)

# Every target in this directory and below it, the shared PCH included,
# compiles at KYTHIRA_TEST_OPTIMIZATION's level (default: the Release flags;
# cmake/kythira_test_optimization.cmake). services/<svc>/tests/ call it too,
# so their REUSE_FROM kythira_test_pch targets match the PCH's level.
kythira_apply_test_optimization()

# ── Shared precompiled header ──────────────────────────────────────────────────
# One PCH compilation is shared across all test executables via REUSE_FROM.
# pch_stub.cpp is an empty TU that gives CMake somewhere to attach the PCH.
add_library(kythira_test_pch STATIC pch_stub.cpp)
target_link_libraries(kythira_test_pch PUBLIC
    network_simulator
    Boost::unit_test_framework
)
if(TARGET Folly::folly)
    target_link_libraries(kythira_test_pch PUBLIC Folly::folly)
endif()
if(EXISTS "${_VCPKG_INSTALLED_DIR}/${KYTHIRA_VCPKG_TRIPLET}/lib/libboost_json.a")
    target_link_libraries(kythira_test_pch PUBLIC
        "${_VCPKG_INSTALLED_DIR}/${KYTHIRA_VCPKG_TRIPLET}/lib/libboost_json.a")
elseif(TARGET Boost::json)
    target_link_libraries(kythira_test_pch PUBLIC Boost::json)
endif()
if(EXISTS "${_VCPKG_INSTALLED_DIR}/${KYTHIRA_VCPKG_TRIPLET}/lib/libboost_context.a")
    target_link_libraries(kythira_test_pch PUBLIC
        "${_VCPKG_INSTALLED_DIR}/${KYTHIRA_VCPKG_TRIPLET}/lib/libboost_context.a")
elseif(TARGET Boost::context)
    target_link_libraries(kythira_test_pch PUBLIC Boost::context)
endif()
target_compile_features(kythira_test_pch PUBLIC cxx_std_23)
target_precompile_headers(kythira_test_pch PUBLIC
    <algorithm>
    <atomic>
    <chrono>
    <cstdint>
    <functional>
    <memory>
    <optional>
    <random>
    <stdexcept>
    <string>
    <thread>
    <utility>
    <vector>
)
# <boost/test/unit_test.hpp> is NOT in the PCH: it requires BOOST_TEST_MODULE to
# be defined before inclusion (to emit init_unit_test_suite), and that macro
# differs per test. Each TU keeps its own #define + #include as before.
if(TARGET Folly::folly)
    target_precompile_headers(kythira_test_pch PUBLIC <folly/init/Init.h>)
endif()
# ──────────────────────────────────────────────────────────────────────────────

# Helper function for creating test executables
function(add_network_test test_name source_file)
    add_executable(${test_name} ${source_file})
    target_link_libraries(${test_name} PRIVATE kythira_test_pch)
    target_precompile_headers(${test_name} REUSE_FROM kythira_test_pch)
    add_test(NAME ${test_name} COMMAND ${test_name})
endfunction()

# add_raft_completion_test lives in cmake/kythira_test_helpers.cmake, so the
# service modules under services/ register their tests the same way.
include(kythira_test_helpers)

# Helper for stdexec-future-backend spec tests (.kiro/specs/stdexec-future-backend/).
# kythira_test_pch already links STDEXEC::stdexec/TBB::tbb and defines
# KYTHIRA_HAS_STDEXEC when stdexec_FOUND (root CMakeLists.txt), so no extra
# per-target wiring is needed beyond gating registration itself — callers
# wrap each add_stdexec_test() call in if(stdexec_FOUND) so these targets
# simply don't exist when the optional dependency isn't available
# (Requirement 4.3). "stdexec"/"future-backend" labels let
# `ctest -L stdexec` / `ctest -LE stdexec` select or exclude this suite.
function(add_stdexec_test test_name source_file)
    add_executable(${test_name} ${source_file})
    target_link_libraries(${test_name} PRIVATE kythira_test_pch)
    target_precompile_headers(${test_name} REUSE_FROM kythira_test_pch)
    add_test(NAME ${test_name} COMMAND ${test_name})
    set_tests_properties(${test_name} PROPERTIES LABELS "stdexec;future-backend")
endfunction()

# Helper for boost-future-backend spec tests (.kiro/specs/boost-future-backend/).
# kythira_test_pch already links Boost::thread and defines
# BOOST_THREAD_VERSION=4/BOOST_THREAD_PROVIDES_EXECUTORS/
# KYTHIRA_HAS_BOOST_FUTURE when the backend is enabled (root CMakeLists.txt,
# KYTHIRA_BUILD_BOOST_FUTURE_BACKEND or KYTHIRA_DEFAULT_FUTURE_BACKEND=boost)
# — unlike stdexec, boost-thread is already a required (non-optional)
# project dependency, so this is an opt-in build-time cost, not an
# optional-dependency-availability gate; callers wrap each
# add_boost_future_test() call in the same condition so these targets
# simply don't exist otherwise. "boost-future"/"future-backend" labels let
# `ctest -L boost-future` / `ctest -LE boost-future` select or exclude
# this suite, mirroring the stdexec label convention exactly.
function(add_boost_future_test test_name source_file)
    add_executable(${test_name} ${source_file})
    target_link_libraries(${test_name} PRIVATE kythira_test_pch)
    target_precompile_headers(${test_name} REUSE_FROM kythira_test_pch)
    add_test(NAME ${test_name} COMMAND ${test_name})
    set_tests_properties(${test_name} PROPERTIES LABELS "boost-future;future-backend")
endfunction()

# Helper for boost-beast-http-transport spec tests
# (.kiro/specs/boost-beast-http-transport/). Only present when
# KYTHIRA_BUILD_BOOST_BEAST_TRANSPORT was enabled at configure time (root
# CMakeLists.txt) -- callers wrap each add_beast_test() call in that
# condition, the same "targets simply don't exist otherwise" pattern
# add_stdexec_test()/add_boost_future_test() use. Boost::beast is
# header-only (no library to link, just include dirs -- already carried by
# the Boost::beast target itself), but this transport calls raw OpenSSL
# APIs directly (unlike network_simulator's other consumers, which reach
# OpenSSL only indirectly through httplib/Folly), so OpenSSL::SSL/Crypto are
# linked explicitly, matching the same opt-in pattern used by e.g.
# http_ssl_configuration_property_test. All tests carry the "beast-http"
# label (design.md Testing Strategy, point 5), letting `ctest -L beast-http`
# select or `-LE beast-http` exclude this suite.
function(add_beast_test test_name source_file)
    add_executable(${test_name} ${source_file})
    # Every target this helper builds is in the `heavy_tu` Ninja job pool --
    # at most one memory-heavy translation unit compiling at a time, declared
    # in the top-level CMakeLists.txt beside the per-TU compiler-RSS table.
    # The seven Beast tests measure 3,501 to 4,422 MiB apiece under the
    # stdexec backend; there is no cheap target here. Two of them were pooled
    # individually first, and the other five were left out on the arithmetic
    # that one pooled 5.9 GiB compile beside two unpooled Beast compiles fits
    # a 16 GiB runner. It fits on paper, at about 14 GiB, and the leg then
    # failed twice more with nothing in the tree changed under it -- see the
    # top-level comment. Pooling the whole family takes the worst case from
    # ~14 GiB to under 10 GiB, at the cost of serialising about 13 minutes of
    # compile -- which the other two workers overlap only if the pooled chain
    # is scheduled early enough, which is why the pooled targets are declared
    # in the first section of this file (see the comment there, and the
    # measured tail in the top-level comment).
    set_target_properties(${test_name} PROPERTIES JOB_POOL_COMPILE heavy_tu)
    target_link_libraries(${test_name} PRIVATE kythira_test_pch Boost::beast)
    if(TARGET OpenSSL::SSL)
        target_link_libraries(${test_name} PRIVATE OpenSSL::SSL OpenSSL::Crypto)
    endif()
    if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        # Root CMakeLists.txt's ENABLE_COVERAGE branch documents the same gap:
        # clang with GCC's libstdc++ doesn't provide __atomic_is_lock_free as a
        # compiler builtin the way GCC does. Every other test target in this
        # project happens to link something that already pulls in libatomic
        # transitively; this is the first target whose own std::atomic<bool>/
        # std::atomic<std::size_t> usage (boost_beast_server's _running/
        # _live_sessions) surfaces the gap directly, independent of whether
        # coverage is enabled.
        target_link_libraries(${test_name} PRIVATE atomic)
    endif()
    target_precompile_headers(${test_name} REUSE_FROM kythira_test_pch)
    add_test(NAME ${test_name} COMMAND ${test_name})
    set_tests_properties(${test_name} PROPERTIES LABELS "beast-http")
endfunction()

# Helper for proxygen-http-transport spec tests
# (.kiro/specs/proxygen-http-transport/). Only present when
# KYTHIRA_BUILD_PROXYGEN_TRANSPORT was enabled at configure time (root
# CMakeLists.txt) -- callers wrap each add_proxygen_test() call in that
# condition, the same "targets simply don't exist otherwise" pattern
# add_beast_test() uses. Links proxygen::proxygen (client: HTTPConnector/
# HTTPUpstreamSession) and proxygen::proxygenhttpserver (server: HTTPServer)
# explicitly, plus Folly::folly (this feature's headers include Folly
# unconditionally, matching future.hpp's own posture). All tests carry the
# "proxygen-http" label (Requirement 19.6), letting `ctest -L proxygen-http`
# select or `-LE proxygen-http` exclude this suite.
# The `heavy_tu` Ninja job pool -- at most one memory-heavy translation unit
# compiling at a time -- is DECLARED IN THE TOP-LEVEL CMakeLists.txt, which
# also carries the per-TU compiler-RSS measurements and the reasoning. It moved
# there when `cmd/multi_raft_node` joined it: this directory is added
# conditionally, and a target naming a pool that was never declared makes Ninja
# fail with "unknown pool".
#
# The members declared here are the HTTP-transport tests that compile Beast,
# Proxygen and cpp-httplib in one translation unit --
# three_way_http_transport_equivalence_test measures 5,649 MiB on its own.

function(add_proxygen_test test_name source_file)
    add_executable(${test_name} ${source_file})
    set_target_properties(${test_name} PROPERTIES JOB_POOL_COMPILE heavy_tu)
    target_link_libraries(${test_name} PRIVATE kythira_test_pch
        proxygen::proxygen proxygen::proxygenhttpserver Folly::folly)
    if(TARGET OpenSSL::SSL)
        target_link_libraries(${test_name} PRIVATE OpenSSL::SSL OpenSSL::Crypto)
    endif()
    if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        # See add_beast_test()'s own comment: the first target to bring in
        # std::atomic<...> usage without something else already pulling in
        # libatomic transitively needs it linked explicitly under
        # clang+libstdc++.
        target_link_libraries(${test_name} PRIVATE atomic)
    endif()
    target_precompile_headers(${test_name} REUSE_FROM kythira_test_pch)
    add_test(NAME ${test_name} COMMAND ${test_name})
    set_tests_properties(${test_name} PROPERTIES LABELS "proxygen-http")
endfunction()

# ── The `heavy_tu` pool's members, declared FIRST on purpose ──────────────────
#
# Every target in this section compiles in the `heavy_tu` Ninja job pool (see
# the top-level CMakeLists.txt for the pool and its measurements). Ninja 1.11,
# the version on the ubuntu-24.04 runners, pops ready edges in build.ninja
# order, and CMake writes targets in declaration order -- so where a target is
# declared decides WHEN Ninja starts it. Measured on the stdexec leg (run
# 33884029194): with these declared at the end of this file, the pool's
# serialised chain of ten compiles did not start until step 509 of 1115, ran
# for 31 minutes, and finished 9 minutes after every other step, with the two
# other `-j3` workers idle for that tail. Declared here, before every ordinary
# test, the same chain starts at the beginning of the build and overlaps the
# thousand steps that do not need it. Nothing in this section depends on
# anything declared after it: the helpers above, `kythira_test_pch`, and the
# transport targets found by the root CMakeLists.txt are all it uses.
#
# This is a scheduling hint by position, not a mechanism: a Ninja that
# schedules by critical path (1.12 and later, given a .ninja_log) ignores it,
# and the worst case is then today's tail, not a failure.
#
# ELEVEN POOL MEMBERS ARE DELIBERATELY NOT IN THIS SECTION: multi_raft_scale_test,
# multi_raft_driver_agreement_test, and the nine bench_rows/ translation units
# in multi_raft_bench_rows -- all declared with the rest of the multi-Raft suite
# around a third of the way down this file. They were left where they are
# because moving them means moving kythira_wire_multi_raft_bench() and its call
# sites past every `if(TARGET ...)` they depend on, which is a larger and
# riskier edit than the scheduling it would buy. Position is an optimisation;
# membership is the fix. If the pooled chain ever does become the critical path
# of a cold stdexec build, moving them is the first thing to try.
#
# This used to read FOUR, and to say that "the two 20-plus-GiB members among
# them are why the pool matters at all, so a mistake there costs more than a
# tail". THERE ARE NO 20-GiB MEMBERS ANY MORE. Those two were
# multi_raft_http_benchmark_test and multi_raft_performance_report, split one
# (transport x wire serializer) pair per file on September 10, 2026; they cost
# 2,570 and 2,557 MiB now and are not pool members at all. The count went up
# because nine files replaced two, and the stake went down: the heaviest thing
# out of position is 3,807 MiB, which is less than what was already in this
# section.

# ── boost-beast-http-transport (.kiro/specs/boost-beast-http-transport/) ─────
# One-file-per-concern layout, one-to-one with tests/http_client_*/
# tests/http_server_*/tests/http_integration_test.cpp/tests/http_ssl_*
# (previously a single tests/beast_transport_test.cpp; split per this spec's
# tasks.md Known Follow-ups). Each file picks its own disjoint port range, so
# these can safely run concurrently under `ctest -j` alongside each other and
# alongside beast_cross_transport_equivalence_test below.
# The HTTP transports' client and server over the canonical test bundles
# (support/*_transport_bundles.hpp, which declare them `extern`), compiled
# once for the tests that name them instead of in each
# (.kiro/specs/heavy-translation-unit-split/ task 5). Built here so they have
# the tests' flags, optimization level and future backend, and declared in
# this first section so the pooled ones are scheduled early like the tests
# that link them. The Beast and Proxygen ones are pooled for the same reason
# as add_beast_test()/add_proxygen_test(): each is one of those tests' worth
# of compiler RSS.
if(TARGET httplib::httplib)
    add_library(kythira_test_httplib_instantiations STATIC support/instantiate_httplib_json.cpp)
    target_link_libraries(kythira_test_httplib_instantiations PUBLIC kythira_test_pch)
endif()
if(KYTHIRA_BUILD_BOOST_BEAST_TRANSPORT)
    add_library(kythira_test_beast_instantiations STATIC support/instantiate_beast_json.cpp)
    set_target_properties(kythira_test_beast_instantiations PROPERTIES JOB_POOL_COMPILE heavy_tu)
    target_link_libraries(kythira_test_beast_instantiations PUBLIC kythira_test_pch Boost::beast)
    if(TARGET OpenSSL::SSL)
        target_link_libraries(kythira_test_beast_instantiations PUBLIC OpenSSL::SSL OpenSSL::Crypto)
    endif()
    if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        # See add_beast_test().
        target_link_libraries(kythira_test_beast_instantiations PUBLIC atomic)
    endif()
endif()
if(KYTHIRA_BUILD_PROXYGEN_TRANSPORT)
    add_library(kythira_test_proxygen_instantiations STATIC support/instantiate_proxygen_json.cpp)
    set_target_properties(kythira_test_proxygen_instantiations PROPERTIES JOB_POOL_COMPILE heavy_tu)
    target_link_libraries(kythira_test_proxygen_instantiations PUBLIC kythira_test_pch
        proxygen::proxygen proxygen::proxygenhttpserver Folly::folly)
    if(TARGET OpenSSL::SSL)
        target_link_libraries(kythira_test_proxygen_instantiations PUBLIC OpenSSL::SSL OpenSSL::Crypto)
    endif()
    if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        # See add_proxygen_test().
        target_link_libraries(kythira_test_proxygen_instantiations PUBLIC atomic)
    endif()
endif()

if(KYTHIRA_BUILD_BOOST_BEAST_TRANSPORT)
    # Requirement 7.3's 415 retry, over Beast. Each transport implements the
    # retry itself, so each needs its own runtime evidence; Beast's is the chain
    # where the retry sits outside the connection-teardown handler.
    add_beast_test(beast_negotiation_retry_test beast_negotiation_retry_test.cpp)
    add_beast_test(beast_client_test beast_client_test.cpp)
    target_link_libraries(beast_client_test PRIVATE kythira_test_beast_instantiations)
    add_beast_test(beast_server_test beast_server_test.cpp)
    target_link_libraries(beast_server_test PRIVATE kythira_test_beast_instantiations)
    add_beast_test(beast_integration_test beast_integration_test.cpp)
    target_link_libraries(beast_integration_test PRIVATE kythira_test_beast_instantiations)
    add_beast_test(beast_ssl_test beast_ssl_test.cpp)
    target_link_libraries(beast_ssl_test PRIVATE kythira_test_beast_instantiations)
    # Textual and composite node ids (.kiro/specs/cloud-composite-node-ids/
    # tasks 6.2, 6.5): every RPC to a std::string and an aws_ec2_node_id
    # target, and the HTTPS host binding with a textual target. Its
    # certificates come from the test CA.
    if(TARGET certificate_authority)
        add_beast_test(beast_textual_node_id_test beast_textual_node_id_test.cpp)
        target_link_libraries(beast_textual_node_id_test PRIVATE kythira_test_beast_instantiations)
        target_link_libraries(beast_textual_node_id_test PRIVATE certificate_authority)
    else()
        message(STATUS "beast_textual_node_id_test: skipped (requires certificate_authority)")
    endif()
    # kythira_node's host over its real transport: two modules' multi-raft
    # hosts on one Beast listener per node
    # (.kiro/specs/service-colocation/ task 3).
    add_beast_test(kythira_node_host_test kythira_node_host_test.cpp)
    target_link_libraries(kythira_node_host_test PRIVATE kythira_host_node_id)
else()
    message(STATUS "beast_client_test: skipped (requires KYTHIRA_BUILD_BOOST_BEAST_TRANSPORT)")
    message(STATUS "beast_server_test: skipped (requires KYTHIRA_BUILD_BOOST_BEAST_TRANSPORT)")
    message(STATUS "beast_integration_test: skipped (requires KYTHIRA_BUILD_BOOST_BEAST_TRANSPORT)")
    message(STATUS "beast_ssl_test: skipped (requires KYTHIRA_BUILD_BOOST_BEAST_TRANSPORT)")
    message(STATUS "beast_textual_node_id_test: skipped (requires KYTHIRA_BUILD_BOOST_BEAST_TRANSPORT)")
endif()
# Task 15 (Property 9): cpp_httplib_client/server vs. boost_beast_client/
# server run against the same RPC sequence -- needs both transports enabled,
# not just Beast (network_simulator's INTERFACE target, already linked
# transitively via kythira_test_pch, carries httplib::httplib whenever it was
# found, so add_beast_test() doesn't need to name it explicitly).
if(KYTHIRA_BUILD_BOOST_BEAST_TRANSPORT AND TARGET httplib::httplib)
    add_beast_test(beast_cross_transport_equivalence_test
        beast_cross_transport_equivalence_test.cpp)
    target_link_libraries(beast_cross_transport_equivalence_test PRIVATE
        kythira_test_beast_instantiations kythira_test_httplib_instantiations)
    # The interop axis the equivalence test above does *not* cover: one
    # implementation's client against a different implementation's server.
    # Both suites instantiate both transports; only this one pairs them
    # off-diagonal. Same dependency pair, so it is gated identically.
    add_beast_test(http_implementation_interop_test
        http_implementation_interop_test.cpp)
    target_link_libraries(http_implementation_interop_test PRIVATE
        kythira_test_beast_instantiations kythira_test_httplib_instantiations)
    # Both are in the `heavy_tu` pool, as every add_beast_test() target now
    # is. These two were pooled first and individually: measuring said the
    # pair are 4,422 MiB and 4,420 MiB -- two MiB apart, gated by the same
    # `if()`, built by the same helper, and the same shape -- and only one of
    # them had been bounded. The helper carries the property since the rest
    # of the family, at 3,501 to 4,373 MiB, turned out to need it too.
else()
    message(STATUS "beast_cross_transport_equivalence_test: skipped (requires KYTHIRA_BUILD_BOOST_BEAST_TRANSPORT and httplib)")
    message(STATUS "http_implementation_interop_test: skipped (requires KYTHIRA_BUILD_BOOST_BEAST_TRANSPORT and httplib)")
endif()
# ── proxygen-http-transport (.kiro/specs/proxygen-http-transport/) ───────────
if(KYTHIRA_BUILD_PROXYGEN_TRANSPORT)
    add_proxygen_test(proxygen_transport_test proxygen_transport_test.cpp)
    # Textual and composite node ids (.kiro/specs/cloud-composite-node-ids/
    # tasks 6.2, 6.5): every RPC to a std::string and an aws_ec2_node_id
    # target, and the HTTPS host binding with a textual target. Its
    # certificates come from the test CA.
    if(TARGET certificate_authority)
        add_proxygen_test(proxygen_textual_node_id_test proxygen_textual_node_id_test.cpp)
        target_link_libraries(proxygen_textual_node_id_test PRIVATE kythira_test_proxygen_instantiations)
        target_link_libraries(proxygen_textual_node_id_test PRIVATE certificate_authority)
    else()
        message(STATUS "proxygen_textual_node_id_test: skipped (requires certificate_authority)")
    endif()
else()
    message(STATUS "proxygen_transport_test: skipped (requires KYTHIRA_BUILD_PROXYGEN_TRANSPORT)")
    message(STATUS "proxygen_textual_node_id_test: skipped (requires KYTHIRA_BUILD_PROXYGEN_TRANSPORT)")
endif()
# transport-multi-serializer Task 10a: content negotiation against a live
# proxygen_server, driven by a raw httplib::Client. Gated on cpp-httplib as
# well as Proxygen -- the client has to send headers proxygen_client would
# never send (an unsupported Content-Type, an unsatisfiable Accept), which is
# the only way to reach the 415/406 branches at all.
if(KYTHIRA_BUILD_PROXYGEN_TRANSPORT AND TARGET httplib::httplib)
    add_proxygen_test(proxygen_negotiation_integration_test
        proxygen_negotiation_integration_test.cpp)
else()
    message(STATUS "proxygen_negotiation_integration_test: skipped (requires KYTHIRA_BUILD_PROXYGEN_TRANSPORT and httplib)")
endif()
# Requirement 19.5 (.kiro/specs/proxygen-http-transport/) / Task 15
# (.kiro/specs/boost-beast-http-transport/, that spec's own stated
# prerequisite for this one): needs cpp-httplib, Boost.Beast, and Proxygen
# all linked into the same binary, so it's gated on both transport flags
# rather than either add_beast_test()/add_proxygen_test() alone -- mirrors
# examples/raft/http_transport_comparison_benchmark.cpp's identical gating
# and dependency set.
if(KYTHIRA_BUILD_BOOST_BEAST_TRANSPORT AND KYTHIRA_BUILD_PROXYGEN_TRANSPORT)
    add_executable(three_way_http_transport_equivalence_test three_way_http_transport_equivalence_test.cpp)
    # MEASURED AT 5,649 MiB of compiler RSS under stdexec -- the heaviest TU in
    # the tree, because it instantiates Beast, Proxygen and cpp-httplib
    # together. Three of this class at once is what put the runner at 109 MiB
    # available with 19 GiB swapped.
    set_target_properties(three_way_http_transport_equivalence_test PROPERTIES
        JOB_POOL_COMPILE heavy_tu)
    target_link_libraries(three_way_http_transport_equivalence_test PRIVATE kythira_test_pch
        Boost::beast proxygen::proxygen proxygen::proxygenhttpserver Folly::folly)
    target_link_libraries(three_way_http_transport_equivalence_test PRIVATE
        kythira_test_httplib_instantiations kythira_test_beast_instantiations
        kythira_test_proxygen_instantiations)
    if(TARGET OpenSSL::SSL)
        target_link_libraries(three_way_http_transport_equivalence_test PRIVATE OpenSSL::SSL OpenSSL::Crypto)
    endif()
    if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        # See add_beast_test()'s/add_proxygen_test()'s own identical comment.
        target_link_libraries(three_way_http_transport_equivalence_test PRIVATE atomic)
    endif()
    target_precompile_headers(three_way_http_transport_equivalence_test REUSE_FROM kythira_test_pch)
    add_test(NAME three_way_http_transport_equivalence_test COMMAND three_way_http_transport_equivalence_test)
    set_tests_properties(three_way_http_transport_equivalence_test PROPERTIES
        LABELS "beast-http;proxygen-http"
        TIMEOUT 180)

    # The interop axis the equivalence test above does *not* cover, for the
    # four grid cells that involve Proxygen (doc/TODO.md, "client-implementation
    # x server-implementation interop grid"). Same three-transport dependency
    # set and the same gating, for the same reason: one implementation's client
    # has to meet a different implementation's server in a single process. The
    # httplib <-> Beast cells need neither Proxygen nor Folly and stay in
    # http_implementation_interop_test, which builds on every default leg.
    add_executable(proxygen_implementation_interop_test proxygen_implementation_interop_test.cpp)
    # Pooled on SHAPE, not on a measurement of its own: it instantiates Beast,
    # Proxygen and cpp-httplib in one translation unit exactly as
    # three_way_http_transport_equivalence_test (5,649 MiB) does, and it is
    # declared in this first-scheduled section, where an unpooled 5 GiB
    # compile would run beside a pooled one from step 1. The same reasoning
    # put beast_cross_transport_equivalence_test in the pool; measure it and
    # move the figure into the top-level table when the leg is next
    # instrumented.
    set_target_properties(proxygen_implementation_interop_test PROPERTIES
        JOB_POOL_COMPILE heavy_tu)
    target_link_libraries(proxygen_implementation_interop_test PRIVATE kythira_test_pch
        Boost::beast proxygen::proxygen proxygen::proxygenhttpserver Folly::folly)
    target_link_libraries(proxygen_implementation_interop_test PRIVATE
        kythira_test_httplib_instantiations kythira_test_beast_instantiations
        kythira_test_proxygen_instantiations)
    if(TARGET OpenSSL::SSL)
        target_link_libraries(proxygen_implementation_interop_test PRIVATE OpenSSL::SSL OpenSSL::Crypto)
    endif()
    if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        # See add_beast_test()'s/add_proxygen_test()'s own identical comment.
        target_link_libraries(proxygen_implementation_interop_test PRIVATE atomic)
    endif()
    target_precompile_headers(proxygen_implementation_interop_test REUSE_FROM kythira_test_pch)
    add_test(NAME proxygen_implementation_interop_test COMMAND proxygen_implementation_interop_test)
    set_tests_properties(proxygen_implementation_interop_test PROPERTIES
        LABELS "beast-http;proxygen-http"
        TIMEOUT 180)
else()
    message(STATUS "three_way_http_transport_equivalence_test: skipped (requires both "
                    "KYTHIRA_BUILD_BOOST_BEAST_TRANSPORT and KYTHIRA_BUILD_PROXYGEN_TRANSPORT)")
    message(STATUS "proxygen_implementation_interop_test: skipped (requires both "
                    "KYTHIRA_BUILD_BOOST_BEAST_TRANSPORT and KYTHIRA_BUILD_PROXYGEN_TRANSPORT)")
endif()

# Test files
add_network_test(concept_test concept_test.cpp)
add_network_test(folly_concept_compilation_property_test folly_concept_compilation_property_test.cpp)
add_network_test(future_factory_concept_test future_factory_concept_test.cpp)
if(TARGET Folly::folly)
    add_network_test(folly_semi_promise_concept_compliance_test folly_semi_promise_concept_compliance_test.cpp)
else()
    message(STATUS "folly_semi_promise_concept_compliance_test: skipped (requires Folly)")
endif()
if(TARGET Folly::folly)
    add_network_test(kythira_semi_promise_concept_compliance_property_test kythira_semi_promise_concept_compliance_property_test.cpp)
else()
    message(STATUS "kythira_semi_promise_concept_compliance_property_test: skipped (requires Folly)")
endif()
if(TARGET Folly::folly)
    add_network_test(kythira_promise_concept_compliance_property_test kythira_promise_concept_compliance_property_test.cpp)
else()
    message(STATUS "kythira_promise_concept_compliance_property_test: skipped (requires Folly)")
endif()
add_network_test(kythira_promise_future_retrieval_property_test kythira_promise_future_retrieval_property_test.cpp)
add_network_test(kythira_semi_promise_value_exception_handling_property_test kythira_semi_promise_value_exception_handling_property_test.cpp)
if(TARGET Folly::folly)
    add_network_test(folly_promise_concept_compliance_test folly_promise_concept_compliance_test.cpp)
else()
    message(STATUS "folly_promise_concept_compliance_test: skipped (requires Folly)")
endif()
if(TARGET Folly::folly)
    add_network_test(folly_executor_concept_compliance_property_test folly_executor_concept_compliance_property_test.cpp)
else()
    message(STATUS "folly_executor_concept_compliance_property_test: skipped (requires Folly)")
endif()
if(TARGET Folly::folly)
    add_network_test(kythira_executor_concept_compliance_property_test kythira_executor_concept_compliance_property_test.cpp)
else()
    message(STATUS "kythira_executor_concept_compliance_property_test: skipped (requires Folly)")
endif()
if(TARGET Folly::folly)
    add_network_test(kythira_executor_work_submission_property_test kythira_executor_work_submission_property_test.cpp)
else()
    message(STATUS "kythira_executor_work_submission_property_test: skipped (requires Folly)")
endif()
if(TARGET Folly::folly)
    add_network_test(folly_future_concept_compliance_property_test folly_future_concept_compliance_property_test.cpp)

else()
    message(STATUS "folly_future_concept_compliance_property_test: skipped (requires Folly)")
endif()
# State machine tests
add_raft_completion_test(state_machine_snapshot_round_trip_property_test state_machine_snapshot_round_trip_property_test.cpp)
add_raft_completion_test(state_machine_idempotency_property_test state_machine_idempotency_property_test.cpp)
add_raft_completion_test(state_machine_determinism_property_test state_machine_determinism_property_test.cpp)
add_raft_completion_test(state_machine_performance_benchmark state_machine_performance_benchmark.cpp)
add_raft_completion_test(state_machine_apply_performance_property_test state_machine_apply_performance_property_test.cpp)
# .kiro/specs/persistent-state-machine/ task 1: the kv_engine and
# persistent_state_machine concepts, the snapshot manifest, memory_kv_engine
# and the engine conformance suite (tests/kv_engine_conformance.hpp, which the
# RocksDB engine reuses). The Redis and build-cache state machines are
# type-checked with the Redis module (services/redis/tests/).
add_raft_completion_test(persistent_state_machine_test persistent_state_machine_test.cpp)
target_link_libraries(persistent_state_machine_test PRIVATE OpenSSL::Crypto)
# file-install-snapshot task 3: the format-1 stream reader (leader) and
# writer (follower) over real files in a temp directory, including chunks
# that span files, zero-length files, corruption and reopen after a crash.
add_raft_completion_test(snapshot_stream_test snapshot_stream_test.cpp)
target_link_libraries(snapshot_stream_test PRIVATE OpenSSL::Crypto)
# persistent-state-machine task 3: node<Types> over a persistent state
# machine (tests/persistent_register_state_machine.hpp): restart at the
# engine's applied index, metadata-only snapshots, compaction bound by the
# durable applied index, crash and replay, reads; and file-install-snapshot
# tasks 4-6: format-1 InstallSnapshot staged, ingested, sent, resumed
# and paced.
add_raft_completion_test(persistent_node_integration_test persistent_node_integration_test.cpp)
target_link_libraries(persistent_node_integration_test PRIVATE OpenSSL::Crypto)
# file-install-snapshot task 8: the same suite with FIU_ENABLE, adding the
# failpoint cases (corrupt chunk, failed fsync, crash after ingest). Needs
# libfiu's control API, so only where FIU was found.
if(FIU_FOUND)
    add_raft_completion_test(persistent_node_fault_test persistent_node_integration_test.cpp)
    target_compile_definitions(persistent_node_fault_test PRIVATE FIU_ENABLE)
    target_link_libraries(persistent_node_fault_test PRIVATE OpenSSL::Crypto ${FIU_LDFLAGS})
    target_include_directories(persistent_node_fault_test PRIVATE ${FIU_INCLUDE_DIRS})
endif()
# persistent-state-machine task 5: rocksdb_kv_engine, through the same
# conformance suite as memory_kv_engine plus reopen and ingest cases. Only
# built when the opt-in RocksDB feature was found (raft_rocksdb_engine in the
# root CMakeLists.txt); ci.yml's Ion Serializer Build job runs it.
if(TARGET raft_rocksdb_engine)
    add_raft_completion_test(rocksdb_kv_engine_test rocksdb_kv_engine_test.cpp)
    target_link_libraries(rocksdb_kv_engine_test PRIVATE raft_rocksdb_engine OpenSSL::Crypto)
    # file-install-snapshot task 7: the node suite again on RocksDB, plus the
    # 1 GB catch-up with a bounded resident set (Requirement 7.2).
    add_raft_completion_test(persistent_node_rocksdb_test persistent_node_integration_test.cpp)
    target_compile_definitions(persistent_node_rocksdb_test PRIVATE KYTHIRA_PERSISTENT_TEST_ROCKSDB)
    target_link_libraries(persistent_node_rocksdb_test PRIVATE raft_rocksdb_engine OpenSSL::Crypto)
    set_tests_properties(persistent_node_rocksdb_test PROPERTIES TIMEOUT 3600)
endif()
# file-install-snapshot task 5: the leader's shared, refcounted checkpoints.
add_raft_completion_test(checkpoint_registry_test checkpoint_registry_test.cpp)
target_link_libraries(checkpoint_registry_test PRIVATE OpenSSL::Crypto)
# file-install-snapshot task 6: the node-wide InstallSnapshot pacer.
add_raft_completion_test(snapshot_pacer_test snapshot_pacer_test.cpp)
# The node's metrics wrapper: many threads emitting on one back-end.
add_raft_completion_test(serialized_metrics_test serialized_metrics_test.cpp)
set_tests_properties(state_machine_apply_performance_property_test PROPERTIES
    # Measures real elapsed-time thresholds for state machine apply
    # throughput — CPU contention from co-scheduled tests under `ctest -j`
    # skews those thresholds the same way it does the ca_cluster_node_test
    # timing (see that test's own PROCESSORS comment). PROCESSORS matches
    # the runner's core count so ctest's scheduler won't start other tests
    # alongside it.
    PROCESSORS 4
    LABELS "performance;state_machine"
)

# Comprehensive Raft performance benchmarking framework (Requirements 13.1-13.5)
add_raft_completion_test(raft_comprehensive_performance_benchmark raft_comprehensive_performance_benchmark.cpp)
# Configure test to output detailed benchmark results
add_test(NAME raft_comprehensive_performance_benchmark_verbose
    COMMAND raft_comprehensive_performance_benchmark --log_level=test_suite --report_level=detailed)
set_tests_properties(raft_comprehensive_performance_benchmark PROPERTIES
    TIMEOUT 600
    LABELS "performance;benchmark;raft"
)
set_tests_properties(raft_comprehensive_performance_benchmark_verbose PROPERTIES
    TIMEOUT 600
    LABELS "performance;benchmark;raft;verbose"
)

# State-machine micro-benchmarks (apply latency/throughput, snapshot create and
# restore, register ops). Its throughput case runs for a fixed 5s and its
# sanity bounds are wall-clock thresholds, so it carries the same
# performance/benchmark labels CI's default ctest run excludes, and
# PROCESSORS 4 for the same reason state_machine_apply_performance_property_test
# does when someone runs it under `ctest -j`.
add_raft_completion_test(raft_performance_benchmark raft_performance_benchmark.cpp)
set_tests_properties(raft_performance_benchmark PROPERTIES
    TIMEOUT 600
    PROCESSORS 4
    LABELS "performance;benchmark;raft"
)

# create_snapshot() against a real node: the snapshot carries the state
# machine's state at last_applied_index(), the covered log is compacted, and a
# restart on the same persistence engine restores from it (raft-consensus
# tasks 303.2/314/504, membership-change task 19).
add_raft_completion_test(raft_snapshot_creation_integration_test raft_snapshot_creation_integration_test.cpp)
set_tests_properties(raft_snapshot_creation_integration_test PROPERTIES
    LABELS "integration;raft;snapshot"
)

# A batched_durability_state_machine is made durable once per run of applied
# entries, not once per entry under the node mutex, and a failed sync fails
# the run's waiters (Kinesis replay stall, run 50571847828).
add_raft_completion_test(raft_batched_durability_test raft_batched_durability_test.cpp)
set_tests_properties(raft_batched_durability_test PROPERTIES
    LABELS "integration;raft"
)

# A reader/writer-locked state machine under concurrent apply, get_state and
# restore_from_snapshot (raft-consensus task 606). Wall-clock bounded at ~3s.
add_raft_completion_test(state_machine_concurrent_access_integration_test state_machine_concurrent_access_integration_test.cpp)
set_tests_properties(state_machine_concurrent_access_integration_test PROPERTIES
    LABELS "integration;state_machine"
)
if(TARGET Folly::folly)
    add_network_test(kythira_future_concept_compliance_test kythira_future_concept_compliance_test.cpp)
else()
    message(STATUS "kythira_future_concept_compliance_test: skipped (requires Folly)")
endif()
if(TARGET Folly::folly)
    add_network_test(kythira_future_concept_compliance_property_test kythira_future_concept_compliance_property_test.cpp)
else()
    message(STATUS "kythira_future_concept_compliance_property_test: skipped (requires Folly)")
endif()
if(TARGET Folly::folly)
    add_network_test(folly_backend_concept_regenericization_property_test folly_backend_concept_regenericization_property_test.cpp)
else()
    message(STATUS "folly_backend_concept_regenericization_property_test: skipped (requires Folly)")
endif()
if(TARGET Folly::folly)
    add_network_test(try_concept_requirements_property_test try_concept_requirements_property_test.cpp)
else()
    message(STATUS "try_concept_requirements_property_test: skipped (requires Folly)")
endif()
if(TARGET Folly::folly)
    add_network_test(semi_promise_concept_requirements_property_test semi_promise_concept_requirements_property_test.cpp)
else()
    message(STATUS "semi_promise_concept_requirements_property_test: skipped (requires Folly)")
endif()
if(TARGET Folly::folly)
    add_network_test(promise_concept_inheritance_property_test promise_concept_inheritance_property_test.cpp)
else()
    message(STATUS "promise_concept_inheritance_property_test: skipped (requires Folly)")
endif()
add_network_test(executor_concept_requirements_property_test executor_concept_requirements_property_test.cpp)
add_network_test(keep_alive_concept_requirements_property_test keep_alive_concept_requirements_property_test.cpp)
if(TARGET Folly::folly)
    add_network_test(kythira_keep_alive_concept_compliance_property_test kythira_keep_alive_concept_compliance_property_test.cpp)
else()
    message(STATUS "kythira_keep_alive_concept_compliance_property_test: skipped (requires Folly)")
endif()
if(TARGET Folly::folly)
    add_network_test(kythira_keep_alive_pointer_access_property_test kythira_keep_alive_pointer_access_property_test.cpp)
else()
    message(STATUS "kythira_keep_alive_pointer_access_property_test: skipped (requires Folly)")
endif()
if(TARGET Folly::folly)
    add_network_test(kythira_future_factory_concept_compliance_property_test kythira_future_factory_concept_compliance_property_test.cpp)
else()
    message(STATUS "kythira_future_factory_concept_compliance_property_test: skipped (requires Folly)")
endif()
add_network_test(kythira_future_factory_creation_property_test kythira_future_factory_creation_property_test.cpp)
if(TARGET Folly::folly)
    add_network_test(kythira_future_collector_concept_compliance_property_test kythira_future_collector_concept_compliance_property_test.cpp)
else()
    message(STATUS "kythira_future_collector_concept_compliance_property_test: skipped (requires Folly)")
endif()
if(TARGET Folly::folly)
    add_network_test(kythira_future_collector_collection_operations_property_test kythira_future_collector_collection_operations_property_test.cpp)
else()
    message(STATUS "kythira_future_collector_collection_operations_property_test: skipped (requires Folly)")
endif()
if(TARGET Folly::folly)
    add_network_test(kythira_future_continuation_operations_property_test kythira_future_continuation_operations_property_test.cpp)
else()
    message(STATUS "kythira_future_continuation_operations_property_test: skipped (requires Folly)")
endif()
if(TARGET Folly::folly)
    add_network_test(kythira_future_transformation_operations_property_test kythira_future_transformation_operations_property_test.cpp)
else()
    message(STATUS "kythira_future_transformation_operations_property_test: skipped (requires Folly)")
endif()
if(TARGET Folly::folly)
    add_network_test(future_then_try_future_returning_callback_property_test future_then_try_future_returning_callback_property_test.cpp)
else()
    message(STATUS "future_then_try_future_returning_callback_property_test: skipped (requires Folly)")
endif()
if(TARGET Folly::folly)
    add_network_test(future_then_error_future_returning_callback_property_test future_then_error_future_returning_callback_property_test.cpp)
else()
    message(STATUS "future_then_error_future_returning_callback_property_test: skipped (requires Folly)")
endif()
if(TARGET Folly::folly)
    add_network_test(future_void_specialization_future_returning_callback_test future_void_specialization_future_returning_callback_test.cpp)
else()
    message(STATUS "future_void_specialization_future_returning_callback_test: skipped (requires Folly)")
endif()
if(TARGET Folly::folly)
    add_network_test(void_future_demo void_future_demo.cpp)
else()
    message(STATUS "void_future_demo: skipped (requires Folly)")
endif()
if(TARGET Folly::folly)
    add_network_test(future_concept_requirements_property_test future_concept_requirements_property_test.cpp)
else()
    message(STATUS "future_concept_requirements_property_test: skipped (requires Folly)")
endif()
add_network_test(executor_attachment_support_property_test executor_attachment_support_property_test.cpp)
if(TARGET Folly::folly)
    add_network_test(folly_concept_wrappers_comprehensive_compliance_property_test folly_concept_wrappers_comprehensive_compliance_property_test.cpp)
else()
    message(STATUS "folly_concept_wrappers_comprehensive_compliance_property_test: skipped (requires Folly)")
endif()
if(TARGET Folly::folly)
    add_network_test(folly_concept_wrappers_generic_template_compatibility_property_test folly_concept_wrappers_generic_template_compatibility_property_test.cpp)
else()
    message(STATUS "folly_concept_wrappers_generic_template_compatibility_property_test: skipped (requires Folly)")
endif()
if(TARGET Folly::folly)
    add_network_test(folly_concept_wrappers_backward_compatibility_property_test folly_concept_wrappers_backward_compatibility_property_test.cpp)
else()
    message(STATUS "folly_concept_wrappers_backward_compatibility_property_test: skipped (requires Folly)")
endif()
if(TARGET Folly::folly)
    add_network_test(folly_concept_wrappers_interoperability_property_test folly_concept_wrappers_interoperability_property_test.cpp)
else()
    message(STATUS "folly_concept_wrappers_interoperability_property_test: skipped (requires Folly)")
endif()
if(TARGET Folly::folly)
    add_network_test(folly_concept_wrappers_exception_safety_property_test folly_concept_wrappers_exception_safety_property_test.cpp)
else()
    message(STATUS "folly_concept_wrappers_exception_safety_property_test: skipped (requires Folly)")
endif()
if(TARGET Folly::folly)
    add_network_test(folly_concept_wrappers_unit_test folly_concept_wrappers_unit_test.cpp)
else()
    message(STATUS "folly_concept_wrappers_unit_test: skipped (requires Folly)")
endif()
if(TARGET Folly::folly)
    add_network_test(missing_wrapper_functionality_unit_test missing_wrapper_functionality_unit_test.cpp)
else()
    message(STATUS "missing_wrapper_functionality_unit_test: skipped (requires Folly)")
endif()
if(TARGET Folly::folly)
    add_network_test(wrapper_interop_utilities_unit_test wrapper_interop_utilities_unit_test.cpp)
else()
    message(STATUS "wrapper_interop_utilities_unit_test: skipped (requires Folly)")
endif()
if(TARGET Folly::folly)
    add_network_test(folly_concept_wrappers_integration_test folly_concept_wrappers_integration_test.cpp)
else()
    message(STATUS "folly_concept_wrappers_integration_test: skipped (requires Folly)")
endif()
add_network_test(timeout_operation_support_property_test timeout_operation_support_property_test.cpp)
if(TARGET Folly::folly)
    add_network_test(future_test future_test.cpp)
else()
    message(STATUS "future_test: skipped (requires Folly)")
endif()
if(TARGET Folly::folly)
    add_network_test(future_concept_compliance_property_test future_concept_compliance_property_test.cpp)
else()
    message(STATUS "future_concept_compliance_property_test: skipped (requires Folly)")
endif()
add_network_test(core_implementation_genericity_property_test core_implementation_genericity_property_test.cpp)
add_network_test(core_implementation_namespace_property_test core_implementation_namespace_property_test.cpp)
add_network_test(network_concept_compliance_property_test network_concept_compliance_property_test.cpp)
add_network_test(network_simulator_return_types_property_test network_simulator_return_types_property_test.cpp)
add_network_test(simulator_test simulator_test.cpp)
add_network_test(simulator_property_test simulator_property_test.cpp)
add_network_test(network_simulator_core_unit_test network_simulator_core_unit_test.cpp)
add_network_test(network_simulator_node_lifetime_unit_test network_simulator_node_lifetime_unit_test.cpp)
add_network_test(network_simulator_topology_edge_latency_preservation_property_test network_simulator_topology_edge_latency_preservation_property_test.cpp)
add_network_test(network_simulator_topology_edge_reliability_preservation_property_test network_simulator_topology_edge_reliability_preservation_property_test.cpp)
add_network_test(network_simulator_topology_management_property_test network_simulator_topology_management_property_test.cpp)
add_network_test(network_simulator_lifecycle_control_property_test network_simulator_lifecycle_control_property_test.cpp)
add_network_test(network_simulator_reset_property_test network_simulator_reset_property_test.cpp)
add_network_test(network_node_send_success_property_test network_node_send_success_property_test.cpp)
add_network_test(network_node_send_timeout_property_test network_node_send_timeout_property_test.cpp)
add_network_test(network_node_send_non_delivery_property_test network_node_send_non_delivery_property_test.cpp)
add_network_test(network_node_receive_message_property_test network_node_receive_message_property_test.cpp)
add_network_test(network_node_receive_timeout_property_test network_node_receive_timeout_property_test.cpp)
add_network_test(network_simulator_connection_establishment_timeout_property_test network_simulator_connection_establishment_timeout_property_test.cpp)
add_network_test(network_simulator_connection_establishment_cancellation_property_test network_simulator_connection_establishment_cancellation_property_test.cpp)
add_network_test(network_simulator_connection_pool_reuse_property_test network_simulator_connection_pool_reuse_property_test.cpp)
add_network_test(network_simulator_connection_pool_eviction_property_test network_simulator_connection_pool_eviction_property_test.cpp)
add_network_test(network_simulator_connection_pool_cleanup_property_test network_simulator_connection_pool_cleanup_property_test.cpp)
add_network_test(network_simulator_listener_resource_cleanup_property_test network_simulator_listener_resource_cleanup_property_test.cpp)
add_network_test(network_simulator_listener_port_release_property_test network_simulator_listener_port_release_property_test.cpp)
add_network_test(network_simulator_connection_state_tracking_property_test network_simulator_connection_state_tracking_property_test.cpp)
add_network_test(network_simulator_connection_state_updates_property_test network_simulator_connection_state_updates_property_test.cpp)
add_network_test(network_simulator_connection_resource_cleanup_property_test network_simulator_connection_resource_cleanup_property_test.cpp)
add_network_test(network_simulator_connection_maintenance_test network_simulator_connection_maintenance_test.cpp)
add_network_test(integration_test integration_test.cpp)
add_network_test(network_simulator_client_server_integration_test network_simulator_client_server_integration_test.cpp)
add_network_test(network_simulator_simple_integration_test network_simulator_simple_integration_test.cpp)
add_network_test(network_simulator_multi_node_topology_integration_test network_simulator_multi_node_topology_integration_test.cpp)
add_network_test(network_simulator_concurrent_operations_integration_test network_simulator_concurrent_operations_integration_test.cpp)
add_network_test(network_simulator_connection_management_integration_test network_simulator_connection_management_integration_test.cpp)
add_network_test(network_simulator_different_types_integration_test network_simulator_different_types_integration_test.cpp)
if(TARGET Folly::folly)
    add_network_test(test_code_future_usage_property_test test_code_future_usage_property_test.cpp)
else()
    message(STATUS "test_code_future_usage_property_test: skipped (requires Folly)")
endif()
add_network_test(header_include_consistency_property_test header_include_consistency_property_test.cpp)
add_network_test(future_usage_consistency_property_test future_usage_consistency_property_test.cpp)
add_network_test(complete_conversion_validation_property_test complete_conversion_validation_property_test.cpp)
if(TARGET Folly::folly)
    add_network_test(type_conversion_property_test type_conversion_property_test.cpp)
else()
    message(STATUS "type_conversion_property_test: skipped (requires Folly)")
endif()
add_network_test(build_success_property_test build_success_property_test.cpp)
add_network_test(behavioral_preservation_property_test behavioral_preservation_property_test.cpp)
add_network_test(performance_benchmark_test performance_benchmark_test.cpp)
add_network_test(performance_equivalence_property_test performance_equivalence_property_test.cpp)
add_network_test(future_test_utilities_test future_test_utilities_test.cpp)
add_network_test(generic_future_concept_validation_test generic_future_concept_validation_test.cpp)

# Raft tests - using add_raft_completion_test for tests that need boost_json
add_raft_completion_test(raft_types_test raft_types_test.cpp)
add_raft_completion_test(raft_state_machine_concept_test raft_state_machine_concept_test.cpp)
add_raft_completion_test(persistence_concept_test persistence_concept_test.cpp)
add_raft_completion_test(persistence_round_trip_property_test persistence_round_trip_property_test.cpp)

# New component unit tests (file_persistence_engine + tcp_rpc)
add_raft_completion_test(file_persistence_unit_test file_persistence_unit_test.cpp)

# .kiro/specs/disk-backed-build-cache/ task 4: the binary, segmented engine the
# cache daemon uses. It runs the file engine's cases plus its own (torn tails,
# segments, a writer killed mid-append). The torn-append and failed-barrier
# cases need libfiu's control API and compile away without it.
add_raft_completion_test(binary_file_persistence_unit_test binary_file_persistence_unit_test.cpp)
set_tests_properties(binary_file_persistence_unit_test PROPERTIES
    LABELS "unit;persistence" TIMEOUT 300)
if(FIU_FOUND)
    target_compile_definitions(binary_file_persistence_unit_test PRIVATE FIU_ENABLE)
    target_link_libraries(binary_file_persistence_unit_test PRIVATE ${FIU_LDFLAGS})
    target_include_directories(binary_file_persistence_unit_test PRIVATE ${FIU_INCLUDE_DIRS})
endif()

# .kiro/specs/raft-log-encryption/ tasks 1-3: the key ring, the per-log
# AES-256-GCM cipher, and the binary engine sealing records and snapshots,
# including migration both ways and an interrupted rewrite (libfiu cases
# compile away without it).
add_raft_completion_test(raft_log_encryption_unit_test raft_log_encryption_unit_test.cpp)
target_link_libraries(raft_log_encryption_unit_test PRIVATE OpenSSL::Crypto)
set_tests_properties(raft_log_encryption_unit_test PROPERTIES
    LABELS "unit;persistence" TIMEOUT 300)
if(FIU_FOUND)
    target_compile_definitions(raft_log_encryption_unit_test PRIVATE FIU_ENABLE)
    target_link_libraries(raft_log_encryption_unit_test PRIVATE ${FIU_LDFLAGS})
    target_include_directories(raft_log_encryption_unit_test PRIVATE ${FIU_INCLUDE_DIRS})
endif()

# raft-log-encryption tasks 4 and 5: the key ring under the shared
# kms_key_provider, the KYTHIRA_RAFT_LOG_* settings, one ring per data dir.
add_raft_completion_test(raft_log_kms_test raft_log_kms_test.cpp)
target_link_libraries(raft_log_kms_test PRIVATE OpenSSL::SSL OpenSSL::Crypto)
set_tests_properties(raft_log_kms_test PROPERTIES LABELS "unit;persistence" TIMEOUT 120)

# raft-log-encryption task 3: three in-process nodes, plaintext, sealed and
# decrypt-only, replicating through leader changes and restarts that move
# nodes between modes (one rewritten in the clear offline); a byte scan of
# each node's files checks what it wrote in the clear. About 3 seconds.
add_raft_completion_test(raft_log_encryption_cluster_test raft_log_encryption_cluster_test.cpp)
target_link_libraries(raft_log_encryption_cluster_test PRIVATE OpenSSL::Crypto)
set_tests_properties(raft_log_encryption_cluster_test PROPERTIES
    LABELS "integration;persistence" TIMEOUT 300)

# raft-log-encryption task 7: appends (with their barrier) and reads, plain
# against sealed, per command size. Prints a table; a few seconds.
add_raft_completion_test(raft_log_encryption_bench raft_log_encryption_bench.cpp)
target_link_libraries(raft_log_encryption_bench PRIVATE OpenSSL::Crypto)
set_tests_properties(raft_log_encryption_bench PROPERTIES
    LABELS "benchmark;persistence" TIMEOUT 600)

# .kiro/specs/durable-append-barrier/ — the barrier-coverage, crash, group-commit
# and ordering tests. Drives a real `node<Types>` over a file-backed engine, so
# it is registered beside file_persistence_unit_test rather than with the
# multi-Raft suites: nothing about a `multi_raft` host is needed to show that a
# barrier is or is not taken on the append path.
add_raft_completion_test(durable_append_barrier_test durable_append_barrier_test.cpp)
set_tests_properties(durable_append_barrier_test PROPERTIES TIMEOUT 600)
# The ordering and group-commit cases need a barrier that takes a knowable
# amount of time, and the "a failed barrier is not advertised" case needs one
# that fails — both through libfiu's control API. Without it those cases
# compile away rather than asserting on faults that never arrive.
if(FIU_FOUND)
    target_compile_definitions(durable_append_barrier_test PRIVATE FIU_ENABLE)
    target_link_libraries(durable_append_barrier_test PRIVATE ${FIU_LDFLAGS})
    target_include_directories(durable_append_barrier_test PRIVATE ${FIU_INCLUDE_DIRS})
endif()

# .kiro/specs/kinesis-compatible-streams/ task 3: the core record segment
# store, held to its conformance suite twice (Kinesis shard streams and
# DynamoDB change-log streams, the store's two users). Header-only, no
# module or cloud gate. The failed-barrier case needs libfiu's control API
# and compiles away without it.
add_executable(record_segment_store_test record_segment_store_test.cpp)
target_link_libraries(record_segment_store_test PRIVATE
    Boost::unit_test_framework
    OpenSSL::Crypto
    Threads::Threads
)
target_compile_features(record_segment_store_test PRIVATE cxx_std_23)
add_test(NAME record_segment_store_test COMMAND record_segment_store_test)
set_tests_properties(record_segment_store_test PROPERTIES
    TIMEOUT 300
    LABELS "unit;persistence;kinesis"
)
if(FIU_FOUND)
    target_compile_definitions(record_segment_store_test PRIVATE FIU_ENABLE)
    target_link_libraries(record_segment_store_test PRIVATE ${FIU_LDFLAGS})
    target_include_directories(record_segment_store_test PRIVATE ${FIU_INCLUDE_DIRS})
endif()

# .kiro/specs/kinesis-independent-layers/ task 9: a segment node's volumes
# and the remote segment store a data replica writes through, checked for
# byte-identical files against a local store, epoch fencing, restart and
# torn tails. Header-only, in-process transport.
add_executable(segment_volume_test segment_volume_test.cpp)
target_link_libraries(segment_volume_test PRIVATE
    Boost::unit_test_framework
    OpenSSL::Crypto
    Threads::Threads
)
target_compile_features(segment_volume_test PRIVATE cxx_std_23)
add_test(NAME segment_volume_test COMMAND segment_volume_test)
set_tests_properties(segment_volume_test PROPERTIES
    TIMEOUT 300
    LABELS "unit;persistence;kinesis;layers"
)

# The in-place store move (.kiro/specs/kinesis-independent-layers/ task 13):
# a replica's segments go from a local directory to a segment node's volume
# and back under writes, the tail behind a bounded, measured fence.
# Header-only, in-process segment node.
add_executable(segment_store_move_test segment_store_move_test.cpp)
target_link_libraries(segment_store_move_test PRIVATE
    Boost::unit_test_framework
    OpenSSL::Crypto
    Threads::Threads
)
target_compile_features(segment_store_move_test PRIVATE cxx_std_23)
add_test(NAME segment_store_move_test COMMAND segment_store_move_test)
set_tests_properties(segment_store_move_test PROPERTIES
    TIMEOUT 300
    LABELS "unit;persistence;kinesis;layers"
)

# Where each data replica's segment volume goes
# (.kiro/specs/kinesis-independent-layers/ task 10): distinct segment nodes,
# placement groups preferred, room first, epochs on replacement. Header-only.
add_raft_completion_test(segment_volume_placement_test segment_volume_placement_test.cpp)

# The content-addressed chunk store and its pack files
# (.kiro/specs/disk-backed-build-cache/ task 2), core since
# .kiro/specs/s3-compatible-storage/ task 2 because the build cache and the
# S3 service both keep their bytes in it. Registered unconditionally: the
# store needs only OpenSSL. The crash and write-failure cases need libfiu's
# control API; without it they compile away and the rest still run.
add_executable(chunk_store_test chunk_store_test.cpp)
target_link_libraries(chunk_store_test PRIVATE
    Boost::unit_test_framework
    OpenSSL::Crypto
    Threads::Threads
)
target_compile_features(chunk_store_test PRIVATE cxx_std_23)
add_test(NAME chunk_store_test COMMAND chunk_store_test)
set_tests_properties(chunk_store_test PROPERTIES
    TIMEOUT 600
    LABELS "unit;persistence;cache;s3"
)
if(FIU_FOUND)
    target_compile_definitions(chunk_store_test PRIVATE FIU_ENABLE)
    target_link_libraries(chunk_store_test PRIVATE ${FIU_LDFLAGS})
    target_include_directories(chunk_store_test PRIVATE ${FIU_INCLUDE_DIRS})
endif()

# Cloud key-object persistence: the generic engine and its conformance suite
# (.kiro/specs/cloud-object-persistence/ tasks 1-2).
#
# Registered unconditionally and deliberately: `key_object_store.hpp`,
# `object_store_persistence.hpp` and the conformance suite name no provider,
# include no SDK and depend on no cloud gate, so this suite must build and pass
# in a configuration with **every** cloud provider disabled (Requirement 16.1).
# It is the per-provider suites that carry gates.
add_raft_completion_test(object_store_persistence_unit_test object_store_persistence_unit_test.cpp)
target_include_directories(object_store_persistence_unit_test PRIVATE ${CMAKE_SOURCE_DIR}/tests)
set_tests_properties(object_store_persistence_unit_test PROPERTIES
    TIMEOUT 120
    LABELS "unit;persistence;object-store"
)
if(FIU_FOUND)
    target_compile_definitions(object_store_persistence_unit_test PRIVATE FIU_ENABLE)
    target_link_libraries(object_store_persistence_unit_test PRIVATE ${FIU_LDFLAGS})
    target_include_directories(object_store_persistence_unit_test PRIVATE ${FIU_INCLUDE_DIRS})
endif()

# .kiro/specs/cloud-composite-node-ids/ task 5.4's open item: composite cloud
# node ids in the file and object-store engines (votes, the combined hard-state
# record and snapshot member lists), plus byte-for-byte checks that the numeric
# and std::string formats did not change. Provider-independent, like the suite
# above: mock_object_store and a temp directory, no cloud gate.
add_raft_completion_test(persistence_composite_node_id_test persistence_composite_node_id_test.cpp)
target_include_directories(persistence_composite_node_id_test PRIVATE ${CMAKE_SOURCE_DIR}/tests)
set_tests_properties(persistence_composite_node_id_test PROPERTIES
    TIMEOUT 120
    LABELS "unit;persistence;object-store"
)

# .kiro/specs/batched-durable-writes/: append_log_entries and save_hard_state on
# the memory, file and object-store engines. Provider-independent, like the suite
# above, so registered unconditionally.
add_raft_completion_test(batched_durable_writes_unit_test batched_durable_writes_unit_test.cpp)
target_include_directories(batched_durable_writes_unit_test PRIVATE ${CMAKE_SOURCE_DIR}/tests)
set_tests_properties(batched_durable_writes_unit_test PROPERTIES
    TIMEOUT 120
    LABELS "unit;persistence;object-store"
)

# .kiro/specs/object-store-batched-layout/: crash injection, the frozen legacy
# reader, and the combined hard state's requests, codec and refusals. Like the
# two suites above it names no provider, so it is registered unconditionally.
add_raft_completion_test(object_store_batched_layout_unit_test
    object_store_batched_layout_unit_test.cpp)
target_include_directories(object_store_batched_layout_unit_test PRIVATE
    ${CMAKE_SOURCE_DIR}/tests)
set_tests_properties(object_store_batched_layout_unit_test PROPERTIES
    TIMEOUT 120
    LABELS "unit;persistence;object-store"
)

# object_store_group_commit unit test (.kiro/specs/object-store-group-commit/)
#
# The object-store engine as a barriered_persistence_engine: with write-behind
# off it answers durability_class::synchronous and sends exactly the requests
# it sent before. Mock store only, so registered unconditionally.
add_raft_completion_test(object_store_group_commit_unit_test
    object_store_group_commit_unit_test.cpp)
target_include_directories(object_store_group_commit_unit_test PRIVATE
    ${CMAKE_SOURCE_DIR}/tests)
set_tests_properties(object_store_group_commit_unit_test PROPERTIES
    TIMEOUT 120
    LABELS "unit;persistence;object-store"
)

# The shared real-tier cases (object_persistence_real_cases.hpp) run against
# the mock store, so they are known right before a paid run and keep compiling
# where no provider suite is built. Not a substitute for a live run.
add_raft_completion_test(object_persistence_real_cases_mock_test
    object_persistence_real_cases_mock_test.cpp)
target_include_directories(object_persistence_real_cases_mock_test PRIVATE
    ${CMAKE_SOURCE_DIR}/tests)
set_tests_properties(object_persistence_real_cases_mock_test PROPERTIES
    TIMEOUT 300
    LABELS "unit;persistence;object-store"
)

# object_store_backup unit test (cloud object persistence, task 12)
#
# Unconditional for the same reason the suite above is: `object_store_backup.hpp`
# names no provider, includes no SDK and depends on no cloud gate, so it must
# build and pass with **every** cloud provider disabled (Requirement 16.3).
# `configs/no_cloud_defconfig` is the configuration that checks it.
add_raft_completion_test(object_store_backup_unit_test object_store_backup_unit_test.cpp)
target_include_directories(object_store_backup_unit_test PRIVATE ${CMAKE_SOURCE_DIR}/tests)
set_tests_properties(object_store_backup_unit_test PROPERTIES
    TIMEOUT 120
    LABELS "unit;persistence;object-store;backup"
)

# ── Provider mock tiers: the conformance suite over a local server (task 15) ──
#
# The same engine suite that runs over the in-memory store, run again over a
# real HTTP round trip with real request signing. Registered with CTest, unlike
# the real tier: these need no credentials and cost nothing.
if(KYTHIRA_OCI_SHARED AND _KYTHIRA_GATE_OCI_OBJECT_PERSISTENCE
   AND TARGET httplib::httplib AND TARGET OpenSSL::SSL)
    add_executable(oci_object_storage_mock_conformance_test
        oci_object_storage_mock_conformance_test.cpp)
    target_include_directories(oci_object_storage_mock_conformance_test PRIVATE
        ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/tests)
    target_compile_features(oci_object_storage_mock_conformance_test PRIVATE cxx_std_23)
    target_link_libraries(oci_object_storage_mock_conformance_test PRIVATE
        Boost::unit_test_framework network_simulator httplib::httplib
        OpenSSL::SSL OpenSSL::Crypto)
    if(TARGET Folly::folly)
        target_link_libraries(oci_object_storage_mock_conformance_test PRIVATE Folly::folly)
    endif()
    if(TARGET boost_json)
        target_link_libraries(oci_object_storage_mock_conformance_test PRIVATE boost_json)
    elseif(TARGET Boost::json)
        target_link_libraries(oci_object_storage_mock_conformance_test PRIVATE Boost::json)
    endif()
    add_test(NAME oci_object_storage_mock_conformance_test
        COMMAND oci_object_storage_mock_conformance_test)
    set_tests_properties(oci_object_storage_mock_conformance_test PROPERTIES
        TIMEOUT 300
        LABELS "integration;oci;mock;object-persistence;cloud")
else()
    message(STATUS "oci_object_storage_mock_conformance_test: skipped (OCI object persistence disabled)")
endif()

# ── Real-tier object-persistence suites (cloud object persistence, task 16) ──
#
# Compiled whenever their provider is enabled, and **never** registered with
# CTest. That is the point, not an oversight: these need real credentials and
# spend real money, so they are run BY NAME by the real-cloud-tests workflow —
# the same contract oci_*_real_test and alibaba_*_real_test already follow. A
# `ctest -N` listing that included them would eventually run them.
#
# Each links network_simulator on top of its own client. Not for futures — these
# suites use none — but because the header chain reaches them:
# object_store_persistence.hpp includes persistence.hpp -> future.hpp -> Folly
# -> glog, and glog needs compile definitions that arrive on that INTERFACE. The
# first version of this block omitted it and every suite failed with
# "<glog/logging.h> was not included correctly", which is the same trap
# cmd/raft_object_backup hit. Left as a comment so it is not "simplified" back.
function(kythira_add_object_real_test target source)
    add_executable(${target} ${source})
    target_include_directories(${target} PRIVATE
        ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/tests)
    target_compile_features(${target} PRIVATE cxx_std_23)
    target_link_libraries(${target} PRIVATE Boost::unit_test_framework network_simulator)
    if(TARGET Folly::folly)
        target_link_libraries(${target} PRIVATE Folly::folly)
    endif()
    if(TARGET boost_json)
        target_link_libraries(${target} PRIVATE boost_json)
    elseif(TARGET Boost::json)
        target_link_libraries(${target} PRIVATE Boost::json)
    endif()
    # Deliberately no add_test().
endfunction()

if(AWSSDK_FOUND AND _KYTHIRA_GATE_AWS_S3_PERSISTENCE)
    kythira_add_object_real_test(aws_s3_object_persistence_real_test
        aws_s3_object_persistence_real_test.cpp)
    target_compile_definitions(aws_s3_object_persistence_real_test PRIVATE KYTHIRA_HAS_AWS_SDK)
    target_link_libraries(aws_s3_object_persistence_real_test PRIVATE ${AWSSDK_LINK_LIBRARIES})
else()
    message(STATUS "aws_s3_object_persistence_real_test: skipped (S3 persistence disabled)")
endif()

if(azure-core-cpp_FOUND AND azure-identity-cpp_FOUND AND _KYTHIRA_GATE_AZURE_BLOB_PERSISTENCE
   AND TARGET httplib::httplib AND TARGET OpenSSL::SSL)
    kythira_add_object_real_test(azure_blob_object_persistence_real_test
        azure_blob_object_persistence_real_test.cpp)
    target_compile_definitions(azure_blob_object_persistence_real_test PRIVATE
        KYTHIRA_HAS_AZURE_SDK)
    target_link_libraries(azure_blob_object_persistence_real_test PRIVATE
        httplib::httplib OpenSSL::SSL OpenSSL::Crypto Azure::azure-core Azure::azure-identity)
else()
    message(STATUS "azure_blob_object_persistence_real_test: skipped (Blob persistence disabled)")
endif()

if(TARGET google-cloud-cpp::storage AND _KYTHIRA_GATE_GCP_STORAGE_PERSISTENCE)
    kythira_add_object_real_test(gcp_gcs_object_persistence_real_test
        gcp_gcs_object_persistence_real_test.cpp)
    target_compile_definitions(gcp_gcs_object_persistence_real_test PRIVATE
        KYTHIRA_HAS_GCP_STORAGE)
    target_link_libraries(gcp_gcs_object_persistence_real_test PRIVATE google-cloud-cpp::storage)
else()
    message(STATUS "gcp_gcs_object_persistence_real_test: skipped (GCS persistence disabled)")
endif()

if(KYTHIRA_OCI_SHARED AND _KYTHIRA_GATE_OCI_OBJECT_PERSISTENCE
   AND TARGET httplib::httplib AND TARGET OpenSSL::SSL)
    kythira_add_object_real_test(oci_object_storage_persistence_real_test
        oci_object_storage_persistence_real_test.cpp)
    target_link_libraries(oci_object_storage_persistence_real_test PRIVATE
        httplib::httplib OpenSSL::SSL OpenSSL::Crypto)
else()
    message(STATUS "oci_object_storage_persistence_real_test: skipped (OCI object persistence disabled)")
endif()

# raft_object_backup CLI logic (cloud object persistence, task 14)
#
# Unconditional for the same reason as the two suites above: the CLI's verb
# dispatch names no provider and includes no SDK. That is also what makes task
# 14's verify bar reachable at all — a full create/list/verify/restore-clone
# cycle "in a build with zero cloud providers" is only testable because the
# dispatch is separable from provider selection, which stays in main.cpp.
add_raft_completion_test(object_store_backup_cli_unit_test object_store_backup_cli_unit_test.cpp)
target_include_directories(object_store_backup_cli_unit_test PRIVATE ${CMAKE_SOURCE_DIR}/tests)
set_tests_properties(object_store_backup_cli_unit_test PROPERTIES
    TIMEOUT 120
    LABELS "unit;persistence;object-store;backup;cli"
)

# The environment-to-config mapping behind raft_object_backup's OCI and OSS
# arms (object-backup-oci-oss-credentials). Unconditional: the headers it tests
# include neither httplib nor OpenSSL, so every build leg can run it.
add_raft_completion_test(cloud_config_env_unit_test cloud_config_env_unit_test.cpp)
set_tests_properties(cloud_config_env_unit_test PROPERTIES
    TIMEOUT 60
    LABELS "unit;object-store;backup;cli;oci;alibaba"
)

# raft_object_backup's --endpoint shape check and the AWS_ENDPOINT_URL warning
# (object-backup-s3-endpoint task 2). Unconditional: the header is SDK free, so
# the rules are tested on every leg, not only where the S3 provider builds.
add_raft_completion_test(aws_endpoint_override_unit_test aws_endpoint_override_unit_test.cpp)
set_tests_properties(aws_endpoint_override_unit_test PROPERTIES
    TIMEOUT 60
    LABELS "unit;object-store;backup;cli;aws"
)

add_raft_completion_test(tcp_rpc_unit_test tcp_rpc_unit_test.cpp)
# SHA-256 for the format-1 InstallSnapshot case (format1_snapshot_transfer.hpp).
target_link_libraries(tcp_rpc_unit_test PRIVATE OpenSSL::Crypto)
# The raft/network/* failpoint case needs libfiu's control API; without it
# the case compiles away along with the failpoints.
if(FIU_FOUND)
    target_compile_definitions(tcp_rpc_unit_test PRIVATE FIU_ENABLE)
    target_link_libraries(tcp_rpc_unit_test PRIVATE ${FIU_LDFLAGS})
    target_include_directories(tcp_rpc_unit_test PRIVATE ${FIU_INCLUDE_DIRS})
endif()
add_raft_completion_test(tcp_cluster_join_test tcp_cluster_join_test.cpp)
# chaos_node's environment parsing for joining a running cluster.
add_raft_completion_test(chaos_node_config_unit_test chaos_node_config_unit_test.cpp)
target_include_directories(chaos_node_config_unit_test PRIVATE
                           "${CMAKE_SOURCE_DIR}/cmd/chaos_node")
# chaos_node's HTTP control plane (cairn-chaos-testing tasks 2.1-2.6): the
# codec, the state machine's cas, and every route against a one-node cluster.
if(httplib_FOUND)
    add_raft_completion_test(chaos_node_control_test chaos_node_control_test.cpp)
    target_include_directories(chaos_node_control_test PRIVATE
                               "${CMAKE_SOURCE_DIR}/cmd/chaos_node")
    target_link_libraries(chaos_node_control_test PRIVATE
        httplib::httplib kythira_host_node_id)
    set_tests_properties(chaos_node_control_test PROPERTIES
        TIMEOUT 120
        LABELS "unit;chaos")
endif()
add_raft_completion_test(tcp_connection_tracker_unit_test tcp_connection_tracker_unit_test.cpp)
add_raft_completion_test(raft_follower_acknowledgment_tracking_property_test raft_follower_acknowledgment_tracking_property_test.cpp)
add_raft_completion_test(raft_majority_commit_index_advancement_property_test raft_majority_commit_index_advancement_property_test.cpp)
add_raft_completion_test(raft_non_blocking_slow_followers_property_test raft_non_blocking_slow_followers_property_test.cpp)
add_raft_completion_test(raft_unresponsive_follower_handling_property_test raft_unresponsive_follower_handling_property_test.cpp)
add_raft_completion_test(raft_leader_self_acknowledgment_property_test raft_leader_self_acknowledgment_property_test.cpp)

# Raft completion property tests - commit waiting mechanism
add_raft_completion_test(raft_commit_waiting_completion_property_test raft_commit_waiting_completion_property_test.cpp)

# Raft completion property tests - state machine application
add_raft_completion_test(raft_application_failure_handling_property_test raft_application_failure_handling_property_test.cpp)
add_raft_completion_test(raft_application_success_handling_property_test raft_application_success_handling_property_test.cpp)
add_raft_completion_test(raft_applied_index_catchup_property_test raft_applied_index_catchup_property_test.cpp)
add_raft_completion_test(raft_batch_entry_application_property_test raft_batch_entry_application_property_test.cpp)

# Raft completion property tests - future collection mechanism
add_raft_completion_test(raft_heartbeat_majority_collection_property_test raft_heartbeat_majority_collection_property_test.cpp)
add_raft_completion_test(raft_election_vote_collection_property_test raft_election_vote_collection_property_test.cpp)
add_raft_completion_test(raft_replication_majority_acknowledgment_property_test raft_replication_majority_acknowledgment_property_test.cpp)
add_raft_completion_test(raft_timeout_handling_collections_property_test raft_timeout_handling_collections_property_test.cpp)
add_raft_completion_test(raft_collection_cancellation_cleanup_property_test raft_collection_cancellation_cleanup_property_test.cpp)

# async_scope: the drain barrier that shutdown uses to wait for in-flight
# continuations rather than merely asking them to stop. Backend-independent
# (plain std::mutex/condition_variable, no future backend involved), so it is a
# network test rather than a raft-completion one.
add_network_test(async_scope_unit_test async_scope_unit_test.cpp)

# Raft completion property tests - error handling mechanism
add_raft_completion_test(error_handler_exponential_backoff_unit_test error_handler_exponential_backoff_unit_test.cpp)
add_raft_completion_test(error_handler_async_retry_property_test error_handler_async_retry_property_test.cpp)
add_raft_completion_test(raft_heartbeat_retry_backoff_property_test raft_heartbeat_retry_backoff_property_test.cpp)
add_raft_completion_test(raft_append_entries_retry_handling_property_test raft_append_entries_retry_handling_property_test.cpp)
add_raft_completion_test(raft_snapshot_transfer_retry_property_test raft_snapshot_transfer_retry_property_test.cpp)
add_raft_completion_test(raft_vote_request_failure_handling_property_test raft_vote_request_failure_handling_property_test.cpp)
add_raft_completion_test(raft_partition_detection_handling_property_test raft_partition_detection_handling_property_test.cpp)
add_raft_completion_test(raft_timeout_classification_property_test raft_timeout_classification_property_test.cpp)

# Raft completion property tests - linearizable reads
add_raft_completion_test(raft_read_linearizability_verification_property_test raft_read_linearizability_verification_property_test.cpp)
add_raft_completion_test(raft_successful_read_state_return_property_test raft_successful_read_state_return_property_test.cpp)
add_raft_completion_test(raft_failed_read_rejection_property_test raft_failed_read_rejection_property_test.cpp)
add_raft_completion_test(raft_read_abortion_leadership_loss_property_test raft_read_abortion_leadership_loss_property_test.cpp)
add_raft_completion_test(raft_concurrent_read_efficiency_property_test raft_concurrent_read_efficiency_property_test.cpp)

# Raft completion property tests - heartbeat-based read state implementation (Property 80)
add_raft_completion_test(raft_heartbeat_based_read_state_property_test raft_heartbeat_based_read_state_property_test.cpp)

# Raft completion property tests - election vote collection implementation (Property 81)
add_raft_completion_test(raft_election_vote_collection_implementation_property_test raft_election_vote_collection_implementation_property_test.cpp)

# Raft completion property tests - replication acknowledgment collection (Property 82)
add_raft_completion_test(raft_replication_acknowledgment_collection_property_test raft_replication_acknowledgment_collection_property_test.cpp)

# Raft completion property tests - replicate to followers implementation (Property 88)
add_raft_completion_test(raft_replicate_to_followers_property_test raft_replicate_to_followers_property_test.cpp)

# Raft completion property tests - timeout handling in future collections (Property 83)
add_raft_completion_test(raft_timeout_handling_future_collections_property_test raft_timeout_handling_future_collections_property_test.cpp)

# Raft completion property tests - cancellation and cleanup in future collections (Property 84)
add_raft_completion_test(raft_cancellation_cleanup_future_collections_property_test raft_cancellation_cleanup_future_collections_property_test.cpp)

# Raft completion property tests - cancellation and cleanup mechanism
add_raft_completion_test(raft_shutdown_cleanup_property_test raft_shutdown_cleanup_property_test.cpp)
add_raft_completion_test(raft_step_down_operation_cancellation_property_test raft_step_down_operation_cancellation_property_test.cpp)
add_raft_completion_test(raft_timeout_cancellation_cleanup_property_test raft_timeout_cancellation_cleanup_property_test.cpp)
add_raft_completion_test(raft_callback_safety_after_cancellation_property_test raft_callback_safety_after_cancellation_property_test.cpp)
add_raft_completion_test(raft_resource_leak_prevention_property_test raft_resource_leak_prevention_property_test.cpp)

# Raft completion property tests - configurable timeout and retry policies
add_raft_completion_test(raft_rpc_timeout_configuration_property_test raft_rpc_timeout_configuration_property_test.cpp)
add_raft_completion_test(raft_retry_policy_configuration_property_test raft_retry_policy_configuration_property_test.cpp)
add_raft_completion_test(raft_heartbeat_interval_compatibility_property_test raft_heartbeat_interval_compatibility_property_test.cpp)
add_raft_completion_test(raft_adaptive_timeout_behavior_property_test raft_adaptive_timeout_behavior_property_test.cpp)
add_raft_completion_test(raft_configuration_validation_property_test raft_configuration_validation_property_test.cpp)

# Raft completion property tests - comprehensive error reporting and logging
add_raft_completion_test(raft_rpc_error_logging_property_test raft_rpc_error_logging_property_test.cpp)
add_raft_completion_test(raft_commit_timeout_logging_property_test raft_commit_timeout_logging_property_test.cpp)
add_raft_completion_test(raft_configuration_failure_logging_property_test raft_configuration_failure_logging_property_test.cpp)
add_raft_completion_test(raft_collection_error_logging_property_test raft_collection_error_logging_property_test.cpp)
add_raft_completion_test(raft_application_failure_logging_property_test raft_application_failure_logging_property_test.cpp)

# Raft completion property tests - add_server implementation (Property 92)
add_raft_completion_test(raft_add_server_implementation_property_test raft_add_server_implementation_property_test.cpp)

# Raft completion property tests - remove_server implementation (Property 93)
add_raft_completion_test(raft_remove_server_implementation_property_test raft_remove_server_implementation_property_test.cpp)

# Membership-change (joint consensus) tests
add_raft_completion_test(membership_change_unit_test membership_change_unit_test.cpp)
add_raft_completion_test(membership_change_add_server_property_test membership_change_add_server_property_test.cpp)
target_link_libraries(membership_change_add_server_property_test PRIVATE kythira_test_raft_instantiations)
add_raft_completion_test(raft_safe_server_addition_test raft_safe_server_addition_test.cpp)
target_link_libraries(raft_safe_server_addition_test PRIVATE kythira_test_raft_instantiations)
add_raft_completion_test(membership_change_remove_server_property_test membership_change_remove_server_property_test.cpp)
target_link_libraries(membership_change_remove_server_property_test PRIVATE kythira_test_raft_instantiations)
add_raft_completion_test(membership_change_leader_crash_property_test membership_change_leader_crash_property_test.cpp)
target_link_libraries(membership_change_leader_crash_property_test PRIVATE kythira_test_raft_instantiations)
add_raft_completion_test(membership_change_joint_safety_test membership_change_joint_safety_test.cpp)
add_raft_completion_test(membership_change_leave_rpc_unit_test membership_change_leave_rpc_unit_test.cpp)
add_raft_completion_test(membership_change_leave_rpc_property_test membership_change_leave_rpc_property_test.cpp)
add_raft_completion_test(node_recovery_unit_test node_recovery_unit_test.cpp)
add_raft_completion_test(raft_snapshot_boundary_replication_test raft_snapshot_boundary_replication_test.cpp)
target_link_libraries(raft_snapshot_boundary_replication_test PRIVATE kythira_test_raft_instantiations)
# .kiro/specs/batched-durable-writes/: which persistence calls a running
# cluster makes — a follower's run in one call, term before vote, "no vote"
# stored after a term change.
add_raft_completion_test(raft_batched_durable_writes_test raft_batched_durable_writes_test.cpp)
# .kiro/specs/khold-block-service/ task 3: the append sink. The adaptor's
# contract (descriptors in the log, payloads in the sink, one durable point,
# recovery after a crash), a three-node cluster over it whose state machines
# see the full commands, and the benchmark rows (excluded from CI by label:
# a no-sink baseline beside the adaptor's cost).
add_raft_completion_test(append_sink_unit_test append_sink_unit_test.cpp)
add_raft_completion_test(raft_append_sink_cluster_test raft_append_sink_cluster_test.cpp)
set_tests_properties(append_sink_unit_test raft_append_sink_cluster_test PROPERTIES
    LABELS "unit;khold")
add_raft_completion_test(append_sink_benchmark_test append_sink_benchmark_test.cpp)
set_tests_properties(append_sink_benchmark_test PROPERTIES LABELS "benchmark;performance")
# Task 4: witness voters. Witnesses in stored configurations (log entries
# and snapshots, unchanged bytes without them), and a cluster of two data
# replicas and a witness: the witness never campaigns, holds descriptors
# only, refuses a candidate behind it, and random crash and partition
# schedules never make it leader or lose an acknowledged write.
add_raft_completion_test(witness_configuration_unit_test witness_configuration_unit_test.cpp)
add_raft_completion_test(raft_witness_voter_test raft_witness_voter_test.cpp)
set_tests_properties(witness_configuration_unit_test PROPERTIES LABELS "unit;khold")
set_tests_properties(raft_witness_voter_test PROPERTIES LABELS "unit;khold" TIMEOUT 300)
# Task 5: commit predicates. all_in_sync on the general shape: writes
# acknowledged on every data replica, a stalled one recorded lagging after
# the member deadline (and never before its marker commits), in sync once
# it catches up, no pause when the witness fails, the majority option, and
# random crash and partition schedules.
add_raft_completion_test(raft_commit_predicate_test raft_commit_predicate_test.cpp)
set_tests_properties(raft_commit_predicate_test PROPERTIES LABELS "unit;khold" TIMEOUT 300)
# Task 7: leader leases for reads (opt-in). A cut-off leader serves reads
# until its lease ends and no other node leads before that; voters that
# heard the leader, or restarted, refuse votes; a transfer forfeits the
# lease and its campaign is granted; the transfer flag on the wire.
add_raft_completion_test(raft_read_lease_test raft_read_lease_test.cpp)
set_tests_properties(raft_read_lease_test PROPERTIES LABELS "unit;khold" TIMEOUT 300)
# A node with campaigning suppressed (khold: its store failed) steps down if
# it leads, refuses TimeoutNow, and never starts an election until released.
add_raft_completion_test(raft_campaign_suppressed_test
    raft_campaign_suppressed_test.cpp)
set_tests_properties(raft_campaign_suppressed_test PROPERTIES
    LABELS "unit;khold" TIMEOUT 300)
# A follower's write-behind barrier, taken with the node's lock released,
# outlived by a newer leader's AppendEntries that truncates what it covered:
# the old request is not acknowledged, and its barrier does not count for the
# replacement entries.
add_raft_completion_test(raft_barrier_outlived_by_new_term_test
    raft_barrier_outlived_by_new_term_test.cpp)

# node::_known_leader is set by an AppendEntries handler and read by the
# reconnect thread's wait predicate; both must hold _reconnect_cv_mutex.
# The race changes no visible result, so this is a ThreadSanitizer
# regression check: the CI tsan job builds and runs it.
add_raft_completion_test(raft_known_leader_race_test
    raft_known_leader_race_test.cpp)

# Stand-in heartbeats to a follower with a batch in flight: one in flight at
# a time, at most two per heartbeat interval, never retried. A leader used to
# send one per command and per tick, each retried, and filled a restarted
# peer's connection cap with them (khold docker colocated "repairing" stall).
add_raft_completion_test(raft_standin_heartbeat_test
    raft_standin_heartbeat_test.cpp)

# Pipelined replication (raft_configuration::max_appends_in_flight): a window
# of 1 keeps one batch in flight per follower, a larger window sends that
# many contiguous batches before any reply, and replies that come back newest
# first still replicate everything, without a snapshot.
add_raft_completion_test(raft_pipelined_replication_test
    raft_pipelined_replication_test.cpp)

# Leader group commit over the object store, at the raft level
# (.kiro/specs/object-store-group-commit/ task 3): a three-node cluster on
# write-behind object-store engines over the mock store. Concurrent commands
# share flushes, and none is counted before a majority holds it durably.
add_raft_completion_test(raft_object_store_group_commit_test
    raft_object_store_group_commit_test.cpp)
target_include_directories(raft_object_store_group_commit_test PRIVATE
    ${CMAKE_SOURCE_DIR}/tests)
set_tests_properties(raft_object_store_group_commit_test PROPERTIES
    TIMEOUT 180
    LABELS "persistence;object-store"
)

# Follower liveness under one slow persistence run
# (.kiro/specs/object-store-segment-size-sweep/ task 1): a follower whose run
# takes longer than its election timeout keeps its term, because its timer's
# PreVote round is refused while the leader is healthy.
add_raft_completion_test(raft_object_store_segment_liveness_test
    raft_object_store_segment_liveness_test.cpp)
target_include_directories(raft_object_store_segment_liveness_test PRIVATE
    ${CMAKE_SOURCE_DIR}/tests)
set_tests_properties(raft_object_store_segment_liveness_test PROPERTIES
    TIMEOUT 180
    LABELS "persistence;object-store"
)

# Multi-Raft sharding — .kiro/specs/multi-raft/
# Phases 1-3 are strictly additive: these targets exercise the sharding value
# types, the routing table and its tiling invariant, and the typed errors,
# none of which the single-group path can reach.
add_raft_completion_test(shard_types_unit_test shard_types_unit_test.cpp)
add_raft_completion_test(shard_map_unit_test shard_map_unit_test.cpp)
add_raft_completion_test(shard_exceptions_unit_test shard_exceptions_unit_test.cpp)
# kinesis-independent-layers task 5: the route cache a node without Raft
# membership routes by, and the data node's routes answer and epoch check.
add_raft_completion_test(route_cache_test route_cache_test.cpp)
# The group_id wire guarantee is split by serializer availability on purpose:
# JSON and CBOR ship in every configuration and must be tested in every
# configuration, so gating all of it on protobuf or ionc would quietly stop
# testing the always-present half.
# Leadership transfer's wire encoding (Ongaro's dissertation §3.10). Its own
# suite because TimeoutNow is the one RPC whose absence from a transport is a
# supported configuration, so nothing else in the build would fail if a field
# were silently dropped.
add_executable(timeout_now_wire_property_test timeout_now_wire_property_test.cpp)
target_link_libraries(timeout_now_wire_property_test PRIVATE
    network_simulator
    Boost::unit_test_framework
    boost_json
)
target_compile_features(timeout_now_wire_property_test PRIVATE cxx_std_23)
add_test(NAME timeout_now_wire_property_test COMMAND timeout_now_wire_property_test)

add_executable(shard_group_id_wire_property_test shard_group_id_wire_property_test.cpp)
target_link_libraries(shard_group_id_wire_property_test PRIVATE
    network_simulator
    Boost::unit_test_framework
    boost_json
)
target_compile_features(shard_group_id_wire_property_test PRIVATE cxx_std_23)
add_test(NAME shard_group_id_wire_property_test COMMAND shard_group_id_wire_property_test)
# group-scale-up-rollback spec, task 2: the shared timeout-rollback planner.
# Outside every cloud gate on purpose: it is the only offline coverage the
# ASG, VMSS and MIG managers' victim choice has.
add_executable(group_scale_rollback_unit_test group_scale_rollback_unit_test.cpp)
target_include_directories(group_scale_rollback_unit_test PRIVATE ${CMAKE_SOURCE_DIR}/include)
target_link_libraries(group_scale_rollback_unit_test PRIVATE Boost::unit_test_framework)
target_compile_features(group_scale_rollback_unit_test PRIVATE cxx_std_23)
add_test(NAME group_scale_rollback_unit_test COMMAND group_scale_rollback_unit_test)

# Composite cloud node ids and node_id_traits (cloud-composite-node-ids spec,
# Requirement 14.1/14.2). Header-only, no cloud SDK, so outside every gate.
foreach(_node_id_test composite_node_id_test node_id_traits_test)
    add_executable(${_node_id_test} ${_node_id_test}.cpp)
    target_link_libraries(${_node_id_test} PRIVATE Boost::unit_test_framework)
    target_include_directories(${_node_id_test} PRIVATE ${CMAKE_SOURCE_DIR}/include)
    target_compile_features(${_node_id_test} PRIVATE cxx_std_23)
    add_test(NAME ${_node_id_test} COMMAND ${_node_id_test})
    set_tests_properties(${_node_id_test} PROPERTIES TIMEOUT 60 LABELS "unit;raft;node_id")
endforeach()

# self_node_id (Requirement 6): each metadata service's lookup against a
# cpp-httplib fake on loopback. No cloud SDK and no network beyond 127.0.0.1,
# so outside every cloud gate; it needs only httplib and Boost.JSON.
if(TARGET httplib::httplib AND TARGET boost_json)
    add_executable(self_node_id_test self_node_id_test.cpp)
    target_link_libraries(self_node_id_test PRIVATE
        Boost::unit_test_framework httplib::httplib boost_json)
    target_include_directories(self_node_id_test PRIVATE ${CMAKE_SOURCE_DIR}/include)
    target_compile_features(self_node_id_test PRIVATE cxx_std_23)
    add_test(NAME self_node_id_test COMMAND self_node_id_test)
    set_tests_properties(self_node_id_test PROPERTIES TIMEOUT 60 LABELS "unit;raft;node_id")

    # The host binaries' id parsers (host_node_id.hpp). Linked to
    # kythira_host_node_id so it is compiled in the configured
    # KYTHIRA_NODE_ID_KIND; it tests both kinds' templates either way.
    add_executable(host_node_id_test host_node_id_test.cpp)
    target_link_libraries(host_node_id_test PRIVATE
        Boost::unit_test_framework kythira_host_node_id httplib::httplib boost_json)
    target_include_directories(host_node_id_test PRIVATE ${CMAKE_SOURCE_DIR}/include)
    target_compile_features(host_node_id_test PRIVATE cxx_std_23)
    add_test(NAME host_node_id_test COMMAND host_node_id_test)
    set_tests_properties(host_node_id_test PROPERTIES TIMEOUT 60 LABELS "unit;raft;node_id")
endif()

# The service module interface, group spaces and module registry
# (.kiro/specs/service-colocation/ task 1): header-only and free of any
# future backend, so it builds in every configuration.
if(TARGET Boost::unit_test_framework)
    add_executable(service_module_test service_module_test.cpp)
    target_link_libraries(service_module_test PRIVATE Boost::unit_test_framework)
    target_include_directories(service_module_test PRIVATE ${CMAKE_SOURCE_DIR}/include)
    target_compile_features(service_module_test PRIVATE cxx_std_23)
    add_test(NAME service_module_test COMMAND service_module_test)
    set_tests_properties(service_module_test PROPERTIES TIMEOUT 60 LABELS "unit;raft;node")
endif()

# Task 2: the node core (KYTHIRA_NODE_* settings, the module runner, and the
# shared /healthz and /metrics endpoint over core's Beast server).
if(TARGET Boost::unit_test_framework AND TARGET OpenSSL::SSL)
    find_package(Threads REQUIRED)
    add_executable(node_core_test node_core_test.cpp)
    # kythira_https: the core HTTPS server and client the node's API uses
    # are compiled there.
    target_link_libraries(node_core_test PRIVATE
        Boost::unit_test_framework OpenSSL::SSL OpenSSL::Crypto Threads::Threads kythira_https)
    target_include_directories(node_core_test PRIVATE ${CMAKE_SOURCE_DIR}/include)
    target_compile_features(node_core_test PRIVATE cxx_std_23)
    add_test(NAME node_core_test COMMAND node_core_test)
    set_tests_properties(node_core_test PROPERTIES TIMEOUT 60 LABELS "unit;raft;node")
endif()
# Task 3: one Raft listener shared by several multi-raft hosts, routed by
# group id range.
add_raft_completion_test(group_range_mux_test group_range_mux_test.cpp)
add_raft_completion_test(group_transport_unit_test group_transport_unit_test.cpp)
target_link_libraries(group_transport_unit_test PRIVATE OpenSSL::Crypto)
add_raft_completion_test(group_storage_unit_test group_storage_unit_test.cpp)
add_raft_completion_test(striped_executor_unit_test striped_executor_unit_test.cpp)
add_raft_completion_test(multi_raft_host_unit_test multi_raft_host_unit_test.cpp)
add_raft_completion_test(multi_raft_routing_unit_test multi_raft_routing_unit_test.cpp)
target_link_libraries(multi_raft_routing_unit_test PRIVATE kythira_test_raft_instantiations)
add_raft_completion_test(multi_raft_static_cluster_integration_test
                         multi_raft_static_cluster_integration_test.cpp)
target_link_libraries(multi_raft_static_cluster_integration_test PRIVATE kythira_test_raft_instantiations)
# A group's own quorum loop never acts on a silent voter: no learner
# promotion, no provision_node calls (and their error log) per assessment.
add_raft_completion_test(multi_raft_group_quorum_loop_test multi_raft_group_quorum_loop_test.cpp)
target_link_libraries(multi_raft_group_quorum_loop_test PRIVATE kythira_test_raft_instantiations)
add_raft_completion_test(admin_entry_unit_test admin_entry_unit_test.cpp)
target_link_libraries(admin_entry_unit_test PRIVATE kythira_test_raft_instantiations)
add_raft_completion_test(splittable_state_machine_unit_test splittable_state_machine_unit_test.cpp)
add_raft_completion_test(shard_commands_unit_test shard_commands_unit_test.cpp)
# Cross-shard transactions (.kiro/specs/multi-raft-transactions/ task 1): the
# envelope and result wire formats.
add_raft_completion_test(txn_envelope_test txn_envelope_test.cpp)
# Tasks 2-4: the transactional_state_machine wrapper, and its split/absorb
# round-trip law over random locks and records.
add_raft_completion_test(txn_state_machine_test txn_state_machine_test.cpp)
add_raft_completion_test(txn_split_absorb_property_test txn_split_absorb_property_test.cpp)
# persistent-state-machine task 6: the wrapper over a persistent state
# machine keeps its intents, records and settled entries in the engine's txn
# column family, in the same batch as the inner writes, held to the
# in-memory wrapper.
add_raft_completion_test(txn_state_machine_persistent_test txn_state_machine_persistent_test.cpp)
target_link_libraries(txn_state_machine_persistent_test PRIVATE OpenSSL::Crypto)
# Task 5: the host's transaction surface (plain envelopes, submit_txn), and
# proof that an unwrapped host logs exactly what it did before.
add_raft_completion_test(multi_raft_txn_host_test multi_raft_txn_host_test.cpp)
# Task 6: the transaction coordinator over in-process hosts: 1PC, 2PC,
# conflicts, both read_committed modes, and a crash after every step. Task 7
# adds the leader-side resolver and record cleanup cases.
add_raft_completion_test(multi_raft_txn_test multi_raft_txn_test.cpp)
# Task 8: the tier-1 bank workload. Concurrent transfers and crashed
# coordinators under leader moves, splits and merges; the total is constant
# and read_committed never sees an uncommitted value.
add_raft_completion_test(multi_raft_txn_bank_test multi_raft_txn_bank_test.cpp)
# persistent-state-machine task 6 (Requirement 8.4): the bank workload on a
# persistent host, its transaction state in each node's engine.
add_raft_completion_test(multi_raft_txn_bank_persistent_test multi_raft_txn_bank_test.cpp)
target_compile_definitions(multi_raft_txn_bank_persistent_test PRIVATE
                           KYTHIRA_PERSISTENT_STATE_MACHINE)
target_link_libraries(multi_raft_txn_bank_persistent_test PRIVATE OpenSSL::Crypto)
# Task 10: the timestamp oracle. Unique, increasing values under concurrent
# callers, across leader changes and a whole-cluster restart (Raft state on
# disk), none from a deposed leader; the oracle group is not a shard.
add_raft_completion_test(raft_timestamp_oracle_test raft_timestamp_oracle_test.cpp)
add_raft_completion_test(multi_raft_split_integration_test
                         multi_raft_split_integration_test.cpp)
add_raft_completion_test(multi_raft_merge_integration_test
                         multi_raft_merge_integration_test.cpp)
# persistent-state-machine task 4: the same two suites over a persistent state
# machine (include/raft/persistent_test_state_machine.hpp), which splits by
# range and merges by adopting a range of the host's engine, with no copies.
add_raft_completion_test(multi_raft_split_integration_persistent_test
                         multi_raft_split_integration_test.cpp)
target_compile_definitions(multi_raft_split_integration_persistent_test PRIVATE
                           KYTHIRA_PERSISTENT_STATE_MACHINE)
target_link_libraries(multi_raft_split_integration_persistent_test PRIVATE OpenSSL::Crypto)
add_raft_completion_test(multi_raft_merge_integration_persistent_test
                         multi_raft_merge_integration_test.cpp)
target_compile_definitions(multi_raft_merge_integration_persistent_test PRIVATE
                           KYTHIRA_PERSISTENT_STATE_MACHINE)
target_link_libraries(multi_raft_merge_integration_persistent_test PRIVATE OpenSSL::Crypto)
add_raft_completion_test(split_merge_policy_unit_test split_merge_policy_unit_test.cpp)
add_raft_completion_test(multi_raft_arbiter_unit_test multi_raft_arbiter_unit_test.cpp)
target_link_libraries(multi_raft_arbiter_unit_test PRIVATE kythira_test_raft_instantiations)
# .kiro/specs/multi-raft-load-buckets/ tasks 3-5: buckets wired into the host.
add_raft_completion_test(multi_raft_load_buckets_test multi_raft_load_buckets_test.cpp)
target_link_libraries(multi_raft_load_buckets_test PRIVATE kythira_test_raft_instantiations)
# elastic-shard-capacity spec, tasks 1-2: the quorum-manager shadow, the split
# capacity gate, the allocation-suggestion counter, operator feedback and the
# empty-registry heartbeat.
add_raft_completion_test(multi_raft_capacity_host_test multi_raft_capacity_host_test.cpp)
target_link_libraries(multi_raft_capacity_host_test PRIVATE kythira_test_raft_instantiations)
# elastic-shard-capacity spec, tasks 3-4: the capacity value types, the
# capacity_policy concept and threshold_capacity_policy. Pure and clock-free.
add_raft_completion_test(capacity_policy_unit_test capacity_policy_unit_test.cpp)
# elastic-shard-capacity spec, task 5: the intent ledger, its transition
# tables and its memory, file and replicated backends.
add_raft_completion_test(capacity_ledger_unit_test capacity_ledger_unit_test.cpp)
# elastic-shard-capacity spec, task 6: the leadership lease, over hooks and
# over a real replicated coordination group.
add_raft_completion_test(capacity_coordination_test capacity_coordination_test.cpp)
# kinesis-independent-layers task 11: the stateless layers' member list, its
# state machine and configuration directory, and the layer membership group
# as one Raft group with three voters and a learner.
add_raft_completion_test(layer_membership_test layer_membership_test.cpp)
# elastic-shard-capacity spec, task 7: the deterministic mock quorum manager
# every later capacity suite builds on.
add_raft_completion_test(mock_capacity_quorum_manager_test
                         mock_capacity_quorum_manager_test.cpp)
# elastic-shard-capacity spec, tasks 8-12: the elastic capacity controller
# (bounds, reconciliation, admission, drain, observability) over the mock
# quorum manager and a simulated host cluster. Deterministic.
add_raft_completion_test(elastic_capacity_controller_test
                         elastic_capacity_controller_test.cpp)
# kinesis-independent-layers task 12: scaling the stateless layers on the
# load their members report, and draining a member through the layer
# membership group before it is decommissioned.
add_raft_completion_test(layer_capacity_test layer_capacity_test.cpp)
# elastic-shard-capacity spec, task 13: the placement-driver decorator.
add_raft_completion_test(elastic_shard_placement_driver_test
                         elastic_shard_placement_driver_test.cpp)
# elastic-shard-capacity spec, task 14: a machine admitted end to end onto
# real multi-Raft hosts over the in-process message fabric.
add_raft_completion_test(elastic_capacity_fabric_test elastic_capacity_fabric_test.cpp)
target_link_libraries(elastic_capacity_fabric_test PRIVATE kythira_test_raft_instantiations)
# kinesis-independent-layers task 13: a node's replicas evacuated to a new
# node and back over the placement operators, on real multi-Raft hosts over
# the in-process message fabric, under writes.
add_raft_completion_test(replica_evacuation_test replica_evacuation_test.cpp)
target_link_libraries(replica_evacuation_test PRIVATE kythira_test_raft_instantiations)
# elastic-shard-capacity spec, task 15: seeded property runs, lease-holder
# failover in every intent state, and provider chaos. Manual clock only.
add_raft_completion_test(elastic_capacity_failover_test elastic_capacity_failover_test.cpp)
add_raft_completion_test(multi_raft_invariant_property_test
                         multi_raft_invariant_property_test.cpp)
target_link_libraries(multi_raft_invariant_property_test PRIVATE kythira_test_raft_instantiations)
# Task 34 of .kiro/specs/multi-raft/: 1000 groups across three simulated nodes.
# Slow by construction, so it carries a `scale` label and is excluded from the
# default run with `ctest -LE scale` — a slow test that runs on every commit
# gets ignored, and an ignored test is worse than none.
add_raft_completion_test(multi_raft_scale_test multi_raft_scale_test.cpp)
target_link_libraries(multi_raft_scale_test PRIVATE kythira_test_raft_instantiations)
# In the `heavy_tu` pool, and pooled here rather than by a helper because
# add_raft_completion_test() has ~200 other callers and almost all of them are
# cheap. MEASURED at 4,044 MiB under stdexec on reliant (g++-14, Release, no
# launcher) -- between beast_ssl_test's 3,473 and
# http_implementation_interop_test's 4,649 on the same box, i.e. squarely
# inside the range the pool already bounds. Under the default folly backend it
# is 1,593 MiB; the property is unconditional anyway, matching every other
# member. See the top-level CMakeLists.txt for the pool and the table.
set_target_properties(multi_raft_scale_test PROPERTIES JOB_POOL_COMPILE heavy_tu)
set_tests_properties(multi_raft_scale_test PROPERTIES LABELS "scale;multi-raft" TIMEOUT 1800)

# Tier B of .kiro/specs/multi-raft-performance/: `multi_raft` carrying the
# key/value payload over a REAL transport and a REAL RPC serializer. Every other
# multi-Raft suite runs on the in-process fabric, which removes the two costs an
# external implementation's published number always includes — serialization and
# the wire — so this is the first configuration in the tree whose numbers could
# ever be compared to one.
#
# Gated per transport rather than on all of them at once (unlike
# three_way_http_transport_equivalence_test, which genuinely needs all three in
# one binary): the matrix is meant to shrink gracefully. cpp-httplib is
# unconditional, Beast and Proxygen light up their own rows, and the test
# announces every row it did NOT run rather than printing a shorter table that
# reads as a complete one.
#
# Boost::beast is header-only but the transports call OpenSSL directly, and
# clang+libstdc++ needs libatomic explicitly — both mirroring add_beast_test()
# and add_proxygen_test(), which this target cannot use because it is gated on
# neither flag.
# The transport, serializer and provenance wiring the multi-Raft performance
# suite needs. A function rather than a block, because
# `.kiro/specs/multi-raft-performance/` has two consumers of the same
# measurement -- the CTest-registered regression subset (Requirement 12) and the
# report generator (Requirement 11) -- and they share
# `tests/multi_raft_benchmark_rows.hpp`. A target built with a different set of
# KYTHIRA_BENCH_HAS_* defines than the other would silently measure a smaller
# matrix, and the artifact would then describe rows CI never ran. Wiring both
# from one function is what makes that impossible rather than merely unlikely.
#
# Each `else()` names the target so the skip messages stay attributable once
# there is more than one caller.
function(kythira_wire_multi_raft_bench target)
    # Link scope, defaulting to PRIVATE. `multi_raft_bench_rows` passes PUBLIC:
    # it is a library, and the two binaries that link it need both the
    # transports at link time and the KYTHIRA_BENCH_HAS_* definitions at
    # compile time, because those are what decide which `rows::` runners
    # exist to be called.
    set(_wire_scope PRIVATE)
    if(ARGC GREATER 1)
        set(_wire_scope "${ARGV1}")
    endif()

    # Every target this function wires is a `heavy_tu` pool member, and the
    # assignment lives HERE rather than at the call sites because this function
    # is what makes them heavy: it links Beast, Proxygen, cpp-httplib, Folly
    # and protobuf alongside whatever multi-Raft stack the translation unit
    # instantiates. A caller added tomorrow is pooled without anyone
    # remembering to, which is the same reason add_beast_test() carries the
    # property instead of its call sites.
    #
    # IT HAS TWO CALLERS NOW, NOT THREE. `multi_raft_bench_rows` (below, PUBLIC)
    # and `multi_raft_driver_agreement_test`. The two binaries that used to call
    # it -- multi_raft_http_benchmark_test and multi_raft_performance_report --
    # link that library instead, and inherit everything this function grants
    # through its PUBLIC scope. They are no longer pool members, because they
    # are no longer heavy: see the measurement below.
    #
    # MEASURED under the stdexec backend on reliant (g++-14 14.2.0, Release,
    # -DKYTHIRA_COMPILER_LAUNCHER=none, one TU at a time), September 9 2026.
    # Peak footprint is max(VmRSS + VmSwap) sampled from /proc, NOT
    # `time -v`'s ru_maxrss: that box has 7.6 GiB of RAM, so once a compile's
    # working set passes it the kernel evicts pages and ru_maxrss reports the
    # machine's ceiling (~6.6 GiB) rather than the TU's demand. ALL THREE
    # figures below are above that ceiling, and ru_maxrss reported them as
    # 6,599, 6,757 and 6,594 MiB -- three numbers within 3% of each other and
    # of an ordinary heavy TU, describing translation units that differ by a
    # factor of three. That is why this gap stayed invisible for as long as it
    # did.
    #
    #                                              stdexec     folly
    #     multi_raft_http_benchmark_test.cpp       21,114 MiB  6,247 MiB   +
    #     multi_raft_performance_report.cpp        16,640 MiB  6,057 MiB   +
    #     multi_raft_driver_agreement_test.cpp      7,254 MiB  3,857 MiB
    #
    #   + HISTORICAL. Those two translation units were split on September 10,
    #     2026 and no longer instantiate a stack at all -- see
    #     `multi_raft_bench_rows` below. Re-measured on the same box, the same
    #     compiler and the same session, before and after:
    #
    #                                                  before      after
    #         multi_raft_http_benchmark_test.cpp      6,285 MiB   2,570 MiB
    #         multi_raft_performance_report.cpp       6,032 MiB   2,557 MiB
    #
    #     The "before" column re-derives the two folly figures above to within
    #     0.6% and 0.4%, which is what makes the "after" column comparable to
    #     them rather than to a differently-measured thing. 2,557 is the FLOOR:
    #     bench_rows/beast_ion.cpp compiles to nothing in a build without the
    #     ion feature and still costs 2,555 MiB in precompiled header and
    #     includes, so those two are now as cheap as a translation unit in this
    #     directory gets.
    #
    # For calibration, the top-level table's own members re-measured on the
    # same box and compiler (its figures are g++-13 and are given in
    # parentheses) -- g++-14 reads within 6% either way, so these are directly
    # comparable and the gap above is not a compiler artefact:
    #
    #     three_way_http_transport_equivalence_test    5,955 MiB  (5,649)
    #     http_implementation_interop_test             4,649 MiB  (4,422)
    #     beast_ssl_test                               3,473 MiB  (3,501)
    #
    # STDEXEC MULTIPLIES THE COST BY 1.9-3.4x, AND THE PROPERTY IS STILL
    # UNCONDITIONAL -- BECAUSE THE FOLLY COLUMN EARNS IT ON ITS OWN. Both
    # benchmark TUs are above 5,967 MiB under folly too, which is the figure
    # the heaviest previously-pooled TU in the whole tree measures. There is no
    # backend on which they are cheap; stdexec is only where they stop fitting.
    #
    # That is what settles the question a conditional would otherwise raise.
    # Gating membership on KYTHIRA_DEFAULT_FUTURE_BACKEND would exclude, from a
    # pool built to bound the worst single compile, the two largest compiles in
    # the tree on the very legs where they are merely large rather than fatal.
    # It would also add a way for the pool to be silently absent on the one
    # configuration that needs it most.
    #
    # For the record, the folly legs are not in distress today: on run
    # 34350454484 the `Coverage (clang++-18)` leg ran with its sccache
    # credentials deliberately withheld, so it compiled all 542 TUs cold with
    # no compiler cache, on a 16 GiB runner whose swapfile that job deletes --
    # and all four of these targets went through within 90 seconds of each
    # other (12:33:48 to 12:35:14). Pooling costs such a leg a couple of
    # minutes of serialisation, at the front of a build where the pooled chain
    # overlaps a thousand other steps.
    #
    # See the top-level CMakeLists.txt for the pool itself, and for what these
    # TUs did to the `Full suite (stdexec)` leg before they were in it.
    set_target_properties(${target} PROPERTIES JOB_POOL_COMPILE heavy_tu)

    # Requirement 6.4 asks the result to state the build type and flags. Neither
    # is recoverable from a predefined macro -- `NDEBUG` and `__OPTIMIZE__` are
    # proxies that a hand-edited flag list can make wrong -- so the build states
    # them.
    string(TOUPPER "${CMAKE_BUILD_TYPE}" _bench_config)
    target_compile_definitions(${target} ${_wire_scope}
        KYTHIRA_BENCH_BUILD_TYPE="${CMAKE_BUILD_TYPE}"
        KYTHIRA_BENCH_CXX_FLAGS="${CMAKE_CXX_FLAGS} ${CMAKE_CXX_FLAGS_${_bench_config}}"
    )

    if(KYTHIRA_BUILD_BOOST_BEAST_TRANSPORT)
        target_compile_definitions(${target} ${_wire_scope} KYTHIRA_BENCH_HAS_BEAST)
        target_link_libraries(${target} ${_wire_scope} Boost::beast)
    else()
        message(STATUS "${target}: beast rows skipped "
                       "(requires KYTHIRA_BUILD_BOOST_BEAST_TRANSPORT)")
    endif()
    if(KYTHIRA_BUILD_PROXYGEN_TRANSPORT)
        target_compile_definitions(${target} ${_wire_scope} KYTHIRA_BENCH_HAS_PROXYGEN)
        target_link_libraries(${target} ${_wire_scope}
            proxygen::proxygen proxygen::proxygenhttpserver Folly::folly)
    else()
        message(STATUS "${target}: proxygen rows skipped "
                       "(requires KYTHIRA_BUILD_PROXYGEN_TRANSPORT)")
    endif()
    # The CoAP row: .kiro/specs/multi-raft-performance/ Requirement 17a and
    # .kiro/specs/coap-transport-multi-raft/ task 14. libcoap itself and
    # LIBCOAP_AVAILABLE arrive through network_simulator; this only tells the
    # harness the row exists.
    if(LIBCOAP_FOUND)
        target_compile_definitions(${target} ${_wire_scope} KYTHIRA_BENCH_HAS_COAP)
        target_link_libraries(${target} ${_wire_scope} network_simulator)
    else()
        message(STATUS "${target}: coap row skipped (requires libcoap)")
    endif()
    if(PROTOBUF_SERIALIZER_FOUND)
        target_compile_definitions(${target} ${_wire_scope} KYTHIRA_BENCH_HAS_PROTOBUF)
        target_link_libraries(${target} ${_wire_scope} raft_protobuf_serializer)
    else()
        message(STATUS "${target}: protobuf row skipped "
                       "(requires PROTOBUF_SERIALIZER_FOUND)")
    endif()
    # Ion's own gate, and unlike protobuf's it is off in every checked-in
    # defconfig: ion-c comes from the opt-in `ion` vcpkg feature, so
    # configs/ci_full_defconfig deliberately leaves CONFIG_ION_SERIALIZER unset
    # and this row compiles out on every CI leg. Measuring it needs a build
    # configured with that symbol selected against a vcpkg tree installed with
    # the `ion` feature. See .kiro/specs/multi-raft-performance/ task 7.
    if(TARGET raft_ion_serializer)
        target_compile_definitions(${target} ${_wire_scope} KYTHIRA_BENCH_HAS_ION)
        target_link_libraries(${target} ${_wire_scope} raft_ion_serializer)
    else()
        message(STATUS "${target}: ion row skipped "
                       "(requires CONFIG_ION_SERIALIZER and ion-c)")
    endif()
    if(TARGET OpenSSL::SSL)
        target_link_libraries(${target} ${_wire_scope} OpenSSL::SSL OpenSSL::Crypto)
    endif()
    if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        target_link_libraries(${target} ${_wire_scope} atomic)
    endif()
endfunction()

# ── the nine stack instantiations, one translation unit each ─────────────────
#
# `.kiro/specs/multi-raft-performance/` gives this project two consumers of one
# measurement: the CTest-registered suite (`multi_raft_http_benchmark_test`) and
# the report generator (`multi_raft_performance_report`). Each of them used to
# name every `(transport x wire serializer)` pair it measured *in its own
# translation unit*, and `throughput_row<Transport>` instantiates the whole
# multi-Raft stack per pair. That made them the two most expensive compiles in
# the tree by a factor of three -- 21,114 and 16,640 MiB under stdexec against
# 5,967 for the heaviest previously-pooled TU -- and a 36.9 GiB pair killed the
# `Full suite (stdexec)` leg twice on a 16 GiB runner.
#
# `heavy_tu` bounds them; it cannot shrink them, so a serialised chain holding
# both stayed the critical path of any cold stdexec build. This library is the
# other half, and it is the move `cmd/multi_raft_node` already made: its
# `main.cpp` named four pairs and peaked at 10,974 MiB, and one `run_*.cpp` per
# pair behind `host_runners.hpp` took it to 1,509.
#
# It is a library rather than sources compiled into each binary because the two
# consumers name an OVERLAPPING set: seven of the nine pairs are named by both,
# and only cpp-httplib/cbor and cpp-httplib/protobuf are the suite's alone. As
# separate sources each pair would be compiled twice.
#
# PUBLIC, so both consumers inherit the transports to link against and the
# KYTHIRA_BENCH_HAS_* definitions that tell them which runners exist.
#
# MEASURED, folly backend, g++-14 14.2.0, Release, ci_full_defconfig,
# -DKYTHIRA_COMPILER_LAUNCHER=none, one translation unit at a time, peak
# max(VmRSS + VmSwap) sampled from /proc:
#
#     bench_rows/beast_json.cpp        3,807 MiB     (write + read + smoke)
#     bench_rows/beast_cbor.cpp        3,807 MiB
#     bench_rows/beast_protobuf.cpp    3,795 MiB
#     bench_rows/httplib_protobuf.cpp  3,642 MiB
#     bench_rows/httplib_cbor.cpp      3,535 MiB
#     bench_rows/proxygen_json.cpp     3,527 MiB
#     bench_rows/httplib_json.cpp      3,511 MiB
#     bench_rows/fabric.cpp            3,478 MiB
#     bench_rows/beast_ion.cpp         2,555 MiB     (compiles to nothing
#                                                     without the ion feature;
#                                                     this is the floor a TU
#                                                     in this directory costs
#                                                     in PCH and includes)
#
# and the two consumers, which now instantiate nothing, fell to 2,570 and
# 2,557 MiB -- the floor. THE HEAVIEST THING LEFT IS 3,807, which is below
# three_way_http_transport_equivalence_test at 5,955, so after this the pool's
# worst member is no longer one of these files.
#
# Note what this does NOT claim. It does not reduce total compiler work: nine
# stack instantiations still happen. It replaces two serialised multi-gigabyte
# compiles on the critical path with nine that are each smaller than the pool's
# existing worst case and, sharing aside, could run concurrently if the pool
# allowed it. Under stdexec the same 1.9-3.4x multiplier applies, to ~3.8 GiB
# rather than to ~6.
#
# ADDING A PAIR: a new file here, a declaration in
# multi_raft_bench_row_runners.hpp, and a line below. Never a second pair in an
# existing file -- the file boundary is the only thing enforcing that no
# translation unit instantiates the stack twice.
add_library(multi_raft_bench_rows STATIC
    bench_rows/fabric.cpp
    bench_rows/httplib_json.cpp
    bench_rows/httplib_cbor.cpp
    bench_rows/httplib_protobuf.cpp
    bench_rows/beast_json.cpp
    bench_rows/beast_cbor.cpp
    bench_rows/beast_protobuf.cpp
    bench_rows/beast_ion.cpp
    bench_rows/proxygen_json.cpp
    bench_rows/coap_json.cpp
)
target_link_libraries(multi_raft_bench_rows PUBLIC kythira_test_pch)
target_precompile_headers(multi_raft_bench_rows REUSE_FROM kythira_test_pch)
target_include_directories(multi_raft_bench_rows PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
kythira_wire_multi_raft_bench(multi_raft_bench_rows PUBLIC)
# The transaction rows (.kiro/specs/multi-raft-transactions/ Requirement
# 13.6) run over the Redis KV state machines, so they live in the Redis
# module, which adds them to this library (services/redis/tests/); the
# catalog drops them by name when they are absent.

add_raft_completion_test(multi_raft_http_benchmark_test multi_raft_http_benchmark_test.cpp)
set_tests_properties(multi_raft_http_benchmark_test PROPERTIES
    LABELS "performance;benchmark;multi-raft;http"
    TIMEOUT 10800
)
# Not kythira_wire_multi_raft_bench() any more: everything that call gave this
# target now arrives PUBLIC through the row library, and this translation unit
# no longer instantiates a stack of its own. Its pool membership goes with it --
# see the measurement in the top-level CMakeLists.txt.
target_link_libraries(multi_raft_http_benchmark_test PRIVATE multi_raft_bench_rows)

# .kiro/specs/multi-raft-performance/ Requirement 12: the CI regression tier.
#
# The entry above carries `performance;benchmark`, and `ci.yml` filters
# `^(slow|performance|verbose|benchmark|docker)$` on every ctest invocation --
# correctly, because the full matrix is three hours. The consequence was that
# **nothing in this suite ran in CI at all**, and "correctly excluded" had
# quietly become "never checked".
#
# This second entry runs one case of the same binary -- no extra compilation --
# under labels CI does not exclude. Tier A, five repetitions of 200 operations,
# **15.4 seconds** measured in Release on four cores, which is the budget
# Requirement 12.4 asks to be stated. It asserts ratios and one absurdly low
# sanity floor (12.1) and cannot assert a comparison to anything external
# (12.2): there is no external number in that translation unit, and Tier A is
# the tier Requirement 3.1 labels never comparable to one.
#
# The Boost.Test filter names the suite ONCE -- `suite/case`, not `suite/suite/case`,
# which exits 200 and looks like a test failure.
#
# TIMEOUT 1800 matches `multi_raft_scale_test` rather than the 15 s runtime: the
# instrumented legs (coverage, TSan) run the same binary far slower, and a
# per-test timeout tighter than ci.yml's own 1800 ceiling for those jobs would
# turn a slow instrumented run into a failure.
# .kiro/specs/multi-raft-host-binary/ task 5 — the test that decides whether
# any of the rest is worth trusting: the driver and the in-process harness must
# offer the SAME workload, or every cross-tier delta is a comparison of two
# workloads. It reaches the two binaries' headers by include path, the way the
# chaos-node tests reach `http_control.hpp`.
#
# Gated on cpp-httplib because the data path is served over it. Deliberately
# NOT gated on `TARGET multi_raft_node`: the test needs only the binaries'
# headers, not their objects, so it reaches them by path. (cmd/multi_raft_node
# is now added BEFORE tests/ for Ninja scheduling reasons -- see the root
# CMakeLists -- but cmd/multi_raft_bench still comes after, and this test must
# not depend on either order.)
# The /peers handler and TSIG key reader shared by the poco, dns and dns_sd
# discovery nodes. Header-only and standard-library-only, so it builds in every
# configuration, unlike the nodes themselves (libldns / Poco DNSSD + httplib).
add_network_test(discovery_node_common_test discovery_node_common_test.cpp)
target_include_directories(discovery_node_common_test PRIVATE
    "${CMAKE_SOURCE_DIR}/cmd/discovery_node_common")

# net_resolve::resolve(), the deadline every transport's dial now puts on
# name resolution. Header-only and standard-library-only, like the above.
add_network_test(bounded_resolver_test bounded_resolver_test.cpp)

# beast_deadline::dial_until, the one dial the blocking Beast clients share:
# lookup and dial under one deadline the stream keeps afterwards, and the
# HTTP(S) peer client giving up at its timeout on a peer that moved, one
# that never answers, and a TLS handshake nothing answers.
add_network_test(beast_deadline_dial_test beast_deadline_dial_test.cpp)
target_link_libraries(beast_deadline_dial_test PRIVATE OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
set_tests_properties(beast_deadline_dial_test PROPERTIES TIMEOUT 60 LABELS "unit;network")

if(httplib_FOUND)
    add_raft_completion_test(multi_raft_driver_agreement_test
                             multi_raft_driver_agreement_test.cpp)
    target_include_directories(multi_raft_driver_agreement_test PRIVATE
        "${CMAKE_SOURCE_DIR}/cmd/multi_raft_node"
        "${CMAKE_SOURCE_DIR}/cmd/multi_raft_bench_common"
        # `data_path_target.hpp` includes the workload by its bare name, the
        # same way the two binaries do, so this directory has to be reachable
        # from here too. That is the sharing Requirement 4.1 asks for, seen
        # from the build system's side.
        "${CMAKE_SOURCE_DIR}/tests"
    )
    target_link_libraries(multi_raft_driver_agreement_test PRIVATE httplib::httplib)
    # The same transport wiring the benchmark suite gets. Not for coverage of
    # the matrix — this case is transport-independent by construction — but
    # because cpp-httplib's Raft path costs ~250 ms per committed operation
    # here, and an identity test should not take minutes to prove something
    # that has nothing to do with the transport.
    kythira_wire_multi_raft_bench(multi_raft_driver_agreement_test)
    set_tests_properties(multi_raft_driver_agreement_test PROPERTIES TIMEOUT 600)
endif()

# multi_raft_node's --persistence s3 options: the --s3-* parser, validation,
# help text and engine preflight (.kiro/specs/multi-raft-node-s3-persistence/
# task 2). Compiles the binary's config.cpp itself, which names no SDK, so it
# runs in every build; only the help text's availability line depends on the
# arm, and the test is told which way it went.
if(httplib_FOUND)
    add_raft_completion_test(multi_raft_node_s3_options_test multi_raft_node_s3_options_test.cpp)
    target_sources(multi_raft_node_s3_options_test PRIVATE
        "${CMAKE_SOURCE_DIR}/cmd/multi_raft_node/config.cpp")
    target_include_directories(multi_raft_node_s3_options_test PRIVATE
        "${CMAKE_SOURCE_DIR}/cmd/multi_raft_node")
    target_link_libraries(multi_raft_node_s3_options_test PRIVATE
        kythira_host_node_id httplib::httplib)
    if(AWSSDK_FOUND AND _KYTHIRA_GATE_AWS_S3_PERSISTENCE)
        target_compile_definitions(multi_raft_node_s3_options_test PRIVATE
            KYTHIRA_NODE_HAS_S3_PERSISTENCE)
    endif()
    set_tests_properties(multi_raft_node_s3_options_test PROPERTIES
        TIMEOUT 60
        LABELS "unit;multi-raft;object-store;cli;aws"
    )
endif()

add_test(NAME multi_raft_regression_tier
    COMMAND multi_raft_http_benchmark_test
            --run_test=multi_raft_http_benchmark/ci_regression_tier)
set_tests_properties(multi_raft_regression_tier PROPERTIES
    LABELS "multi-raft;regression"
    TIMEOUT 1800
)

# .kiro/specs/multi-raft-performance/ Requirement 11: the report generator.
# Not a Boost.Test binary -- it has its own `main`, takes a subset selector on
# the command line (11.6) and writes the timestamped CSV/JSON pair to
# `test_results/` (11.1) -- so it is built directly rather than through
# add_raft_completion_test, and linked against the same libraries that helper
# gives the suite.
# It links `kythira_test_pch` like every other target here, not a narrower set:
# that is exactly the dependency closure the suite gets (network_simulator,
# Folly, Boost.JSON, Boost.Context), and giving the report binary a different
# one is how the two consumers of the shared harness start behaving
# differently. Boost.Test comes along with it and defines no `main` unless a TU
# asks for one, which this does not.
add_executable(multi_raft_performance_report multi_raft_performance_report.cpp)
target_link_libraries(multi_raft_performance_report PRIVATE kythira_test_pch)
target_precompile_headers(multi_raft_performance_report REUSE_FROM kythira_test_pch)
target_link_libraries(multi_raft_performance_report PRIVATE multi_raft_bench_rows)

# A smoke entry, NOT a measurement. `--axis smoke` is one Tier A row of 40
# operations, which exercises everything about this program that can break
# without a developer noticing -- argument parsing, the catalog, the observer,
# the artifact writers -- in about a minute. A report-quality invocation elects
# a fresh cluster five times per row over real sockets and is launched by hand.
# `--out-dir` keeps its artifacts out of the repository's own `test_results/`,
# which is for runs somebody meant to keep.
add_test(NAME multi_raft_performance_report_smoke
    COMMAND multi_raft_performance_report --axis smoke --budget-scale 1.0
            --out-dir "${CMAKE_BINARY_DIR}/tests/report_smoke")
set_tests_properties(multi_raft_performance_report_smoke PROPERTIES
    LABELS "performance;benchmark;multi-raft;report"
    TIMEOUT 600
)

# Task 32 of .kiro/specs/multi-raft/: crash-and-recover at each split/merge
# fault point. Needs libfiu's CONTROL API (fiu_enable/fiu_disable) as well as
# the FIU_ENABLE define that arms the fiu_do_on() points inside the headers, so
# it is wired explicitly rather than through add_raft_completion_test(). Without
# libfiu the fault points compile away and the test would assert on operations
# that never fail, so it is only registered when FIU is present.
if(FIU_FOUND)
    add_raft_completion_test(multi_raft_crash_consistency_test
                             multi_raft_crash_consistency_test.cpp)
    target_compile_definitions(multi_raft_crash_consistency_test PRIVATE FIU_ENABLE)
    target_link_libraries(multi_raft_crash_consistency_test PRIVATE ${FIU_LDFLAGS})
    target_include_directories(multi_raft_crash_consistency_test PRIVATE ${FIU_INCLUDE_DIRS})
    # persistent-state-machine task 4 (Requirement 6.4): the same fault points
    # over a persistent state machine.
    add_raft_completion_test(multi_raft_crash_consistency_persistent_test
                             multi_raft_crash_consistency_test.cpp)
    target_compile_definitions(multi_raft_crash_consistency_persistent_test PRIVATE FIU_ENABLE
                               KYTHIRA_PERSISTENT_STATE_MACHINE)
    target_link_libraries(multi_raft_crash_consistency_persistent_test PRIVATE ${FIU_LDFLAGS}
                          OpenSSL::Crypto)
    target_include_directories(multi_raft_crash_consistency_persistent_test PRIVATE
                               ${FIU_INCLUDE_DIRS})
endif()
add_raft_completion_test(multi_raft_oscillation_test multi_raft_oscillation_test.cpp)
add_raft_completion_test(load_split_sampler_unit_test load_split_sampler_unit_test.cpp)
# .kiro/specs/multi-raft-load-buckets/ task 2: the bucket set on its own.
add_raft_completion_test(load_buckets_unit_test load_buckets_unit_test.cpp)
add_raft_completion_test(load_buckets_property_test load_buckets_property_test.cpp)
add_raft_completion_test(latency_digest_unit_test latency_digest_unit_test.cpp)
add_raft_completion_test(composite_policy_unit_test composite_policy_unit_test.cpp)
add_raft_completion_test(shard_placement_driver_unit_test shard_placement_driver_unit_test.cpp)
add_raft_completion_test(multi_raft_placement_driver_test multi_raft_placement_driver_test.cpp)
target_link_libraries(multi_raft_placement_driver_test PRIVATE kythira_test_raft_instantiations)
# .kiro/specs/multi-raft-message-batching/ tasks 2, 4 and 5: the AppendEntries
# batcher and the demultiplexer's batch handler over fakes, then the four
# multi-raft integration suites a second time with batched AppendEntries on
# (Requirement 7.1). The static-cluster suite also carries the rolling-upgrade
# case, which mixes batching and pre-batching hosts in either run.
add_raft_completion_test(append_entries_batcher_unit_test append_entries_batcher_unit_test.cpp)
foreach(_suite multi_raft_static_cluster_integration_test multi_raft_split_integration_test
               multi_raft_merge_integration_test multi_raft_placement_driver_test)
    add_test(NAME ${_suite}_batching COMMAND ${_suite})
    set_tests_properties(${_suite}_batching PROPERTIES ENVIRONMENT "KYTHIRA_TEST_BATCHING=1")
endforeach()
add_raft_completion_test(leader_transfer_test leader_transfer_test.cpp)
target_link_libraries(leader_transfer_test PRIVATE kythira_test_raft_instantiations)
# .kiro/specs/http-coap-pre-vote-timeout-now/ tasks 5.4 and 6: PreVote and
# TimeoutNow end to end over cpp-httplib, three multi_raft hosts on real
# sockets. Gated on cpp-httplib because the cluster is served over it.
if(TARGET httplib::httplib)
    add_raft_completion_test(http_pre_vote_timeout_now_test http_pre_vote_timeout_now_test.cpp)
    target_include_directories(http_pre_vote_timeout_now_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
    target_link_libraries(http_pre_vote_timeout_now_test PRIVATE httplib::httplib)
    # Task 5.5: the leadership-transfer case also runs over Beast and Proxygen
    # when the build has them, through the multi-Raft harness's own gates.
    if(KYTHIRA_BUILD_BOOST_BEAST_TRANSPORT)
        target_compile_definitions(http_pre_vote_timeout_now_test PRIVATE KYTHIRA_BENCH_HAS_BEAST)
        target_link_libraries(http_pre_vote_timeout_now_test PRIVATE Boost::beast)
    endif()
    if(KYTHIRA_BUILD_PROXYGEN_TRANSPORT)
        target_compile_definitions(http_pre_vote_timeout_now_test PRIVATE KYTHIRA_BENCH_HAS_PROXYGEN)
        target_link_libraries(http_pre_vote_timeout_now_test PRIVATE
            proxygen::proxygen proxygen::proxygenhttpserver Folly::folly)
    endif()
    if(KYTHIRA_BUILD_BOOST_BEAST_TRANSPORT OR KYTHIRA_BUILD_PROXYGEN_TRANSPORT)
        # Beast, Proxygen and cpp-httplib in one TU, like the three-way test.
        set_target_properties(http_pre_vote_timeout_now_test PROPERTIES JOB_POOL_COMPILE heavy_tu)
    endif()
    if(TARGET OpenSSL::SSL)
        target_link_libraries(http_pre_vote_timeout_now_test PRIVATE OpenSSL::SSL OpenSSL::Crypto)
    endif()
    if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        target_link_libraries(http_pre_vote_timeout_now_test PRIVATE atomic)
    endif()
endif()

# .kiro/specs/multi-raft-message-batching/ task 6: the batch's JSON and CBOR
# encodings.
add_raft_completion_test(append_entries_batch_serializer_test append_entries_batch_serializer_test.cpp)

# Task 7: the `/v1/raft/append_entries_batch` endpoint on each HTTP transport
# the build has, wire-level and under a multi_raft cluster.
if(TARGET httplib::httplib)
    add_raft_completion_test(http_append_entries_batch_test http_append_entries_batch_test.cpp)
    target_include_directories(http_append_entries_batch_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
    target_link_libraries(http_append_entries_batch_test PRIVATE httplib::httplib)
    if(KYTHIRA_BUILD_BOOST_BEAST_TRANSPORT)
        target_compile_definitions(http_append_entries_batch_test PRIVATE KYTHIRA_BENCH_HAS_BEAST)
        target_link_libraries(http_append_entries_batch_test PRIVATE Boost::beast)
    endif()
    if(KYTHIRA_BUILD_PROXYGEN_TRANSPORT)
        target_compile_definitions(http_append_entries_batch_test PRIVATE KYTHIRA_BENCH_HAS_PROXYGEN)
        target_link_libraries(http_append_entries_batch_test PRIVATE
            proxygen::proxygen proxygen::proxygenhttpserver Folly::folly)
    endif()
    if(KYTHIRA_BUILD_BOOST_BEAST_TRANSPORT OR KYTHIRA_BUILD_PROXYGEN_TRANSPORT)
        set_target_properties(http_append_entries_batch_test PROPERTIES JOB_POOL_COMPILE heavy_tu)
    endif()
    if(TARGET OpenSSL::SSL)
        target_link_libraries(http_append_entries_batch_test PRIVATE OpenSSL::SSL OpenSSL::Crypto)
    endif()
    if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        target_link_libraries(http_append_entries_batch_test PRIVATE atomic)
    endif()
endif()

# Peer-to-peer log replication (gossip catch-up) — .kiro/specs/peer2peer-log-replication/
add_raft_completion_test(peer2peer_replication_unit_test peer2peer_replication_unit_test.cpp)
add_raft_completion_test(peer2peer_catch_up_property_test peer2peer_catch_up_property_test.cpp)
target_link_libraries(peer2peer_catch_up_property_test PRIVATE kythira_test_raft_instantiations)
add_raft_completion_test(peer2peer_catch_up_partition_reconnect_property_test
                         peer2peer_catch_up_partition_reconnect_property_test.cpp)
target_link_libraries(peer2peer_catch_up_partition_reconnect_property_test PRIVATE kythira_test_raft_instantiations)
add_raft_completion_test(peer2peer_catch_up_stale_source_safety_property_test
                         peer2peer_catch_up_stale_source_safety_property_test.cpp)
target_link_libraries(peer2peer_catch_up_stale_source_safety_property_test PRIVATE kythira_test_raft_instantiations)
add_raft_completion_test(peer2peer_catch_up_membership_sync_property_test
                         peer2peer_catch_up_membership_sync_property_test.cpp)

# Peer-to-peer gossip transport (real TCP) — .kiro/specs/peer2peer-gossip-transport/
add_raft_completion_test(tcp_gossip_transport_merge_unit_test tcp_gossip_transport_merge_unit_test.cpp)
add_raft_completion_test(tcp_gossip_transport_wire_unit_test tcp_gossip_transport_wire_unit_test.cpp)
add_raft_completion_test(tcp_gossip_transport_integration_test tcp_gossip_transport_integration_test.cpp)
add_raft_completion_test(tcp_gossip_transport_catch_up_property_test tcp_gossip_transport_catch_up_property_test.cpp)
# Peer-to-peer catch-up with Raft RPCs on tcp_rpc as well as gossip on TCP.
add_raft_completion_test(tcp_rpc_peer_catch_up_test tcp_rpc_peer_catch_up_test.cpp)

# Learner (non-voting node) tests — .kiro/specs/non-voting-nodes/
add_raft_completion_test(learner_mechanism_unit_test learner_mechanism_unit_test.cpp)
target_link_libraries(learner_mechanism_unit_test PRIVATE kythira_test_raft_instantiations)
add_raft_completion_test(learner_admission_capacity_test learner_admission_capacity_test.cpp)
target_link_libraries(learner_admission_capacity_test PRIVATE kythira_test_raft_instantiations)
add_raft_completion_test(learner_promotion_capacity_test learner_promotion_capacity_test.cpp)
add_raft_completion_test(quorum_promotion_capacity_fallback_test quorum_promotion_capacity_fallback_test.cpp)
add_raft_completion_test(learner_promotion_retry_test learner_promotion_retry_test.cpp)
target_link_libraries(learner_promotion_retry_test PRIVATE kythira_test_raft_instantiations)
add_raft_completion_test(learner_capacity_decoupling_test learner_capacity_decoupling_test.cpp)
target_link_libraries(learner_capacity_decoupling_test PRIVATE kythira_test_raft_instantiations)

# HTTP transport tests
add_network_test(http_exceptions_test http_exceptions_test.cpp)
add_network_test(http_config_test http_config_test.cpp)
# http-server-request-limits task 2.2: no transport dependency, so it is
# outside every HTTP transport gate and runs on every leg.
add_network_test(http_connection_gate_unit_test http_connection_gate_unit_test.cpp)

if(KYTHIRA_BUILD_COAP_TRANSPORT)
    # CoAP transport tests
    add_network_test(coap_transport_initialization_property_test coap_transport_initialization_property_test.cpp)
    add_network_test(coap_dtls_handshake_test coap_dtls_handshake_test.cpp)
    add_network_test(coap_multicast_operation_return_types_property_test coap_multicast_operation_return_types_property_test.cpp)
endif()  # KYTHIRA_BUILD_COAP_TRANSPORT
add_network_test(memory_pool_basic_test memory_pool_basic_test.cpp)
add_network_test(memory_pool_reset_cleanup_test memory_pool_reset_cleanup_test.cpp)
add_network_test(memory_pool_reset_cleanup_property_test memory_pool_reset_cleanup_property_test.cpp)
add_network_test(memory_pool_metrics_monitoring_test memory_pool_metrics_monitoring_test.cpp)
add_network_test(memory_pool_size_monitoring_property_test memory_pool_size_monitoring_property_test.cpp)
add_network_test(memory_pool_leak_detection_test memory_pool_leak_detection_test.cpp)
add_network_test(memory_pool_leak_detection_property_test memory_pool_leak_detection_property_test.cpp)
add_network_test(memory_pool_leak_detection_debug memory_pool_leak_detection_debug.cpp)

# CoAP libcoap integration test
# CONFIG_COAP_TRANSPORT=n means no CoAP target exists, so these are gated on the
# feature symbol rather than on Folly. They were gated on `TARGET Folly::folly`
# alone until August 10, 2026, which is why setting that symbol n produced a
# byte-identical build. The Folly conditions inside are a separate requirement,
# kept only on the tests whose source needs Folly.
if(KYTHIRA_BUILD_COAP_TRANSPORT)
    add_executable(coap_libcoap_integration_test coap_libcoap_integration_test.cpp)
    target_link_libraries(coap_libcoap_integration_test PRIVATE
        network_simulator
        Boost::unit_test_framework
        boost_json
    )
    if(TARGET Folly::folly)
        target_link_libraries(coap_libcoap_integration_test PRIVATE Folly::folly)
    endif()
    target_compile_features(coap_libcoap_integration_test PRIVATE cxx_std_23)
    add_test(NAME coap_libcoap_integration_test COMMAND coap_libcoap_integration_test)
    set_tests_properties(coap_libcoap_integration_test PROPERTIES
        TIMEOUT 60
        LABELS "coap;integration;libcoap"
    )

    # CoAP event logging property test needs Boost.JSON
    add_executable(coap_event_logging_property_test coap_event_logging_property_test.cpp)
    target_link_libraries(coap_event_logging_property_test PRIVATE
        network_simulator
        Boost::unit_test_framework
        boost_json
    )
    target_compile_features(coap_event_logging_property_test PRIVATE cxx_std_23)
    add_test(NAME coap_event_logging_property_test COMMAND coap_event_logging_property_test)
    # CoAP configuration test
    add_executable(coap_config_test coap_config_test.cpp)
    target_link_libraries(coap_config_test PRIVATE
        network_simulator
        Boost::unit_test_framework
    )
    target_compile_features(coap_config_test PRIVATE cxx_std_23)
    add_test(NAME coap_config_test COMMAND coap_config_test)
    set_tests_properties(coap_config_test PROPERTIES TIMEOUT 60 LABELS "coap;unit")

    # Token length cap (RFC 7252 5.3.1). Pure header logic, so it runs on every
    # build leg regardless of whether libcoap is present -- which matters, because
    # the bug it guards was invisible until libcoap was wired into the non-stub
    # path and could only be seen as a libcoap warning even then.
    add_executable(coap_token_length_test coap_token_length_test.cpp)
    target_link_libraries(coap_token_length_test PRIVATE
        network_simulator
        Boost::unit_test_framework
    )
    target_compile_features(coap_token_length_test PRIVATE cxx_std_23)
    add_test(NAME coap_token_length_test COMMAND coap_token_length_test)
    set_tests_properties(coap_token_length_test PROPERTIES TIMEOUT 60 LABELS "coap;unit")

    # ── coap-transport-security tests ─────────────────────────────────────────

    # Mode selection (Requirement 9.1, 9.2) — no libcoap/OpenSSL dependency,
    # runs entirely against the stub path.
    add_executable(coap_security_mode_selection_test coap_security_mode_selection_test.cpp)
    target_link_libraries(coap_security_mode_selection_test PRIVATE
        network_simulator
        Boost::unit_test_framework
    )
    target_compile_features(coap_security_mode_selection_test PRIVATE cxx_std_23)
    add_test(NAME coap_security_mode_selection_test COMMAND coap_security_mode_selection_test)
    set_tests_properties(coap_security_mode_selection_test PROPERTIES TIMEOUT 60
        LABELS "coap;coap-security;unit")

    # Legacy config migration (Requirement 8.3, 9.8).
    add_executable(coap_legacy_config_migration_test coap_legacy_config_migration_test.cpp)
    target_link_libraries(coap_legacy_config_migration_test PRIVATE
        network_simulator
        Boost::unit_test_framework
    )
    target_compile_features(coap_legacy_config_migration_test PRIVATE cxx_std_23)
    add_test(NAME coap_legacy_config_migration_test COMMAND coap_legacy_config_migration_test)
    set_tests_properties(coap_legacy_config_migration_test PROPERTIES TIMEOUT 60
        LABELS "coap;coap-security;unit")

    # Capability check (Requirement 9.7) — exercises the "libcoap not compiled
    # in" stub path, so also has no real libcoap dependency.
    add_executable(coap_security_capability_check_test coap_security_capability_check_test.cpp)
    target_link_libraries(coap_security_capability_check_test PRIVATE
        network_simulator
        Boost::unit_test_framework
    )
    target_compile_features(coap_security_capability_check_test PRIVATE cxx_std_23)
    add_test(NAME coap_security_capability_check_test COMMAND coap_security_capability_check_test)
    set_tests_properties(coap_security_capability_check_test PROPERTIES TIMEOUT 60
        LABELS "coap;coap-security;unit")

    # DTLS-RPK (Requirement 9.3) — the is_trusted_peer_key() tests need
    # OpenSSL for EC key generation; the configure_session() smoke test needs
    # real libcoap (see the #ifdef LIBCOAP_AVAILABLE guard in the test file).
    add_executable(coap_dtls_rpk_test coap_dtls_rpk_test.cpp)
    target_link_libraries(coap_dtls_rpk_test PRIVATE
        network_simulator
        Boost::unit_test_framework
    )
    if(TARGET OpenSSL::SSL)
        target_link_libraries(coap_dtls_rpk_test PRIVATE OpenSSL::SSL OpenSSL::Crypto)
    endif()
    if(TARGET libcoap::coap-3)
        target_compile_definitions(coap_dtls_rpk_test PRIVATE LIBCOAP_AVAILABLE)
        target_link_libraries(coap_dtls_rpk_test PRIVATE libcoap::coap-3)
    endif()
    target_compile_features(coap_dtls_rpk_test PRIVATE cxx_std_23)
    add_test(NAME coap_dtls_rpk_test COMMAND coap_dtls_rpk_test)
    set_tests_properties(coap_dtls_rpk_test PROPERTIES TIMEOUT 60 LABELS "coap;coap-security;unit")

    # Raft RPCs over live DTLS-PSK, DTLS-PKI and DTLS-RPK sessions between a
    # real coap_client and coap_server. Needs real libcoap (every case is a
    # network round trip) and OpenSSL for the test's own keys and certs.
    if(LIBCOAP_FOUND AND TARGET OpenSSL::SSL)
        add_network_test(coap_dtls_raft_rpc_test coap_dtls_raft_rpc_test.cpp)
        target_link_libraries(coap_dtls_raft_rpc_test PRIVATE OpenSSL::SSL OpenSSL::Crypto)
        set_tests_properties(coap_dtls_raft_rpc_test PROPERTIES TIMEOUT 300
            LABELS "coap;coap-security;integration;libcoap")
    endif()

    # Composite node ids over CoAP (cloud-composite-node-ids task 6.2):
    # std::string and aws_ec2_node_id clients/servers for every RPC kind, and
    # DTLS-PKI peers bound to their ids via coap_peer_identity_validator. The
    # validator uses ca_http_helpers.hpp's TLS-only SAN helpers, so it also
    # needs KYTHIRA_HTTP_TLS (CPPHTTPLIB_OPENSSL_SUPPORT).
    if(LIBCOAP_FOUND AND TARGET OpenSSL::SSL AND KYTHIRA_HTTP_TLS)
        add_network_test(coap_textual_node_id_test coap_textual_node_id_test.cpp)
        target_link_libraries(coap_textual_node_id_test PRIVATE OpenSSL::SSL OpenSSL::Crypto)
        set_tests_properties(coap_textual_node_id_test PROPERTIES TIMEOUT 300
            LABELS "coap;coap-security;integration;libcoap;composite_node_id")
    endif()

    # Real-libcoap smoke coverage for the remaining providers' configure_session()/
    # create_client_session()/validation-callback bodies (no_auth, dtls_psk,
    # dtls_pki, plus bonus dtls_rpk/oscore calls) that coap_dtls_rpk_test.cpp and
    # coap_oscore_integration_test.cpp don't already reach directly.
    add_executable(coap_security_provider_libcoap_test coap_security_provider_libcoap_test.cpp)
    target_link_libraries(coap_security_provider_libcoap_test PRIVATE
        network_simulator
        Boost::unit_test_framework
    )
    if(TARGET OpenSSL::SSL)
        target_link_libraries(coap_security_provider_libcoap_test PRIVATE OpenSSL::SSL OpenSSL::Crypto)
    endif()
    if(TARGET libcoap::coap-3)
        target_compile_definitions(coap_security_provider_libcoap_test PRIVATE LIBCOAP_AVAILABLE)
        target_link_libraries(coap_security_provider_libcoap_test PRIVATE libcoap::coap-3)
    endif()
    target_compile_features(coap_security_provider_libcoap_test PRIVATE cxx_std_23)
    add_test(NAME coap_security_provider_libcoap_test COMMAND coap_security_provider_libcoap_test)
    set_tests_properties(coap_security_provider_libcoap_test PROPERTIES TIMEOUT 60
        LABELS "coap;coap-security;unit")

    # OSCORE integration (Requirement 9.4) — real libcoap round-trip; a no-op
    # fallback test runs if libcoap::coap-3 isn't available (see the file's own
    # #ifdef LIBCOAP_AVAILABLE guard and its header comment for why this is the
    # one test target in this spec that turns LIBCOAP_AVAILABLE on).
    add_executable(coap_oscore_integration_test coap_oscore_integration_test.cpp)
    target_link_libraries(coap_oscore_integration_test PRIVATE
        network_simulator
        Boost::unit_test_framework
    )
    if(TARGET libcoap::coap-3)
        target_compile_definitions(coap_oscore_integration_test PRIVATE LIBCOAP_AVAILABLE)
        target_link_libraries(coap_oscore_integration_test PRIVATE libcoap::coap-3)
    endif()
    target_compile_features(coap_oscore_integration_test PRIVATE cxx_std_23)
    add_test(NAME coap_oscore_integration_test COMMAND coap_oscore_integration_test)
    set_tests_properties(coap_oscore_integration_test PROPERTIES TIMEOUT 60
        LABELS "coap;coap-security;integration")

    # OSCORE layered over DTLS-PSK and DTLS-PKI (Requirement 4.2), and the DTLS
    # capability check (Requirement 7.2), against real libcoap. Kept apart from
    # coap_oscore_integration_test so the two can change independently.
    add_executable(coap_oscore_over_dtls_test coap_oscore_over_dtls_test.cpp)
    target_link_libraries(coap_oscore_over_dtls_test PRIVATE
        network_simulator
        Boost::unit_test_framework
    )
    if(TARGET OpenSSL::SSL)
        target_link_libraries(coap_oscore_over_dtls_test PRIVATE OpenSSL::SSL OpenSSL::Crypto)
    endif()
    if(TARGET libcoap::coap-3)
        target_compile_definitions(coap_oscore_over_dtls_test PRIVATE LIBCOAP_AVAILABLE)
        target_link_libraries(coap_oscore_over_dtls_test PRIVATE libcoap::coap-3)
    endif()
    target_compile_features(coap_oscore_over_dtls_test PRIVATE cxx_std_23)
    add_test(NAME coap_oscore_over_dtls_test COMMAND coap_oscore_over_dtls_test)
    set_tests_properties(coap_oscore_over_dtls_test PROPERTIES TIMEOUT 60
        LABELS "coap;coap-security;integration")

    # EDHOC-to-OSCORE bootstrap (Requirement 9.5) — only meaningful when the
    # optional vcpkg "edhoc" feature is installed (lakers::lakers target
    # present); a no-op fallback test runs otherwise (see the file's own
    # #ifdef LAKERS_AVAILABLE guard).
    add_executable(coap_edhoc_oscore_bootstrap_test coap_edhoc_oscore_bootstrap_test.cpp)
    target_link_libraries(coap_edhoc_oscore_bootstrap_test PRIVATE
        network_simulator
        Boost::unit_test_framework
    )
    # oscore::security_context, which the id-collision case builds from each
    # derived context.
    if(TARGET OpenSSL::SSL)
        target_link_libraries(coap_edhoc_oscore_bootstrap_test PRIVATE
            OpenSSL::SSL OpenSSL::Crypto)
    endif()
    if(TARGET lakers::lakers)
        target_compile_definitions(coap_edhoc_oscore_bootstrap_test PRIVATE LAKERS_AVAILABLE)
        target_link_libraries(coap_edhoc_oscore_bootstrap_test PRIVATE lakers::lakers)
    endif()
    target_compile_features(coap_edhoc_oscore_bootstrap_test PRIVATE cxx_std_23)
    add_test(NAME coap_edhoc_oscore_bootstrap_test COMMAND coap_edhoc_oscore_bootstrap_test)
    set_tests_properties(coap_edhoc_oscore_bootstrap_test PROPERTIES TIMEOUT 180
        LABELS "coap;coap-security;integration")

    # The message-carrying half of the EDHOC bootstrap, without the handshake.
    # Deliberately links neither lakers nor any CoAP backend: coap_edhoc_bootstrap.hpp
    # is written to be transport-neutral, so it must be testable with no transport,
    # and this runs in every build rather than only where the edhoc feature is on.
    add_executable(coap_edhoc_bootstrap_channel_test coap_edhoc_bootstrap_channel_test.cpp)
    target_link_libraries(coap_edhoc_bootstrap_channel_test PRIVATE
        network_simulator
        Boost::unit_test_framework
    )
    target_compile_features(coap_edhoc_bootstrap_channel_test PRIVATE cxx_std_23)
    add_test(NAME coap_edhoc_bootstrap_channel_test COMMAND coap_edhoc_bootstrap_channel_test)
    set_tests_properties(coap_edhoc_bootstrap_channel_test PROPERTIES TIMEOUT 60
        LABELS "coap;coap-security")

    # ACE-OAuth (Requirement 9.6) — mock Authorization Server via httplib.
    add_executable(coap_ace_oauth_test coap_ace_oauth_test.cpp)
    target_link_libraries(coap_ace_oauth_test PRIVATE
        network_simulator
        Boost::unit_test_framework
        boost_json
    )
    if(TARGET httplib::httplib)
        target_link_libraries(coap_ace_oauth_test PRIVATE httplib::httplib)
    endif()
    if(TARGET OpenSSL::SSL)
        target_link_libraries(coap_ace_oauth_test PRIVATE OpenSSL::SSL OpenSSL::Crypto)
    endif()
    target_compile_features(coap_ace_oauth_test PRIVATE cxx_std_23)
    add_test(NAME coap_ace_oauth_test COMMAND coap_ace_oauth_test)
    set_tests_properties(coap_ace_oauth_test PROPERTIES TIMEOUT 60
        LABELS "coap;coap-security;integration")

    # CoAP multicast address validation test
    add_executable(coap_multicast_address_validation_test coap_multicast_address_validation_test.cpp)
    target_link_libraries(coap_multicast_address_validation_test PRIVATE
        network_simulator
        Boost::unit_test_framework
        boost_json
    )
    if(TARGET Folly::folly)
        target_link_libraries(coap_multicast_address_validation_test PRIVATE Folly::folly)
    endif()
    target_compile_features(coap_multicast_address_validation_test PRIVATE cxx_std_23)
    add_test(NAME coap_multicast_address_validation_test COMMAND coap_multicast_address_validation_test)
    set_tests_properties(coap_multicast_address_validation_test PROPERTIES TIMEOUT 30 LABELS "coap;unit")

    # CoAP leave multicast group test
    add_executable(coap_leave_multicast_group_test coap_leave_multicast_group_test.cpp)
    target_link_libraries(coap_leave_multicast_group_test PRIVATE
        network_simulator
        Boost::unit_test_framework
        boost_json
    )
    if(TARGET Folly::folly)
        target_link_libraries(coap_leave_multicast_group_test PRIVATE Folly::folly)
    endif()
    target_compile_features(coap_leave_multicast_group_test PRIVATE cxx_std_23)
    add_test(NAME coap_leave_multicast_group_test COMMAND coap_leave_multicast_group_test)
    set_tests_properties(coap_leave_multicast_group_test PROPERTIES TIMEOUT 30 LABELS "coap;unit;multicast")

    # CoAP get joined multicast groups test
    add_executable(coap_get_joined_multicast_groups_test coap_get_joined_multicast_groups_test.cpp)
    target_link_libraries(coap_get_joined_multicast_groups_test PRIVATE
        network_simulator
        Boost::unit_test_framework
        boost_json
    )
    if(TARGET Folly::folly)
        target_link_libraries(coap_get_joined_multicast_groups_test PRIVATE Folly::folly)
    endif()
    target_compile_features(coap_get_joined_multicast_groups_test PRIVATE cxx_std_23)
    add_test(NAME coap_get_joined_multicast_groups_test COMMAND coap_get_joined_multicast_groups_test)
    # TIMEOUT must be >= the sum of this file's 4 test cases' own raised
    # boost::unit_test::timeout(60) each (240s worst case) -- a smaller
    # CTest TIMEOUT would silently override them.
    set_tests_properties(coap_get_joined_multicast_groups_test PROPERTIES TIMEOUT 250 LABELS "coap;unit;multicast")
    # CoAP concept conformance test
    add_executable(coap_concept_conformance_test coap_concept_conformance_test.cpp)
    target_link_libraries(coap_concept_conformance_test PRIVATE
        network_simulator
        Boost::unit_test_framework
        boost_json
    )
    target_compile_features(coap_concept_conformance_test PRIVATE cxx_std_23)
    add_test(NAME coap_concept_conformance_test COMMAND coap_concept_conformance_test)
    # >= the sum of the file's per-case boost budgets (eight cases at 15s, two
    # at 30s), so CTest never kills a run Boost would have let finish; scaled
    # with them by KYTHIRA_TEST_TIMEOUT_SCALE at the bottom of this file.
    set_tests_properties(coap_concept_conformance_test PROPERTIES TIMEOUT 180 LABELS "coap;unit")

    # CoAP message serialization property test needs Boost.JSON
    add_executable(coap_message_serialization_property_test coap_message_serialization_property_test.cpp)
    target_link_libraries(coap_message_serialization_property_test PRIVATE
        network_simulator
        Boost::unit_test_framework
        boost_json
    )
    target_compile_features(coap_message_serialization_property_test PRIVATE cxx_std_23)
    add_test(NAME coap_message_serialization_property_test COMMAND coap_message_serialization_property_test)

    # CoAP POST method property test needs Boost.JSON
    add_executable(coap_post_method_property_test coap_post_method_property_test.cpp)
    target_link_libraries(coap_post_method_property_test PRIVATE
        network_simulator
        Boost::unit_test_framework
        boost_json
    )
    target_compile_features(coap_post_method_property_test PRIVATE cxx_std_23)
    add_test(NAME coap_post_method_property_test COMMAND coap_post_method_property_test)
    # CoAP future resolution property test needs Boost.JSON
    add_executable(coap_future_resolution_property_test coap_future_resolution_property_test.cpp)
    target_link_libraries(coap_future_resolution_property_test PRIVATE
        network_simulator
        Boost::unit_test_framework
        boost_json
    )
    if(TARGET Folly::folly)
        target_link_libraries(coap_future_resolution_property_test PRIVATE Folly::folly)
    endif()
    target_compile_features(coap_future_resolution_property_test PRIVATE cxx_std_23)
    add_test(NAME coap_future_resolution_property_test COMMAND coap_future_resolution_property_test)
    # CoAP content-negotiation unit test: registry <-> Content-Format mapping and
    # the CoAP varint option encoding. Protocol-independent, so unlike the rest of
    # the CoAP suite it needs neither Folly nor a libcoap client/server -- the one
    # case that does touch libcoap is guarded by LIBCOAP_AVAILABLE in the source.
    add_executable(coap_content_negotiation_unit_test coap_content_negotiation_unit_test.cpp)
    target_link_libraries(coap_content_negotiation_unit_test PRIVATE
        network_simulator
        Boost::unit_test_framework
        boost_json
    )
    target_compile_features(coap_content_negotiation_unit_test PRIVATE cxx_std_23)
    add_test(NAME coap_content_negotiation_unit_test COMMAND coap_content_negotiation_unit_test)

    # CoAP Content-Format property test needs Boost.JSON
    add_executable(coap_content_format_property_test coap_content_format_property_test.cpp)
    target_link_libraries(coap_content_format_property_test PRIVATE
        network_simulator
        Boost::unit_test_framework
        boost_json
    )
    target_compile_features(coap_content_format_property_test PRIVATE cxx_std_23)
    add_test(NAME coap_content_format_property_test COMMAND coap_content_format_property_test)
    # CoAP confirmable message property test needs Boost.JSON
    add_executable(coap_confirmable_message_property_test coap_confirmable_message_property_test.cpp)
    target_link_libraries(coap_confirmable_message_property_test PRIVATE
        network_simulator
        Boost::unit_test_framework
        boost_json
    )
    target_compile_features(coap_confirmable_message_property_test PRIVATE cxx_std_23)
    add_test(NAME coap_confirmable_message_property_test COMMAND coap_confirmable_message_property_test)
    # TIMEOUT must be >= the test case's own boost::unit_test::timeout(180)
    # (see coap_confirmable_message_property_test.cpp) -- CTest kills the
    # process at this value regardless of the internal decorator, so a
    # smaller CTest TIMEOUT would silently override it.
    set_tests_properties(coap_confirmable_message_property_test PROPERTIES TIMEOUT 210 LABELS "coap;property")
    # CoAP duplicate detection property test needs Boost.JSON
    add_executable(coap_duplicate_detection_property_test coap_duplicate_detection_property_test.cpp)
    target_link_libraries(coap_duplicate_detection_property_test PRIVATE
        network_simulator
        Boost::unit_test_framework
        boost_json
    )
    target_compile_features(coap_duplicate_detection_property_test PRIVATE cxx_std_23)
    add_test(NAME coap_duplicate_detection_property_test COMMAND coap_duplicate_detection_property_test)
    # TIMEOUT must be >= the test case's own boost::unit_test::timeout(180)
    # (see coap_duplicate_detection_property_test.cpp) -- CTest kills the
    # process at this value regardless of the internal decorator, so a
    # smaller CTest TIMEOUT would silently override it.
    set_tests_properties(coap_duplicate_detection_property_test PROPERTIES TIMEOUT 210 LABELS "coap;property")
    # Duplicate detection keyed by (peer, Message ID, token) --
    # .kiro/specs/coap-transport-multi-raft/ tasks 3-4. The table test drives
    # coap_exchange_table with an injected clock and needs nothing else; the
    # peer test sends hand-built datagrams from raw sockets to a real server on
    # an ephemeral port. Each TIMEOUT is >= the sum of its file's per-case
    # boost budgets and is scaled by KYTHIRA_TEST_TIMEOUT_SCALE below.
    add_executable(coap_exchange_table_test coap_exchange_table_test.cpp)
    target_link_libraries(coap_exchange_table_test PRIVATE Boost::unit_test_framework)
    target_compile_features(coap_exchange_table_test PRIVATE cxx_std_23)
    add_test(NAME coap_exchange_table_test COMMAND coap_exchange_table_test)
    set_tests_properties(coap_exchange_table_test PROPERTIES TIMEOUT 270 LABELS "coap;unit")
    add_executable(coap_duplicate_detection_peer_test coap_duplicate_detection_peer_test.cpp)
    target_link_libraries(coap_duplicate_detection_peer_test PRIVATE
        network_simulator
        Boost::unit_test_framework
        boost_json
    )
    target_compile_features(coap_duplicate_detection_peer_test PRIVATE cxx_std_23)
    add_test(NAME coap_duplicate_detection_peer_test COMMAND coap_duplicate_detection_peer_test)
    set_tests_properties(coap_duplicate_detection_peer_test PROPERTIES TIMEOUT 100 LABELS "coap;integration")
    # node<Types> over a real CoAP transport: election, replication, leader
    # failover and TimeoutNow leadership transfer on three loopback nodes --
    # .kiro/specs/coap-transport-multi-raft/ tasks 5-6. The first test in the
    # tree to run Raft over CoAP at all. Raft timings and waits are scaled with
    # KYTHIRA_TEST_TIMEOUT_SCALE (coap_node_cluster.hpp), ports are ephemeral.
    # TIMEOUT >= the sum of the per-case boost budgets (60+90+120+90).
    add_executable(coap_raft_node_integration_test coap_raft_node_integration_test.cpp)
    target_link_libraries(coap_raft_node_integration_test PRIVATE
        network_simulator
        Boost::unit_test_framework
        boost_json
    )
    if(TARGET Folly::folly)
        target_link_libraries(coap_raft_node_integration_test PRIVATE Folly::folly)
    endif()
    target_compile_features(coap_raft_node_integration_test PRIVATE cxx_std_23)
    add_test(NAME coap_raft_node_integration_test COMMAND coap_raft_node_integration_test)
    set_tests_properties(coap_raft_node_integration_test PROPERTIES TIMEOUT 380 LABELS "coap;integration;raft")
    # multi_raft over the libcoap backend: two groups sharing one CoAP client
    # and server per host, per-group isolation, a split, a merge and a
    # TimeoutNow-backed scatter -- coap-transport-multi-raft task 13. Raft
    # timings and waits scale with KYTHIRA_TEST_TIMEOUT_SCALE; ports are
    # ephemeral. TIMEOUT >= the sum of the per-case boost budgets.
    add_executable(multi_raft_coap_test multi_raft_coap_test.cpp)
    target_link_libraries(multi_raft_coap_test PRIVATE
        network_simulator
        Boost::unit_test_framework
        boost_json
    )
    if(TARGET Folly::folly)
        target_link_libraries(multi_raft_coap_test PRIVATE Folly::folly)
    endif()
    target_compile_features(multi_raft_coap_test PRIVATE cxx_std_23)
    add_test(NAME multi_raft_coap_test COMMAND multi_raft_coap_test)
    set_tests_properties(multi_raft_coap_test PROPERTIES TIMEOUT 860
        LABELS "coap;integration;raft;multi-raft")
    # TimeoutNow on the libcoap backend's wire: a round trip through every
    # serializer this build has, CON regardless of use_confirmable_messages,
    # and 5.01 without a handler -- coap-transport-multi-raft task 6. TIMEOUT
    # covers up to four serializer instantiations plus two cases at 30s each.
    add_executable(coap_timeout_now_test coap_timeout_now_test.cpp)
    target_link_libraries(coap_timeout_now_test PRIVATE
        network_simulator
        Boost::unit_test_framework
        boost_json
    )
    if(PROTOBUF_SERIALIZER_FOUND)
        target_compile_definitions(coap_timeout_now_test PRIVATE KYTHIRA_COAP_TEST_HAS_PROTOBUF)
        target_link_libraries(coap_timeout_now_test PRIVATE raft_protobuf_serializer)
    endif()
    if(TARGET raft_ion_serializer)
        target_link_libraries(coap_timeout_now_test PRIVATE raft_ion_serializer)
    endif()
    target_compile_features(coap_timeout_now_test PRIVATE cxx_std_23)
    add_test(NAME coap_timeout_now_test COMMAND coap_timeout_now_test)
    set_tests_properties(coap_timeout_now_test PROPERTIES TIMEOUT 190 LABELS "coap;integration")
    # FetchLogEntries on the libcoap backend's wire: a block-wise round trip
    # through every serializer this build has, and 5.01 without a handler --
    # peer2peer-log-replication Req 4.1/4.2. TIMEOUT as coap_timeout_now_test.
    add_executable(coap_fetch_log_entries_test coap_fetch_log_entries_test.cpp)
    target_link_libraries(coap_fetch_log_entries_test PRIVATE
        network_simulator
        Boost::unit_test_framework
        boost_json
    )
    if(PROTOBUF_SERIALIZER_FOUND)
        target_compile_definitions(coap_fetch_log_entries_test PRIVATE
            KYTHIRA_COAP_TEST_HAS_PROTOBUF)
        target_link_libraries(coap_fetch_log_entries_test PRIVATE raft_protobuf_serializer)
    endif()
    if(TARGET raft_ion_serializer)
        target_link_libraries(coap_fetch_log_entries_test PRIVATE raft_ion_serializer)
    endif()
    target_compile_features(coap_fetch_log_entries_test PRIVATE cxx_std_23)
    add_test(NAME coap_fetch_log_entries_test COMMAND coap_fetch_log_entries_test)
    set_tests_properties(coap_fetch_log_entries_test PROPERTIES TIMEOUT 190
        LABELS "coap;integration")
    # Batched AppendEntries over libcoap (multi-raft-message-batching task 10):
    # the wire contract, the 4.04/5.01/4.13 mapping every CoAP backend shares,
    # and three multi_raft hosts committing with batching on. The cluster case
    # goes through multi_raft_transport_harness.hpp, which includes the HTTP
    # transport, hence httplib. TIMEOUT >= the sum of the per-case budgets.
    if(TARGET httplib::httplib)
        add_executable(coap_append_entries_batch_test coap_append_entries_batch_test.cpp)
        target_link_libraries(coap_append_entries_batch_test PRIVATE
            network_simulator
            Boost::unit_test_framework
            boost_json
            httplib::httplib
        )
        if(TARGET Folly::folly)
            target_link_libraries(coap_append_entries_batch_test PRIVATE Folly::folly)
        endif()
        if(TARGET OpenSSL::SSL)
            target_link_libraries(coap_append_entries_batch_test PRIVATE
                OpenSSL::SSL OpenSSL::Crypto)
        endif()
        if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
            target_link_libraries(coap_append_entries_batch_test PRIVATE atomic)
        endif()
        target_compile_features(coap_append_entries_batch_test PRIVATE cxx_std_23)
        add_test(NAME coap_append_entries_batch_test COMMAND coap_append_entries_batch_test)
        set_tests_properties(coap_append_entries_batch_test PROPERTIES TIMEOUT 400
            LABELS "coap;integration;multi-raft")
    endif()
    # The opt-in Raft-rate timer profile: RFC 7252 defaults pinned field by
    # field, the profile's shorter timers, and InstallSnapshot read off the
    # wire as CON under it -- coap-transport-multi-raft task 12.
    add_executable(coap_raft_rate_profile_test coap_raft_rate_profile_test.cpp)
    target_link_libraries(coap_raft_rate_profile_test PRIVATE
        network_simulator
        Boost::unit_test_framework
        boost_json
    )
    target_compile_features(coap_raft_rate_profile_test PRIVATE cxx_std_23)
    add_test(NAME coap_raft_rate_profile_test COMMAND coap_raft_rate_profile_test)
    set_tests_properties(coap_raft_rate_profile_test PROPERTIES TIMEOUT 60 LABELS "coap;unit")
    # The libcoap client's I/O thread in readiness and paced modes: burst
    # drain, wake on readiness and on send, retransmission and multicast
    # deadlines under a long wait cap, idle wake rate, prompt shutdown, and
    # the lock staying free while the thread waits --
    # coap-client-event-driven-io task 6. Each case runs both modes itself;
    # its paced twin below only changes what `automatic` resolves to.
    # Backend-generic (future_default), so the no-folly build runs it too.
    if(LIBCOAP_FOUND)
        add_executable(coap_io_wait_mode_test coap_io_wait_mode_test.cpp)
        target_link_libraries(coap_io_wait_mode_test PRIVATE
            network_simulator
            Boost::unit_test_framework
            boost_json
        )
        target_compile_features(coap_io_wait_mode_test PRIVATE cxx_std_23)
        add_test(NAME coap_io_wait_mode_test COMMAND coap_io_wait_mode_test)
        set_tests_properties(coap_io_wait_mode_test PROPERTIES TIMEOUT 300 LABELS "coap;integration;libcoap")
    else()
        message(STATUS "coap_io_wait_mode_test: skipped (requires libcoap)")
    endif()
    # Task 1's gate probe for the same spec: checks design §1's libcoap claims
    # (L1-L7) against whatever libcoap this build links. A measurement, not a
    # test, so it is not registered with ctest and not built by default:
    #   cmake --build build --target coap_io_probe && build/tests/coap_io_probe
    if(LIBCOAP_FOUND)
        add_executable(coap_io_probe EXCLUDE_FROM_ALL coap_io_probe.cpp)
        target_link_libraries(coap_io_probe PRIVATE network_simulator)
        target_compile_features(coap_io_probe PRIVATE cxx_std_23)
    endif()
    # oscore_credentials::id_context over the libcoap backend: matched pair
    # talks, mismatched does not, absent changes nothing --
    # coap-transport-multi-raft task 8.
    add_executable(coap_oscore_id_context_test coap_oscore_id_context_test.cpp)
    target_link_libraries(coap_oscore_id_context_test PRIVATE
        network_simulator
        Boost::unit_test_framework
        boost_json
    )
    target_compile_features(coap_oscore_id_context_test PRIVATE cxx_std_23)
    add_test(NAME coap_oscore_id_context_test COMMAND coap_oscore_id_context_test)
    set_tests_properties(coap_oscore_id_context_test PROPERTIES TIMEOUT 100 LABELS "coap;oscore;integration")
    # Per-Raft-group OSCORE contexts over the libcoap backend: one context per
    # group from one bootstrap, unhosted groups refused without derivation,
    # forgotten groups wiped -- coap-transport-multi-raft tasks 9-11.
    # Backend-generic (future_default), so the no-folly build runs it too.
    if(LIBCOAP_FOUND)
        add_executable(coap_oscore_group_libcoap_test coap_oscore_group_libcoap_test.cpp)
        target_link_libraries(coap_oscore_group_libcoap_test PRIVATE
            network_simulator
            Boost::unit_test_framework
            boost_json
        )
        target_compile_features(coap_oscore_group_libcoap_test PRIVATE cxx_std_23)
        add_test(NAME coap_oscore_group_libcoap_test COMMAND coap_oscore_group_libcoap_test)
        set_tests_properties(coap_oscore_group_libcoap_test PROPERTIES TIMEOUT 100 LABELS "coap;oscore;integration")
    else()
        message(STATUS "coap_oscore_group_libcoap_test: skipped (requires libcoap)")
    endif()
    # HTTP server tests need Boost.JSON
endif()  # KYTHIRA_BUILD_COAP_TRANSPORT
add_executable(http_server_test http_server_test.cpp)
target_link_libraries(http_server_test PRIVATE
    network_simulator
    Boost::unit_test_framework
    boost_json
)
if(TARGET Folly::folly)
    target_link_libraries(http_server_test PRIVATE Folly::folly)
endif()
target_compile_features(http_server_test PRIVATE cxx_std_23)
add_test(NAME http_server_test COMMAND http_server_test)
# HTTP server property tests need Boost.JSON
add_executable(http_server_property_tests http_server_property_tests.cpp)
target_link_libraries(http_server_property_tests PRIVATE
    network_simulator
    Boost::unit_test_framework
    boost_json
)
if(TARGET Folly::folly)
    target_link_libraries(http_server_property_tests PRIVATE Folly::folly)
endif()
target_compile_features(http_server_property_tests PRIVATE cxx_std_23)
add_test(NAME http_server_property_tests COMMAND http_server_property_tests)
# HTTP integration tests need Boost.JSON
add_executable(http_integration_test http_integration_test.cpp)
target_link_libraries(http_integration_test PRIVATE
    network_simulator
    Boost::unit_test_framework
    boost_json
    OpenSSL::Crypto
)
if(TARGET Folly::folly)
    target_link_libraries(http_integration_test PRIVATE Folly::folly)
endif()
target_compile_features(http_integration_test PRIVATE cxx_std_23)
add_test(NAME http_integration_test COMMAND http_integration_test)
# End-to-end content negotiation (415/406/wildcards) against a live server.
# Drives it with a raw httplib::Client so it can send headers cpp_httplib_client
# would never produce.
add_executable(http_negotiation_integration_test http_negotiation_integration_test.cpp)
target_link_libraries(http_negotiation_integration_test PRIVATE
    network_simulator
    Boost::unit_test_framework
    boost_json
)
if(TARGET Folly::folly)
    target_link_libraries(http_negotiation_integration_test PRIVATE Folly::folly)
endif()
target_compile_features(http_negotiation_integration_test PRIVATE cxx_std_23)
add_test(NAME http_negotiation_integration_test COMMAND http_negotiation_integration_test)
set_tests_properties(http_negotiation_integration_test PROPERTIES TIMEOUT 120 LABELS "http;integration")

# Two-serializer negotiation over a live HTTP transport (spec Task 14). The only
# suite that runs a multi_serializer_registry through a socket: every shipped
# Types bundle hardcodes single_serializer_registry, so the multi path is
# reachable only from a test-local bundle like this one's.
add_executable(multi_serializer_negotiation_property_test
    multi_serializer_negotiation_property_test.cpp)
target_link_libraries(multi_serializer_negotiation_property_test PRIVATE
    network_simulator
    Boost::unit_test_framework
    boost_json
)
if(TARGET Folly::folly)
    target_link_libraries(multi_serializer_negotiation_property_test PRIVATE Folly::folly)
endif()
target_compile_features(multi_serializer_negotiation_property_test PRIVATE cxx_std_23)
add_test(NAME multi_serializer_negotiation_property_test
    COMMAND multi_serializer_negotiation_property_test)
set_tests_properties(multi_serializer_negotiation_property_test
    PROPERTIES TIMEOUT 180 LABELS "http;integration")

# Multi- <-> single-serializer interoperability, both directions (spec Task 15).
add_executable(multi_serializer_interop_test multi_serializer_interop_test.cpp)
target_link_libraries(multi_serializer_interop_test PRIVATE
    network_simulator
    Boost::unit_test_framework
    boost_json
)
if(TARGET Folly::folly)
    target_link_libraries(multi_serializer_interop_test PRIVATE Folly::folly)
endif()
target_compile_features(multi_serializer_interop_test PRIVATE cxx_std_23)
add_test(NAME multi_serializer_interop_test COMMAND multi_serializer_interop_test)
set_tests_properties(multi_serializer_interop_test
    PROPERTIES TIMEOUT 180 LABELS "http;integration")

# `Accept-Post` layered on top of the 415 retry (W3C LDP 1.0 7.1). Same
# dependency set and same rig as the interop suite above -- it observes the
# retry through the `media_type_retry` metric, which is the only place the
# distinction between an informed jump and a blind walk is visible from outside
# the transport.
add_executable(accept_post_negotiation_test accept_post_negotiation_test.cpp)
target_link_libraries(accept_post_negotiation_test PRIVATE
    network_simulator
    Boost::unit_test_framework
    boost_json
)
if(TARGET Folly::folly)
    target_link_libraries(accept_post_negotiation_test PRIVATE Folly::folly)
endif()
target_compile_features(accept_post_negotiation_test PRIVATE cxx_std_23)
add_test(NAME accept_post_negotiation_test COMMAND accept_post_negotiation_test)
set_tests_properties(accept_post_negotiation_test
    PROPERTIES TIMEOUT 180 LABELS "http;integration")

# Client-side negotiation failure paths (spec Task 16). Uses a raw httplib::Server
# as a deliberately non-conforming peer: cpp_httplib_server can never emit an
# unregistered response label, so these client branches are otherwise unreachable.
add_executable(negotiation_failure_test negotiation_failure_test.cpp)
target_link_libraries(negotiation_failure_test PRIVATE
    network_simulator
    Boost::unit_test_framework
    boost_json
)
if(TARGET Folly::folly)
    target_link_libraries(negotiation_failure_test PRIVATE Folly::folly)
endif()
target_compile_features(negotiation_failure_test PRIVATE cxx_std_23)
add_test(NAME negotiation_failure_test COMMAND negotiation_failure_test)
set_tests_properties(negotiation_failure_test
    PROPERTIES TIMEOUT 180 LABELS "http;integration")

# cpp_httplib_client sends on per-peer lanes, so a slow peer never holds up a
# send to another one (the leader's tick thread replicating to followers in
# turn). Raw httplib::Servers stand in for the followers: the delay has to be
# in the handler, and cpp_httplib_server has no hook for one.
add_executable(http_client_send_lanes_test http_client_send_lanes_test.cpp)
target_link_libraries(http_client_send_lanes_test PRIVATE
    network_simulator
    Boost::unit_test_framework
    boost_json
)
if(TARGET Folly::folly)
    target_link_libraries(http_client_send_lanes_test PRIVATE Folly::folly)
endif()
target_compile_features(http_client_send_lanes_test PRIVATE cxx_std_23)
add_test(NAME http_client_send_lanes_test COMMAND http_client_send_lanes_test)
set_tests_properties(http_client_send_lanes_test
    PROPERTIES TIMEOUT 120 LABELS "http;integration")

# Single-serializer wire behaviour is unchanged by registries (spec Task 13).
add_executable(single_serializer_regression_test single_serializer_regression_test.cpp)
target_link_libraries(single_serializer_regression_test PRIVATE
    network_simulator
    Boost::unit_test_framework
    boost_json
)
if(TARGET Folly::folly)
    target_link_libraries(single_serializer_regression_test PRIVATE Folly::folly)
endif()
target_compile_features(single_serializer_regression_test PRIVATE cxx_std_23)
add_test(NAME single_serializer_regression_test COMMAND single_serializer_regression_test)
set_tests_properties(single_serializer_regression_test
    PROPERTIES TIMEOUT 180 LABELS "http;integration")

# HTTP client test
add_executable(http_client_test http_client_test.cpp)
target_link_libraries(http_client_test PRIVATE
    network_simulator
    Boost::unit_test_framework
    boost_json
)
if(TARGET Folly::folly)
    target_link_libraries(http_client_test PRIVATE Folly::folly)
endif()
target_compile_features(http_client_test PRIVATE cxx_std_23)
add_test(NAME http_client_test COMMAND http_client_test)
# HTTP client property tests need Boost.JSON
add_executable(http_client_property_tests http_client_property_tests.cpp)
target_link_libraries(http_client_property_tests PRIVATE
    network_simulator
    Boost::unit_test_framework
    boost_json
)
if(TARGET Folly::folly)
    target_link_libraries(http_client_property_tests PRIVATE Folly::folly)
endif()
target_compile_features(http_client_property_tests PRIVATE cxx_std_23)
add_test(NAME http_client_property_tests COMMAND http_client_property_tests)

# HTTP transport return types property test
if(TARGET httplib::httplib)
    add_executable(http_transport_return_types_property_test http_transport_return_types_property_test.cpp)
    target_link_libraries(http_transport_return_types_property_test PRIVATE
        httplib::httplib
        network_simulator
        Boost::unit_test_framework
        boost_json
    )
    if(TARGET Folly::folly)
        target_link_libraries(http_transport_return_types_property_test PRIVATE Folly::folly)
    endif()
    target_compile_features(http_transport_return_types_property_test PRIVATE cxx_std_23)
    add_test(NAME http_transport_return_types_property_test COMMAND http_transport_return_types_property_test)
endif()
# HTTP client comprehensive test needs Boost.JSON
add_executable(http_client_comprehensive_test http_client_comprehensive_test.cpp)
target_link_libraries(http_client_comprehensive_test PRIVATE
    network_simulator
    Boost::unit_test_framework
    boost_json
)
if(TARGET Folly::folly)
    target_link_libraries(http_client_comprehensive_test PRIVATE Folly::folly)
endif()
target_compile_features(http_client_comprehensive_test PRIVATE cxx_std_23)
add_test(NAME http_client_comprehensive_test COMMAND http_client_comprehensive_test)
# HTTP client connection test needs Boost.JSON
add_executable(http_client_connection_test http_client_connection_test.cpp)
target_link_libraries(http_client_connection_test PRIVATE
    network_simulator
    Boost::unit_test_framework
    boost_json
)
if(TARGET Folly::folly)
    target_link_libraries(http_client_connection_test PRIVATE Folly::folly)
endif()
target_compile_features(http_client_connection_test PRIVATE cxx_std_23)
add_test(NAME http_client_connection_test COMMAND http_client_connection_test)
# cpp_httplib_client enforces each RPC's own timeout, not only the configured
# request_timeout (http-transport Requirement 12). Loopback only.
add_executable(http_client_per_call_timeout_test http_client_per_call_timeout_test.cpp)
target_link_libraries(http_client_per_call_timeout_test PRIVATE
    network_simulator
    Boost::unit_test_framework
    boost_json
)
if(TARGET Folly::folly)
    target_link_libraries(http_client_per_call_timeout_test PRIVATE Folly::folly)
endif()
target_compile_features(http_client_per_call_timeout_test PRIVATE cxx_std_23)
add_test(NAME http_client_per_call_timeout_test COMMAND http_client_per_call_timeout_test)
set_tests_properties(http_client_per_call_timeout_test
    PROPERTIES TIMEOUT 120 LABELS "http;integration")
# cpp_httplib_client honours connection_pool_size and keep_alive_timeout
# (http-transport Requirements 11.4, 11.5). Loopback only.
add_executable(http_client_connection_pool_test http_client_connection_pool_test.cpp)
target_link_libraries(http_client_connection_pool_test PRIVATE
    network_simulator
    Boost::unit_test_framework
    boost_json
)
if(TARGET Folly::folly)
    target_link_libraries(http_client_connection_pool_test PRIVATE Folly::folly)
endif()
target_compile_features(http_client_connection_pool_test PRIVATE cxx_std_23)
add_test(NAME http_client_connection_pool_test COMMAND http_client_connection_pool_test)
set_tests_properties(http_client_connection_pool_test
    PROPERTIES TIMEOUT 120 LABELS "http;integration")
# HTTPLib server validation test
add_executable(httplib_server_validation_test httplib_server_validation_test.cpp)
target_link_libraries(httplib_server_validation_test PRIVATE
    network_simulator
    Boost::unit_test_framework
)
target_compile_features(httplib_server_validation_test PRIVATE cxx_std_23)
add_test(NAME httplib_server_validation_test COMMAND httplib_server_validation_test)

# growing_task_queue: the cpp-httplib server's on-demand worker pool,
# bounded by max_concurrent_connections (http-transport Requirement 14.6).
add_executable(httplib_task_queue_test httplib_task_queue_test.cpp)
target_link_libraries(httplib_task_queue_test PRIVATE
    network_simulator
    Boost::unit_test_framework
)
target_compile_features(httplib_task_queue_test PRIVATE cxx_std_23)
add_test(NAME httplib_task_queue_test COMMAND httplib_task_queue_test)

# HTTPLib basic understanding test
add_executable(httplib_basic_understanding_test httplib_basic_understanding_test.cpp)
target_link_libraries(httplib_basic_understanding_test PRIVATE
    network_simulator
    Boost::unit_test_framework
)
target_compile_features(httplib_basic_understanding_test PRIVATE cxx_std_23)
add_test(NAME httplib_basic_understanding_test COMMAND httplib_basic_understanding_test)



# HTTPLib best practices test
add_executable(httplib_best_practices_test httplib_best_practices_test.cpp)
target_link_libraries(httplib_best_practices_test PRIVATE
    network_simulator
    Boost::unit_test_framework
)
target_compile_features(httplib_best_practices_test PRIVATE cxx_std_23)
add_test(NAME httplib_best_practices_test COMMAND httplib_best_practices_test)



# RPC serialization property test needs Boost.JSON
add_executable(rpc_serialization_property_test rpc_serialization_property_test.cpp)
target_link_libraries(rpc_serialization_property_test PRIVATE
    network_simulator
    Boost::unit_test_framework
    boost_json
)
target_compile_features(rpc_serialization_property_test PRIVATE cxx_std_23)
add_test(NAME rpc_serialization_property_test COMMAND rpc_serialization_property_test)

# RPC serializer concept test needs Boost.JSON
add_executable(rpc_serializer_concept_test rpc_serializer_concept_test.cpp)
target_link_libraries(rpc_serializer_concept_test PRIVATE
    network_simulator
    Boost::unit_test_framework
    boost_json
)
target_compile_features(rpc_serializer_concept_test PRIVATE cxx_std_23)
add_test(NAME rpc_serializer_concept_test COMMAND rpc_serializer_concept_test)

# Serializer registry / media-type negotiation. Links no transport on purpose:
# the negotiation rules are protocol-independent, and only their rendering
# (HTTP 406 vs CoAP 4.06) is not.
# Shared HTTP content-negotiation rules (Accept formatting, Content-Type
# parameter stripping, the peer capability cache). Links no transport: the two
# HTTP servers differ only in how they obtain a header string.
add_executable(http_content_negotiation_unit_test http_content_negotiation_unit_test.cpp)
target_link_libraries(http_content_negotiation_unit_test PRIVATE
    network_simulator
    Boost::unit_test_framework
    boost_json
)
target_compile_features(http_content_negotiation_unit_test PRIVATE cxx_std_23)
add_test(NAME http_content_negotiation_unit_test COMMAND http_content_negotiation_unit_test)

# Compile-time conformance of the transport `Types` bundles to the
# registry-carrying `transport_types` concept. All static_asserts: the build is
# the test.
add_executable(transport_types_registry_conformance_test transport_types_registry_conformance_test.cpp)
target_link_libraries(transport_types_registry_conformance_test PRIVATE
    network_simulator
    Boost::unit_test_framework
    boost_json
)
target_compile_features(transport_types_registry_conformance_test PRIVATE cxx_std_23)
add_test(NAME transport_types_registry_conformance_test COMMAND transport_types_registry_conformance_test)

add_executable(serializer_registry_unit_test serializer_registry_unit_test.cpp)
target_link_libraries(serializer_registry_unit_test PRIVATE
    network_simulator
    Boost::unit_test_framework
    boost_json
)
target_compile_features(serializer_registry_unit_test PRIVATE cxx_std_23)
add_test(NAME serializer_registry_unit_test COMMAND serializer_registry_unit_test)

# RPC malformed message property test needs Boost.JSON
add_executable(rpc_malformed_message_property_test rpc_malformed_message_property_test.cpp)
target_link_libraries(rpc_malformed_message_property_test PRIVATE
    network_simulator
    Boost::unit_test_framework
    boost_json
)
target_compile_features(rpc_malformed_message_property_test PRIVATE cxx_std_23)
add_test(NAME rpc_malformed_message_property_test COMMAND rpc_malformed_message_property_test)

# JSON serializer range, round-trip and golden-vector test
# (.kiro/specs/json-serializer-input-validation)
add_executable(json_serializer_range_property_test json_serializer_range_property_test.cpp)
target_link_libraries(json_serializer_range_property_test PRIVATE
    network_simulator
    Boost::unit_test_framework
    boost_json
)
target_compile_features(json_serializer_range_property_test PRIVATE cxx_std_23)
add_test(NAME json_serializer_range_property_test COMMAND json_serializer_range_property_test)

# CBOR serializer concept test needs Boost.JSON (transitively via coap_utils/json_serializer)
add_executable(cbor_serializer_concept_test cbor_serializer_concept_test.cpp)
target_link_libraries(cbor_serializer_concept_test PRIVATE
    network_simulator
    Boost::unit_test_framework
    boost_json
)
target_compile_features(cbor_serializer_concept_test PRIVATE cxx_std_23)
add_test(NAME cbor_serializer_concept_test COMMAND cbor_serializer_concept_test)

# CBOR serialization property test (round-trip, discriminant mismatch, name/content-format)
add_executable(cbor_serialization_property_test cbor_serialization_property_test.cpp)
target_link_libraries(cbor_serialization_property_test PRIVATE
    network_simulator
    Boost::unit_test_framework
    boost_json
)
target_compile_features(cbor_serialization_property_test PRIVATE cxx_std_23)
add_test(NAME cbor_serialization_property_test COMMAND cbor_serialization_property_test)

# Composite node ids on the wire (cloud-composite-node-ids spec, task 5):
# every id-carrying message through every serializer with each composite type
# as NodeId. JSON and CBOR always; protobuf and ION when their targets exist.
add_executable(composite_node_id_wire_property_test composite_node_id_wire_property_test.cpp)
target_link_libraries(composite_node_id_wire_property_test PRIVATE
    network_simulator
    Boost::unit_test_framework
    boost_json
)
if(PROTOBUF_SERIALIZER_FOUND)
    target_link_libraries(composite_node_id_wire_property_test PRIVATE raft_protobuf_serializer)
    target_compile_definitions(composite_node_id_wire_property_test PRIVATE
        KYTHIRA_WIRE_TEST_HAS_PROTOBUF)
endif()
if(TARGET raft_ion_serializer)
    target_link_libraries(composite_node_id_wire_property_test PRIVATE raft_ion_serializer)
    target_compile_definitions(composite_node_id_wire_property_test PRIVATE
        KYTHIRA_WIRE_TEST_HAS_ION)
endif()
target_compile_features(composite_node_id_wire_property_test PRIVATE cxx_std_23)
add_test(NAME composite_node_id_wire_property_test COMMAND composite_node_id_wire_property_test)
set_tests_properties(composite_node_id_wire_property_test PROPERTIES
    TIMEOUT 60 LABELS "unit;raft;node_id")

# Composite node ids through the transports (cloud-composite-node-ids spec,
# task 6): std::string targets over tcp_rpc, its address dispatch, and a
# three-node cluster named by composite ids over the simulator.
add_raft_completion_test(composite_node_id_transport_test composite_node_id_transport_test.cpp)
set_tests_properties(composite_node_id_transport_test PROPERTIES
    TIMEOUT 120 LABELS "unit;raft;node_id")

# CBOR malformed message property test
add_executable(cbor_malformed_message_property_test cbor_malformed_message_property_test.cpp)
target_link_libraries(cbor_malformed_message_property_test PRIVATE
    network_simulator
    Boost::unit_test_framework
    boost_json
)
target_compile_features(cbor_malformed_message_property_test PRIVATE cxx_std_23)
add_test(NAME cbor_malformed_message_property_test COMMAND cbor_malformed_message_property_test)

# CBOR-vs-JSON size comparison property test
add_executable(cbor_json_size_comparison_property_test cbor_json_size_comparison_property_test.cpp)
target_link_libraries(cbor_json_size_comparison_property_test PRIVATE
    network_simulator
    Boost::unit_test_framework
    boost_json
)
target_compile_features(cbor_json_size_comparison_property_test PRIVATE cxx_std_23)
add_test(NAME cbor_json_size_comparison_property_test COMMAND cbor_json_size_comparison_property_test)

# ── protobuf_rpc_serializer tests (.kiro/specs/protobuf-rpc-serializer/) ──────
# Gated on PROTOBUF_SERIALIZER_FOUND: the raft_protobuf_serializer target
# (built from the protoc-generated raft_messages.pb.cc) only exists when that
# is true. Skipped gracefully otherwise (Requirement 9.1), the same
# conditional-add_executable pattern CoAP-dependent tests use for
# LIBCOAP_FOUND. Each links raft_protobuf_serializer for the generated message
# classes plus network_simulator/boost_json for the kythira RPC structs.
#
# Not bare `Protobuf_FOUND`, which the gRPC block sets independently of whether
# this feature was selected — see the root CMakeLists.txt where
# PROTOBUF_SERIALIZER_FOUND is computed. These four binaries were previously
# built even with CONFIG_PROTOBUF_SERIALIZER=n.
if(PROTOBUF_SERIALIZER_FOUND)
    # Concept conformance + serialize/deserialize smoke test (Requirement 10.1).
    add_executable(protobuf_rpc_serializer_concept_test protobuf_rpc_serializer_concept_test.cpp)
    target_link_libraries(protobuf_rpc_serializer_concept_test PRIVATE
        network_simulator
        Boost::unit_test_framework
        boost_json
        raft_protobuf_serializer
    )
    target_compile_features(protobuf_rpc_serializer_concept_test PRIVATE cxx_std_23)
    add_test(NAME protobuf_rpc_serializer_concept_test
             COMMAND protobuf_rpc_serializer_concept_test)

    # Property-based round-trip fidelity, all 14 message types + string NodeId
    # (Requirements 10.2, and Properties 1 & 2).
    add_executable(protobuf_rpc_serialization_property_test
                   protobuf_rpc_serialization_property_test.cpp)
    target_link_libraries(protobuf_rpc_serialization_property_test PRIVATE
        network_simulator
        Boost::unit_test_framework
        boost_json
        raft_protobuf_serializer
    )
    target_compile_features(protobuf_rpc_serialization_property_test PRIVATE cxx_std_23)
    add_test(NAME protobuf_rpc_serialization_property_test
             COMMAND protobuf_rpc_serialization_property_test)

    # group_id on the wire + pre-multi-Raft payload decode (multi-raft task 5).
    add_executable(shard_group_id_protobuf_wire_property_test
                   shard_group_id_protobuf_wire_property_test.cpp)
    target_link_libraries(shard_group_id_protobuf_wire_property_test PRIVATE
        network_simulator
        Boost::unit_test_framework
        boost_json
        raft_protobuf_serializer
    )
    target_compile_features(shard_group_id_protobuf_wire_property_test PRIVATE cxx_std_23)
    add_test(NAME shard_group_id_protobuf_wire_property_test
             COMMAND shard_group_id_protobuf_wire_property_test)

    # Malformed / wrong-tag rejection (Requirement 10.3, Properties 3 & 4).
    add_executable(protobuf_rpc_malformed_message_property_test
                   protobuf_rpc_malformed_message_property_test.cpp)
    target_link_libraries(protobuf_rpc_malformed_message_property_test PRIVATE
        network_simulator
        Boost::unit_test_framework
        boost_json
        raft_protobuf_serializer
    )
    target_compile_features(protobuf_rpc_malformed_message_property_test PRIVATE cxx_std_23)
    add_test(NAME protobuf_rpc_malformed_message_property_test
             COMMAND protobuf_rpc_malformed_message_property_test)

    # Integer range checks, golden vectors and narrow-target rejection; the
    # protobuf counterpart of json_serializer_range_property_test.
    add_executable(protobuf_serializer_range_property_test
                   protobuf_serializer_range_property_test.cpp)
    target_link_libraries(protobuf_serializer_range_property_test PRIVATE
        network_simulator
        Boost::unit_test_framework
        boost_json
        raft_protobuf_serializer
    )
    target_compile_features(protobuf_serializer_range_property_test PRIVATE cxx_std_23)
    add_test(NAME protobuf_serializer_range_property_test
             COMMAND protobuf_serializer_range_property_test)

    # protobuf-vs-json size/latency benchmark (Requirement 8.1). Registered as a
    # CTest for CI visibility; numbers are recorded in
    # doc/protobuf_serializer_performance_comparison.md (Requirement 8.2).
    add_executable(protobuf_json_benchmark_test protobuf_json_benchmark_test.cpp)
    target_link_libraries(protobuf_json_benchmark_test PRIVATE
        network_simulator
        Boost::unit_test_framework
        boost_json
        raft_protobuf_serializer
    )
    target_compile_features(protobuf_json_benchmark_test PRIVATE cxx_std_23)
    add_test(NAME protobuf_json_benchmark_test COMMAND protobuf_json_benchmark_test)
    set_tests_properties(protobuf_json_benchmark_test PROPERTIES LABELS "benchmark")
else()
    # Two distinct reasons, and saying "not found" for both would misreport the
    # deliberate one — Protobuf is present in every build where gRPC is.
    if(NOT _KYTHIRA_GATE_PROTOBUF_SERIALIZER)
        message(STATUS "protobuf_rpc_serializer unit/property tests: "
                       "skipped (CONFIG_PROTOBUF_SERIALIZER=n)")
    else()
        message(STATUS "protobuf_rpc_serializer unit/property tests: skipped (Protobuf not found)")
    endif()
endif()

# End-to-end HTTP drop-in test additionally needs Folly and the HTTP transport
# (Property 5 / Requirement 10.4).
if(PROTOBUF_SERIALIZER_FOUND AND TARGET Folly::folly)
    add_executable(protobuf_rpc_integration_test protobuf_rpc_integration_test.cpp)
    target_link_libraries(protobuf_rpc_integration_test PRIVATE
        network_simulator
        Boost::unit_test_framework
        boost_json
        raft_protobuf_serializer
        Folly::folly
    )
    target_compile_features(protobuf_rpc_integration_test PRIVATE cxx_std_23)
    add_test(NAME protobuf_rpc_integration_test COMMAND protobuf_rpc_integration_test)
    set_tests_properties(protobuf_rpc_integration_test PROPERTIES
        TIMEOUT 120
        LABELS "integration;network"
    )
else()
    message(STATUS "protobuf_rpc_integration_test: skipped (requires Protobuf and Folly)")
endif()

# ── Ion serializer tests (ion-rpc-serializer spec) ───────────────────────────
# Only built when ion-c was found (raft_ion_serializer INTERFACE target defined
# in the root CMakeLists.txt), mirroring how COAP_TRANSPORT-gated tests are
# conditionally registered. ion-c is an opt-in vcpkg feature ("ion"); absent it,
# these tests are simply not added and the rest of the suite is unaffected
# (Requirement 7.1). raft_ion_serializer carries ionc linkage, the include dir,
# and KYTHIRA_ION_SERIALIZER_AVAILABLE; boost_json is pulled in transitively via
# coap_utils/json_serializer (also used directly by the equivalence test).
if(TARGET raft_ion_serializer)
    add_executable(ion_serializer_concept_test ion_serializer_concept_test.cpp)
    target_link_libraries(ion_serializer_concept_test PRIVATE
        raft_ion_serializer
        network_simulator
        Boost::unit_test_framework
        boost_json
    )
    target_compile_features(ion_serializer_concept_test PRIVATE cxx_std_23)
    add_test(NAME ion_serializer_concept_test COMMAND ion_serializer_concept_test)

    # group_id on the wire + pre-multi-Raft payload decode (multi-raft task 5).
    add_executable(shard_group_id_ion_wire_property_test
                   shard_group_id_ion_wire_property_test.cpp)
    target_link_libraries(shard_group_id_ion_wire_property_test PRIVATE
        raft_ion_serializer
        network_simulator
        Boost::unit_test_framework
        boost_json
    )
    target_compile_features(shard_group_id_ion_wire_property_test PRIVATE cxx_std_23)
    add_test(NAME shard_group_id_ion_wire_property_test
             COMMAND shard_group_id_ion_wire_property_test)

    add_executable(ion_serialization_property_test ion_serialization_property_test.cpp)
    target_link_libraries(ion_serialization_property_test PRIVATE
        raft_ion_serializer
        network_simulator
        Boost::unit_test_framework
        boost_json
    )
    target_compile_features(ion_serialization_property_test PRIVATE cxx_std_23)
    add_test(NAME ion_serialization_property_test COMMAND ion_serialization_property_test)

    # Regression coverage for the ion-c overlay's GCC 14 patch (0003), which
    # rewrites ion_binary_read_int_64_and_sign(). Links raft_ion_serializer for
    # the ionc linkage and the DECNUMDIGITS=34 define ion_decimal.h #errors
    # without, but includes no kythira header -- it drives ion-c's C API
    # directly, because the only route to that function is a binary decimal's
    # mantissa and nothing in kythira's wire format emits one. See the file
    # header. LABELS "ion" matches ion_http_coap_end_to_end_test.
    add_executable(ion_binary_decimal_regression_test ion_binary_decimal_regression_test.cpp)
    target_link_libraries(ion_binary_decimal_regression_test PRIVATE
        raft_ion_serializer
        Boost::unit_test_framework
    )
    target_compile_features(ion_binary_decimal_regression_test PRIVATE cxx_std_23)
    add_test(NAME ion_binary_decimal_regression_test
             COMMAND ion_binary_decimal_regression_test)
    set_tests_properties(ion_binary_decimal_regression_test PROPERTIES LABELS "ion" TIMEOUT 60)

    add_executable(ion_malformed_message_property_test ion_malformed_message_property_test.cpp)
    target_link_libraries(ion_malformed_message_property_test PRIVATE
        raft_ion_serializer
        network_simulator
        Boost::unit_test_framework
        boost_json
    )
    target_compile_features(ion_malformed_message_property_test PRIVATE cxx_std_23)
    add_test(NAME ion_malformed_message_property_test COMMAND ion_malformed_message_property_test)

    # Full uint64 range (values >= 2^63 included), golden vectors and
    # narrow-target rejection; the Ion counterpart of json_serializer_range_property_test.
    add_executable(ion_serializer_range_property_test ion_serializer_range_property_test.cpp)
    target_link_libraries(ion_serializer_range_property_test PRIVATE
        raft_ion_serializer
        network_simulator
        Boost::unit_test_framework
        boost_json
    )
    target_compile_features(ion_serializer_range_property_test PRIVATE cxx_std_23)
    add_test(NAME ion_serializer_range_property_test COMMAND ion_serializer_range_property_test)
    set_tests_properties(ion_serializer_range_property_test PROPERTIES LABELS "ion" TIMEOUT 60)

    add_executable(ion_json_serializer_equivalence_property_test
        ion_json_serializer_equivalence_property_test.cpp)
    target_link_libraries(ion_json_serializer_equivalence_property_test PRIVATE
        raft_ion_serializer
        network_simulator
        Boost::unit_test_framework
        boost_json
    )
    target_compile_features(ion_json_serializer_equivalence_property_test PRIVATE cxx_std_23)
    add_test(NAME ion_json_serializer_equivalence_property_test
             COMMAND ion_json_serializer_equivalence_property_test)

    # End-to-end sanity check (task 9.4): real client/server round trips over
    # both CoAP and HTTP (cpp-httplib) with ion_rpc_serializer as
    # Types::serializer_type, mirroring coap_cbor_end_to_end_test's own
    # add_network_test-based registration (kythira_test_pch already carries
    # coap/http transport deps) plus the raft_ion_serializer link every other
    # test in this block needs.
    add_executable(ion_http_coap_end_to_end_test ion_http_coap_end_to_end_test.cpp)
    target_link_libraries(ion_http_coap_end_to_end_test PRIVATE
        kythira_test_pch
        raft_ion_serializer
    )
    target_precompile_headers(ion_http_coap_end_to_end_test REUSE_FROM kythira_test_pch)
    add_test(NAME ion_http_coap_end_to_end_test COMMAND ion_http_coap_end_to_end_test)
    set_tests_properties(ion_http_coap_end_to_end_test PROPERTIES LABELS "ion" TIMEOUT 60)
endif()

# CBOR-over-CoAP end-to-end sanity check (task 10.3): real client/server round
# trip over UDP with cbor_rpc_serializer as Types::serializer_type
if(KYTHIRA_BUILD_COAP_TRANSPORT)
    add_network_test(coap_cbor_end_to_end_test coap_cbor_end_to_end_test.cpp)
    # SHA-256 for the format-1 InstallSnapshot case (format1_snapshot_transfer.hpp).
    target_link_libraries(coap_cbor_end_to_end_test PRIVATE OpenSSL::Crypto)
    # Block-wise transfer (Requirement 12) with more than one block actually on
    # the wire between a real client and server.
    add_network_test(coap_block_transfer_end_to_end_test coap_block_transfer_end_to_end_test.cpp)
    set_tests_properties(coap_block_transfer_end_to_end_test PROPERTIES
        TIMEOUT 300 LABELS "coap;integration;libcoap")
    # In-flight request accounting against max_concurrent_sessions (Requirement 8).
    add_network_test(coap_server_connection_limit_test coap_server_connection_limit_test.cpp)
    set_tests_properties(coap_server_connection_limit_test PROPERTIES
        TIMEOUT 180 LABELS "coap;integration;libcoap")
    # Multicast send to a real group with two members (Requirement 13).
    add_network_test(coap_multicast_send_test coap_multicast_send_test.cpp)
    set_tests_properties(coap_multicast_send_test PROPERTIES
        TIMEOUT 300 LABELS "coap;integration;libcoap;multicast")
    # CRL revocation of DTLS peer certificates (Requirements 6.5, 11.3).
    add_network_test(coap_certificate_revocation_test coap_certificate_revocation_test.cpp)
    set_tests_properties(coap_certificate_revocation_test PROPERTIES
        TIMEOUT 180 LABELS "coap;coap-security;libcoap")
    # DTLS cipher_suites actually restricting the handshake (Requirement 6.4).
    add_network_test(coap_dtls_cipher_suites_test coap_dtls_cipher_suites_test.cpp)
    set_tests_properties(coap_dtls_cipher_suites_test PROPERTIES
        TIMEOUT 300 LABELS "coap;coap-security;libcoap")
    # OSCORE mode serves only OSCORE-protected requests (coap-transport-security
    # Requirement 4).
    add_network_test(coap_oscore_only_resources_test coap_oscore_only_resources_test.cpp)
    set_tests_properties(coap_oscore_only_resources_test PROPERTIES
        TIMEOUT 120 LABELS "coap;coap-security;integration;libcoap")
    # OSCORE over DTLS through coap_client/coap_server (coap-transport-security
    # Requirements 4.2, 9.4).
    add_network_test(coap_oscore_over_dtls_transport_test
        coap_oscore_over_dtls_transport_test.cpp)
    set_tests_properties(coap_oscore_over_dtls_transport_test PROPERTIES
        TIMEOUT 180 LABELS "coap;coap-security;integration;libcoap")
endif()  # KYTHIRA_BUILD_COAP_TRANSPORT

if(KYTHIRA_BUILD_COAP_TRANSPORT)
    # CoAP content-negotiation branches (spec Tasks 15/16, CoAP half). Drives a real
    # coap_server with a raw libcoap client, because coap_client always sends a
    # Content-Format and Accept drawn from its own registry -- so 4.15 and 4.06 are
    # unreachable from it by construction.
    add_network_test(coap_negotiation_failure_test coap_negotiation_failure_test.cpp)
    set_tests_properties(coap_negotiation_failure_test PROPERTIES TIMEOUT 180 LABELS "coap;integration")
endif()  # KYTHIRA_BUILD_COAP_TRANSPORT

# Network retry property test needs Boost.JSON and Folly
add_executable(network_retry_property_test network_retry_property_test.cpp)
target_link_libraries(network_retry_property_test PRIVATE
    network_simulator
    Boost::unit_test_framework
    boost_json
)
if(TARGET Folly::folly)
    target_link_libraries(network_retry_property_test PRIVATE Folly::folly)
endif()
target_compile_features(network_retry_property_test PRIVATE cxx_std_23)
add_test(NAME network_retry_property_test COMMAND network_retry_property_test)

add_executable(minimal_network_test minimal_network_test.cpp)
target_link_libraries(minimal_network_test PRIVATE
    network_simulator
)
if(TARGET Folly::folly)
    target_link_libraries(minimal_network_test PRIVATE Folly::folly)
endif()
target_compile_features(minimal_network_test PRIVATE cxx_std_23)
add_test(NAME minimal_network_test COMMAND minimal_network_test)
set_tests_properties(minimal_network_test PROPERTIES
    TIMEOUT 30
    LABELS "integration;network"
)

# Logger concept test
add_executable(logger_concept_test logger_concept_test.cpp)
target_link_libraries(logger_concept_test PRIVATE
    network_simulator
)
target_compile_features(logger_concept_test PRIVATE cxx_std_23)
add_test(NAME logger_concept_test COMMAND logger_concept_test)
set_tests_properties(logger_concept_test PROPERTIES TIMEOUT 30 LABELS "unit")

# Console logger test
add_executable(console_logger_test console_logger_test.cpp)
target_link_libraries(console_logger_test PRIVATE
    network_simulator
)
target_compile_features(console_logger_test PRIVATE cxx_std_23)
add_test(NAME console_logger_test COMMAND console_logger_test)

# Metrics concept test
add_executable(metrics_concept_test metrics_concept_test.cpp)
target_link_libraries(metrics_concept_test PRIVATE
    network_simulator
)
target_compile_features(metrics_concept_test PRIVATE cxx_std_23)
add_test(NAME metrics_concept_test COMMAND metrics_concept_test)
set_tests_properties(metrics_concept_test PROPERTIES TIMEOUT 30 LABELS "unit")

# No-op metrics test
add_executable(noop_metrics_test noop_metrics_test.cpp)
target_link_libraries(noop_metrics_test PRIVATE
    network_simulator
)
target_compile_features(noop_metrics_test PRIVATE cxx_std_23)
add_test(NAME noop_metrics_test COMMAND noop_metrics_test)

# No-op metrics template test
add_executable(noop_metrics_template_test noop_metrics_template_test.cpp)
target_link_libraries(noop_metrics_template_test PRIVATE
    network_simulator
)
target_compile_features(noop_metrics_template_test PRIVATE cxx_std_23)
add_test(NAME noop_metrics_template_test COMMAND noop_metrics_template_test)

# ── OTLP telemetry backend (.kiro/specs/otlp-telemetry-backend/) ─────────────

# Shared batch exporter mechanics: drop-oldest overflow, batch-by-size/
# interval triggers, retry/backoff, final-flush-on-destruction.
# Needs boost_json explicitly (unlike console_logger_test/metrics_concept_test
# above, which never touch Boost.JSON) — network_simulator does not provide
# it transitively; see coap_event_logging_property_test above for the same
# pattern.
add_executable(otlp_exporter_unit_test otlp_exporter_unit_test.cpp)
target_link_libraries(otlp_exporter_unit_test PRIVATE
    network_simulator
    boost_json
)
target_compile_features(otlp_exporter_unit_test PRIVATE cxx_std_23)
add_test(NAME otlp_exporter_unit_test COMMAND otlp_exporter_unit_test)
set_tests_properties(otlp_exporter_unit_test PROPERTIES TIMEOUT 60 LABELS "unit")

# otlp_metrics: Sum/Histogram/Gauge mapping, delta start-time chaining,
# concept conformance.
add_executable(otlp_metrics_test otlp_metrics_test.cpp)
target_link_libraries(otlp_metrics_test PRIVATE
    network_simulator
    boost_json
)
target_compile_features(otlp_metrics_test PRIVATE cxx_std_23)
add_test(NAME otlp_metrics_test COMMAND otlp_metrics_test)
set_tests_properties(otlp_metrics_test PROPERTIES TIMEOUT 60 LABELS "unit")

# otlp_logger: SeverityNumber mapping, attribute mapping, min-level
# filtering, concept conformance.
add_executable(otlp_logger_test otlp_logger_test.cpp)
target_link_libraries(otlp_logger_test PRIVATE
    network_simulator
    boost_json
)
target_compile_features(otlp_logger_test PRIVATE cxx_std_23)
add_test(NAME otlp_logger_test COMMAND otlp_logger_test)
set_tests_properties(otlp_logger_test PROPERTIES TIMEOUT 60 LABELS "unit")

# OTLP protobuf encoding and series budgets (.kiro/specs/fleet-cells/
# Requirement 10): wire bytes read back field by field, the exporter
# switching Content-Type by configuration, and max_series.
add_executable(otlp_protobuf_test otlp_protobuf_test.cpp)
target_link_libraries(otlp_protobuf_test PRIVATE
    network_simulator
    boost_json
)
target_compile_features(otlp_protobuf_test PRIVATE cxx_std_23)
add_test(NAME otlp_protobuf_test COMMAND otlp_protobuf_test)
set_tests_properties(otlp_protobuf_test PROPERTIES TIMEOUT 60 LABELS "unit")

# ── Self-hosted metrics backends (doc/TODO.md "Metrics Backends") ────────────

# prometheus_metrics: registry aggregation across copied handles, text
# exposition rendering, sanitization/escaping, and a real ephemeral-port
# scrape against prometheus_scrape_server. httplib comes in transitively
# through network_simulator (same as the transports).
add_executable(prometheus_metrics_test prometheus_metrics_test.cpp)
target_link_libraries(prometheus_metrics_test PRIVATE
    network_simulator
)
target_compile_features(prometheus_metrics_test PRIVATE cxx_std_23)
add_test(NAME prometheus_metrics_test COMMAND prometheus_metrics_test)
set_tests_properties(prometheus_metrics_test PROPERTIES TIMEOUT 60 LABELS "unit")

# httplib_listeners: one cpp-httplib server per resolved bind address
# ("*", "localhost"), all on one port. httplib comes in through
# network_simulator, as for prometheus_metrics_test above.
add_executable(httplib_listeners_unit_test httplib_listeners_unit_test.cpp)
target_link_libraries(httplib_listeners_unit_test PRIVATE
    network_simulator
    Boost::unit_test_framework
)
target_compile_features(httplib_listeners_unit_test PRIVATE cxx_std_23)
add_test(NAME httplib_listeners_unit_test COMMAND httplib_listeners_unit_test)
set_tests_properties(httplib_listeners_unit_test PROPERTIES TIMEOUT 60 LABELS "unit")

# metrics_line_exporter: payload packing under max_payload_bytes, drop-oldest
# overflow, send-failure accounting, final-flush-on-destruction — all with an
# injected sender, no real sockets.
add_executable(metrics_line_exporter_unit_test metrics_line_exporter_unit_test.cpp)
target_link_libraries(metrics_line_exporter_unit_test PRIVATE
    network_simulator
)
target_compile_features(metrics_line_exporter_unit_test PRIVATE cxx_std_23)
add_test(NAME metrics_line_exporter_unit_test COMMAND metrics_line_exporter_unit_test)
set_tests_properties(metrics_line_exporter_unit_test PROPERTIES TIMEOUT 60 LABELS "unit")

# telegraf_metrics: InfluxDB line-protocol rendering and escaping.
add_executable(telegraf_metrics_test telegraf_metrics_test.cpp)
target_link_libraries(telegraf_metrics_test PRIVATE
    network_simulator
)
target_compile_features(telegraf_metrics_test PRIVATE cxx_std_23)
add_test(NAME telegraf_metrics_test COMMAND telegraf_metrics_test)
set_tests_properties(telegraf_metrics_test PROPERTIES TIMEOUT 60 LABELS "unit")

# netdata_metrics: StatsD rendering, DataDog-style tags, sanitization.
add_executable(netdata_metrics_test netdata_metrics_test.cpp)
target_link_libraries(netdata_metrics_test PRIVATE
    network_simulator
)
target_compile_features(netdata_metrics_test PRIVATE cxx_std_23)
add_test(NAME netdata_metrics_test COMMAND netdata_metrics_test)
set_tests_properties(netdata_metrics_test PROPERTIES TIMEOUT 60 LABELS "unit")

# victoriametrics_metrics: cumulative-exposition pushes via the injected
# http_poster_fn seam (reused from otlp_test_support.hpp, hence boost_json —
# otlp_exporter.hpp pulls Boost.JSON in; see the otlp blocks above).
add_executable(victoriametrics_metrics_test victoriametrics_metrics_test.cpp)
target_link_libraries(victoriametrics_metrics_test PRIVATE
    network_simulator
    boost_json
)
target_compile_features(victoriametrics_metrics_test PRIVATE cxx_std_23)
add_test(NAME victoriametrics_metrics_test COMMAND victoriametrics_metrics_test)
set_tests_properties(victoriametrics_metrics_test PROPERTIES TIMEOUT 60 LABELS "unit")

# ── Logging alongside the self-hosted metrics backends (doc/TODO.md) ─────────

# loki_logger: push path, stream labels/grouping, logfmt rendering,
# min-level filtering — via the injected poster seam (otlp_test_support.hpp,
# hence boost_json; see the otlp blocks above).
add_executable(loki_logger_test loki_logger_test.cpp)
target_link_libraries(loki_logger_test PRIVATE
    network_simulator
    boost_json
)
target_compile_features(loki_logger_test PRIVATE cxx_std_23)
add_test(NAME loki_logger_test COMMAND loki_logger_test)
set_tests_properties(loki_logger_test PROPERTIES TIMEOUT 60 LABELS "unit")

# victorialogs_logger: ND-JSON line shape, structural JSON escaping,
# min-level filtering — via the injected line-sender seam.
add_executable(victorialogs_logger_test victorialogs_logger_test.cpp)
target_link_libraries(victorialogs_logger_test PRIVATE
    network_simulator
    boost_json
)
target_compile_features(victorialogs_logger_test PRIVATE cxx_std_23)
add_test(NAME victorialogs_logger_test COMMAND victorialogs_logger_test)
set_tests_properties(victorialogs_logger_test PROPERTIES TIMEOUT 60 LABELS "unit")

# telegraf_logger: line-protocol log-event shape and string-field escaping.
add_executable(telegraf_logger_test telegraf_logger_test.cpp)
target_link_libraries(telegraf_logger_test PRIVATE
    network_simulator
)
target_compile_features(telegraf_logger_test PRIVATE cxx_std_23)
add_test(NAME telegraf_logger_test COMMAND telegraf_logger_test)
set_tests_properties(telegraf_logger_test PROPERTIES TIMEOUT 60 LABELS "unit")

# Membership manager concept test
add_executable(membership_concept_test membership_concept_test.cpp)
target_link_libraries(membership_concept_test PRIVATE
    network_simulator
)
target_compile_features(membership_concept_test PRIVATE cxx_std_23)
add_test(NAME membership_concept_test COMMAND membership_concept_test)

# Default membership manager test
add_executable(default_membership_manager_test default_membership_manager_test.cpp)
target_link_libraries(default_membership_manager_test PRIVATE
    network_simulator
)
target_compile_features(default_membership_manager_test PRIVATE cxx_std_23)
add_test(NAME default_membership_manager_test COMMAND default_membership_manager_test)

# Raft configuration concept test
add_executable(raft_configuration_concept_test raft_configuration_concept_test.cpp)
target_link_libraries(raft_configuration_concept_test PRIVATE
    network_simulator
    Boost::unit_test_framework
)
target_compile_features(raft_configuration_concept_test PRIVATE cxx_std_23)
add_test(NAME raft_configuration_concept_test COMMAND raft_configuration_concept_test)

# Raft get_log_entry test
add_executable(raft_get_log_entry_test raft_get_log_entry_test.cpp)
target_link_libraries(raft_get_log_entry_test PRIVATE
    network_simulator
    Boost::unit_test_framework
    boost_json
)
if(TARGET Folly::folly)
    target_link_libraries(raft_get_log_entry_test PRIVATE Folly::folly)
endif()
target_compile_features(raft_get_log_entry_test PRIVATE cxx_std_23)
add_test(NAME raft_get_log_entry_test COMMAND raft_get_log_entry_test)
set_tests_properties(raft_get_log_entry_test PROPERTIES
    TIMEOUT 30
    LABELS "unit;raft"
)

# Complete RequestVote handler property test
add_executable(raft_complete_request_vote_handler_property_test raft_complete_request_vote_handler_property_test.cpp)
target_link_libraries(raft_complete_request_vote_handler_property_test PRIVATE
    network_simulator
    Boost::unit_test_framework
    boost_json
)
if(TARGET Folly::folly)
    target_link_libraries(raft_complete_request_vote_handler_property_test PRIVATE Folly::folly)
endif()
target_compile_features(raft_complete_request_vote_handler_property_test PRIVATE cxx_std_23)
add_test(NAME raft_complete_request_vote_handler_property_test COMMAND raft_complete_request_vote_handler_property_test)
set_tests_properties(raft_complete_request_vote_handler_property_test PROPERTIES
    TIMEOUT 120
    LABELS "property;raft;vote;election"
)

# Complete AppendEntries handler property test
add_executable(raft_complete_append_entries_handler_property_test raft_complete_append_entries_handler_property_test.cpp)
target_link_libraries(raft_complete_append_entries_handler_property_test PRIVATE
    network_simulator
    Boost::unit_test_framework
    boost_json
)
if(TARGET Folly::folly)
    target_link_libraries(raft_complete_append_entries_handler_property_test PRIVATE Folly::folly)
endif()
target_compile_features(raft_complete_append_entries_handler_property_test PRIVATE cxx_std_23)
add_test(NAME raft_complete_append_entries_handler_property_test COMMAND raft_complete_append_entries_handler_property_test)
set_tests_properties(raft_complete_append_entries_handler_property_test PROPERTIES
    TIMEOUT 120
    LABELS "property;raft;append_entries;replication"
)

# Submit command with timeout property test
add_executable(raft_submit_command_timeout_property_test raft_submit_command_timeout_property_test.cpp)
target_link_libraries(raft_submit_command_timeout_property_test PRIVATE
    network_simulator
    Boost::unit_test_framework
    boost_json
)
if(TARGET Folly::folly)
    target_link_libraries(raft_submit_command_timeout_property_test PRIVATE Folly::folly)
endif()
target_compile_features(raft_submit_command_timeout_property_test PRIVATE cxx_std_23)
add_test(NAME raft_submit_command_timeout_property_test COMMAND raft_submit_command_timeout_property_test)
set_tests_properties(raft_submit_command_timeout_property_test PROPERTIES
    TIMEOUT 120
    LABELS "property;raft;submit_command;timeout;commit_waiter"
)
# InstallSnapshot handler unit test
add_executable(raft_install_snapshot_handler_test raft_install_snapshot_handler_test.cpp)
target_link_libraries(raft_install_snapshot_handler_test PRIVATE
    network_simulator
    Boost::unit_test_framework
    boost_json
)
if(TARGET Folly::folly)
    target_link_libraries(raft_install_snapshot_handler_test PRIVATE Folly::folly)
endif()
target_compile_features(raft_install_snapshot_handler_test PRIVATE cxx_std_23)
add_test(NAME raft_install_snapshot_handler_test COMMAND raft_install_snapshot_handler_test)
set_tests_properties(raft_install_snapshot_handler_test PROPERTIES
    TIMEOUT 60
    LABELS "unit;raft;snapshot;install_snapshot"
)

# node<kythira::test_bundles::sim_kv>, compiled once for the tests that use
# the bundle (support/raft_bundles.hpp declares it `extern`;
# .kiro/specs/shared-raft-instantiations/ task 2, the pilot). Built here so
# it has the tests' flags, optimization level and future backend.
add_library(kythira_test_raft_instantiations STATIC
    support/instantiate_sim_kv.cpp
    support/instantiate_sim_kv_discovery.cpp
    support/instantiate_sim_kv_learner.cpp
    support/instantiate_sim_kv_catch_up.cpp
    support/instantiate_fabric_kv.cpp
)
target_link_libraries(kythira_test_raft_instantiations PUBLIC
    network_simulator
    boost_json
)
if(TARGET Folly::folly)
    target_link_libraries(kythira_test_raft_instantiations PUBLIC Folly::folly)
endif()
target_compile_features(kythira_test_raft_instantiations PUBLIC cxx_std_23)

# Election safety property test
add_executable(raft_election_safety_property_test raft_election_safety_property_test.cpp)
target_link_libraries(raft_election_safety_property_test PRIVATE
    kythira_test_raft_instantiations
    network_simulator
    Boost::unit_test_framework
    boost_json
)
if(TARGET Folly::folly)
    target_link_libraries(raft_election_safety_property_test PRIVATE Folly::folly)
endif()
target_compile_features(raft_election_safety_property_test PRIVATE cxx_std_23)
add_test(NAME raft_election_safety_property_test COMMAND raft_election_safety_property_test)

# Higher term follower transition property test
add_executable(raft_higher_term_follower_property_test raft_higher_term_follower_property_test.cpp)
target_link_libraries(raft_higher_term_follower_property_test PRIVATE
    kythira_test_raft_instantiations
    network_simulator
    Boost::unit_test_framework
    boost_json
)
if(TARGET Folly::folly)
    target_link_libraries(raft_higher_term_follower_property_test PRIVATE Folly::folly)
endif()
target_compile_features(raft_higher_term_follower_property_test PRIVATE cxx_std_23)
add_test(NAME raft_higher_term_follower_property_test COMMAND raft_higher_term_follower_property_test)

# Log matching property test
add_executable(raft_log_matching_property_test raft_log_matching_property_test.cpp)
target_link_libraries(raft_log_matching_property_test PRIVATE
    network_simulator
    Boost::unit_test_framework
    boost_json
)
if(TARGET Folly::folly)
    target_link_libraries(raft_log_matching_property_test PRIVATE Folly::folly)
endif()
target_compile_features(raft_log_matching_property_test PRIVATE cxx_std_23)
add_test(NAME raft_log_matching_property_test COMMAND raft_log_matching_property_test)

# Log convergence property test
add_executable(raft_log_convergence_property_test raft_log_convergence_property_test.cpp)
target_link_libraries(raft_log_convergence_property_test PRIVATE
    network_simulator
    Boost::unit_test_framework
    boost_json
)
if(TARGET Folly::folly)
    target_link_libraries(raft_log_convergence_property_test PRIVATE Folly::folly)
endif()
target_compile_features(raft_log_convergence_property_test PRIVATE cxx_std_23)
add_test(NAME raft_log_convergence_property_test COMMAND raft_log_convergence_property_test)

# Heartbeat test
add_executable(raft_heartbeat_test raft_heartbeat_test.cpp)
target_link_libraries(raft_heartbeat_test PRIVATE
    kythira_test_raft_instantiations
    network_simulator
    Boost::unit_test_framework
    boost_json
)
if(TARGET Folly::folly)
    target_link_libraries(raft_heartbeat_test PRIVATE Folly::folly)
endif()
target_compile_features(raft_heartbeat_test PRIVATE cxx_std_23)
add_test(NAME raft_heartbeat_test COMMAND raft_heartbeat_test)

# Direct node unit tests (exercises raft.hpp code paths)
add_executable(raft_node_unit_test raft_node_unit_test.cpp)
target_link_libraries(raft_node_unit_test PRIVATE
    kythira_test_raft_instantiations
    network_simulator
    Boost::unit_test_framework
    boost_json
)
if(TARGET Folly::folly)
    target_link_libraries(raft_node_unit_test PRIVATE Folly::folly)
endif()
target_compile_features(raft_node_unit_test PRIVATE cxx_std_23)
add_test(NAME raft_node_unit_test COMMAND raft_node_unit_test)
set_tests_properties(raft_node_unit_test PROPERTIES
    TIMEOUT 120
    LABELS "unit;raft"
)

# Quorum management unit tests (Req 10)
add_executable(quorum_management_test quorum_management_test.cpp)
target_link_libraries(quorum_management_test PRIVATE
    network_simulator
    Boost::unit_test_framework
)
if(TARGET Folly::folly)
    target_link_libraries(quorum_management_test PRIVATE Folly::folly)
    if(EXISTS "${_VCPKG_INSTALLED_DIR}/${KYTHIRA_VCPKG_TRIPLET}/lib/libboost_context.a")
        target_link_libraries(quorum_management_test PRIVATE
            "${_VCPKG_INSTALLED_DIR}/${KYTHIRA_VCPKG_TRIPLET}/lib/libboost_context.a")
    elseif(TARGET Boost::context)
        target_link_libraries(quorum_management_test PRIVATE Boost::context)
    endif()
endif()
target_compile_features(quorum_management_test PRIVATE cxx_std_23)
add_test(NAME quorum_management_test COMMAND quorum_management_test)
set_tests_properties(quorum_management_test PROPERTIES
    TIMEOUT 60
    LABELS "unit;raft;quorum"
)

# Quorum leader integration tests (Req 16)
add_executable(quorum_leader_integration_test quorum_leader_integration_test.cpp)
target_link_libraries(quorum_leader_integration_test PRIVATE
    network_simulator
    Boost::unit_test_framework
    boost_json
)
if(TARGET Folly::folly)
    target_link_libraries(quorum_leader_integration_test PRIVATE Folly::folly)
endif()
target_compile_features(quorum_leader_integration_test PRIVATE cxx_std_23)
add_test(NAME quorum_leader_integration_test COMMAND quorum_leader_integration_test)
set_tests_properties(quorum_leader_integration_test PROPERTIES
    TIMEOUT 60
    LABELS "unit;raft;quorum"
)

# docker_quorum_manager unit tests (Req 18 — embedded mock Docker API server)
# Guarded on httplib_FOUND (docker_quorum_manager.hpp uses httplib::Client
# directly): the minimal in-container CMake configure used by
# docker/chaos_node/Dockerfile (no vcpkg, chaos_node target only) doesn't
# have httplib available, and this target was previously unconditional here
# even though every other httplib::httplib-using target in this file guards
# on it (e.g. `if(TARGET httplib::httplib)` a few lines up, or the
# `if(TARGET ca_service)` block a few hundred lines down).
if(httplib_FOUND)
add_executable(docker_quorum_manager_test docker_quorum_manager_test.cpp)
target_link_libraries(docker_quorum_manager_test PRIVATE
    network_simulator
    Boost::unit_test_framework
    httplib::httplib
    boost_json
)
if(TARGET Folly::folly)
    target_link_libraries(docker_quorum_manager_test PRIVATE Folly::folly)
    if(EXISTS "${_VCPKG_INSTALLED_DIR}/${KYTHIRA_VCPKG_TRIPLET}/lib/libboost_context.a")
        target_link_libraries(docker_quorum_manager_test PRIVATE
            "${_VCPKG_INSTALLED_DIR}/${KYTHIRA_VCPKG_TRIPLET}/lib/libboost_context.a")
    elseif(TARGET Boost::context)
        target_link_libraries(docker_quorum_manager_test PRIVATE Boost::context)
    endif()
endif()
target_compile_features(docker_quorum_manager_test PRIVATE cxx_std_23)
add_test(NAME docker_quorum_manager_test COMMAND docker_quorum_manager_test)
set_tests_properties(docker_quorum_manager_test PROPERTIES
    TIMEOUT 60
    LABELS "unit;raft;quorum"
)

# Req 18 AC 21 — the same manager against a real Docker or rootless Podman
# daemon. The binary skips itself unless KYTHIRA_DOCKER_INTEGRATION_TESTS=1,
# and the "docker" label keeps it out of ci.yml's ctest runs, which have no
# daemon.
add_executable(docker_quorum_manager_integration_test docker_quorum_manager_integration_test.cpp)
target_link_libraries(docker_quorum_manager_integration_test PRIVATE
    network_simulator
    Boost::unit_test_framework
    httplib::httplib
    boost_json
)
if(TARGET Folly::folly)
    target_link_libraries(docker_quorum_manager_integration_test PRIVATE Folly::folly)
    if(EXISTS "${_VCPKG_INSTALLED_DIR}/${KYTHIRA_VCPKG_TRIPLET}/lib/libboost_context.a")
        target_link_libraries(docker_quorum_manager_integration_test PRIVATE
            "${_VCPKG_INSTALLED_DIR}/${KYTHIRA_VCPKG_TRIPLET}/lib/libboost_context.a")
    elseif(TARGET Boost::context)
        target_link_libraries(docker_quorum_manager_integration_test PRIVATE Boost::context)
    endif()
endif()
target_compile_features(docker_quorum_manager_integration_test PRIVATE cxx_std_23)
add_test(NAME docker_quorum_manager_integration_test
         COMMAND docker_quorum_manager_integration_test)
set_tests_properties(docker_quorum_manager_integration_test PROPERTIES
    TIMEOUT 300
    LABELS "integration;docker;quorum"
)
endif()

# Bootstrap property tests
add_executable(bootstrap_property_test bootstrap_property_test.cpp)
target_link_libraries(bootstrap_property_test PRIVATE
    kythira_test_raft_instantiations
    network_simulator
    Boost::unit_test_framework
    boost_json
)
if(TARGET Folly::folly)
    target_link_libraries(bootstrap_property_test PRIVATE Folly::folly)
endif()
if(EXISTS "${_VCPKG_INSTALLED_DIR}/${KYTHIRA_VCPKG_TRIPLET}/lib/libboost_context.a")
    target_link_libraries(bootstrap_property_test PRIVATE "${_VCPKG_INSTALLED_DIR}/${KYTHIRA_VCPKG_TRIPLET}/lib/libboost_context.a")
elseif(TARGET Boost::context)
    target_link_libraries(bootstrap_property_test PRIVATE Boost::context)
endif()
target_compile_features(bootstrap_property_test PRIVATE cxx_std_23)
add_test(NAME bootstrap_property_test COMMAND bootstrap_property_test)
set_tests_properties(bootstrap_property_test PROPERTIES
    TIMEOUT 120
    LABELS "property;raft;bootstrap"
)

# Bootstrap unit tests
add_executable(bootstrap_unit_test bootstrap_unit_test.cpp)
target_link_libraries(bootstrap_unit_test PRIVATE
    kythira_test_raft_instantiations
    network_simulator
    Boost::unit_test_framework
    boost_json
)
if(TARGET Folly::folly)
    target_link_libraries(bootstrap_unit_test PRIVATE Folly::folly)
endif()
if(EXISTS "${_VCPKG_INSTALLED_DIR}/${KYTHIRA_VCPKG_TRIPLET}/lib/libboost_context.a")
    target_link_libraries(bootstrap_unit_test PRIVATE "${_VCPKG_INSTALLED_DIR}/${KYTHIRA_VCPKG_TRIPLET}/lib/libboost_context.a")
elseif(TARGET Boost::context)
    target_link_libraries(bootstrap_unit_test PRIVATE Boost::context)
endif()
target_compile_features(bootstrap_unit_test PRIVATE cxx_std_23)
add_test(NAME bootstrap_unit_test COMMAND bootstrap_unit_test)
set_tests_properties(bootstrap_unit_test PROPERTIES
    TIMEOUT 60
    LABELS "unit;raft;bootstrap"
)

# Leader append-only property test
add_executable(raft_leader_append_only_property_test raft_leader_append_only_property_test.cpp)
target_link_libraries(raft_leader_append_only_property_test PRIVATE
    kythira_test_raft_instantiations
    network_simulator
    Boost::unit_test_framework
    boost_json
)
if(TARGET Folly::folly)
    target_link_libraries(raft_leader_append_only_property_test PRIVATE Folly::folly)
endif()
target_compile_features(raft_leader_append_only_property_test PRIVATE cxx_std_23)
add_test(NAME raft_leader_append_only_property_test COMMAND raft_leader_append_only_property_test)

# Commit implies replication property test
add_executable(raft_commit_implies_replication_property_test raft_commit_implies_replication_property_test.cpp)
target_link_libraries(raft_commit_implies_replication_property_test PRIVATE
    kythira_test_raft_instantiations
    network_simulator
    Boost::unit_test_framework
    boost_json
)
if(TARGET Folly::folly)
    target_link_libraries(raft_commit_implies_replication_property_test PRIVATE Folly::folly)
endif()
target_compile_features(raft_commit_implies_replication_property_test PRIVATE cxx_std_23)
add_test(NAME raft_commit_implies_replication_property_test COMMAND raft_commit_implies_replication_property_test)

# State machine safety property test
add_executable(raft_state_machine_safety_property_test raft_state_machine_safety_property_test.cpp)
target_link_libraries(raft_state_machine_safety_property_test PRIVATE
    kythira_test_raft_instantiations
    network_simulator
    Boost::unit_test_framework
    boost_json
)
if(TARGET Folly::folly)
    target_link_libraries(raft_state_machine_safety_property_test PRIVATE Folly::folly)
endif()
target_compile_features(raft_state_machine_safety_property_test PRIVATE cxx_std_23)
add_test(NAME raft_state_machine_safety_property_test COMMAND raft_state_machine_safety_property_test)

# Leader completeness property test
add_executable(raft_leader_completeness_property_test raft_leader_completeness_property_test.cpp)
target_link_libraries(raft_leader_completeness_property_test PRIVATE
    kythira_test_raft_instantiations
    network_simulator
    Boost::unit_test_framework
    boost_json
)
if(TARGET Folly::folly)
    target_link_libraries(raft_leader_completeness_property_test PRIVATE Folly::folly)
endif()
target_compile_features(raft_leader_completeness_property_test PRIVATE cxx_std_23)
add_test(NAME raft_leader_completeness_property_test COMMAND raft_leader_completeness_property_test)

# Linearizable operations property test
add_executable(raft_linearizable_operations_property_test raft_linearizable_operations_property_test.cpp)
target_link_libraries(raft_linearizable_operations_property_test PRIVATE
    kythira_test_raft_instantiations
    network_simulator
    Boost::unit_test_framework
    boost_json
)
if(TARGET Folly::folly)
    target_link_libraries(raft_linearizable_operations_property_test PRIVATE Folly::folly)
endif()
target_compile_features(raft_linearizable_operations_property_test PRIVATE cxx_std_23)
add_test(NAME raft_linearizable_operations_property_test COMMAND raft_linearizable_operations_property_test)

# Duplicate detection property test
add_executable(raft_duplicate_detection_property_test raft_duplicate_detection_property_test.cpp)
target_link_libraries(raft_duplicate_detection_property_test PRIVATE
    kythira_test_raft_instantiations
    network_simulator
    Boost::unit_test_framework
    boost_json
)
if(TARGET Folly::folly)
    target_link_libraries(raft_duplicate_detection_property_test PRIVATE Folly::folly)
endif()
target_compile_features(raft_duplicate_detection_property_test PRIVATE cxx_std_23)
add_test(NAME raft_duplicate_detection_property_test COMMAND raft_duplicate_detection_property_test)

# Snapshot preserves state property test
add_executable(raft_snapshot_preserves_state_property_test raft_snapshot_preserves_state_property_test.cpp)
target_link_libraries(raft_snapshot_preserves_state_property_test PRIVATE
    kythira_test_raft_instantiations
    network_simulator
    Boost::unit_test_framework
    boost_json
)
if(TARGET Folly::folly)
    target_link_libraries(raft_snapshot_preserves_state_property_test PRIVATE Folly::folly)
endif()
target_compile_features(raft_snapshot_preserves_state_property_test PRIVATE cxx_std_23)
add_test(NAME raft_snapshot_preserves_state_property_test COMMAND raft_snapshot_preserves_state_property_test)

# Joint consensus majority property test
add_executable(raft_joint_consensus_majority_property_test raft_joint_consensus_majority_property_test.cpp)
target_link_libraries(raft_joint_consensus_majority_property_test PRIVATE
    kythira_test_raft_instantiations
    network_simulator
    Boost::unit_test_framework
    boost_json
)
if(TARGET Folly::folly)
    target_link_libraries(raft_joint_consensus_majority_property_test PRIVATE Folly::folly)
endif()
target_compile_features(raft_joint_consensus_majority_property_test PRIVATE cxx_std_23)
add_test(NAME raft_joint_consensus_majority_property_test COMMAND raft_joint_consensus_majority_property_test)

# State transition logging property test
add_executable(raft_state_transition_logging_property_test raft_state_transition_logging_property_test.cpp)
target_link_libraries(raft_state_transition_logging_property_test PRIVATE
    kythira_test_raft_instantiations
    network_simulator
    Boost::unit_test_framework
    boost_json
)
if(TARGET Folly::folly)
    target_link_libraries(raft_state_transition_logging_property_test PRIVATE Folly::folly)
endif()
target_compile_features(raft_state_transition_logging_property_test PRIVATE cxx_std_23)
add_test(NAME raft_state_transition_logging_property_test COMMAND raft_state_transition_logging_property_test)

# Integration tests
# Async command submission integration test
add_executable(raft_async_command_submission_integration_test raft_async_command_submission_integration_test.cpp)
target_link_libraries(raft_async_command_submission_integration_test PRIVATE
    network_simulator
    Boost::unit_test_framework
    boost_json
)
if(TARGET Folly::folly)
    target_link_libraries(raft_async_command_submission_integration_test PRIVATE Folly::folly)
endif()
target_compile_features(raft_async_command_submission_integration_test PRIVATE cxx_std_23)
add_test(NAME raft_async_command_submission_integration_test COMMAND raft_async_command_submission_integration_test)
set_tests_properties(raft_async_command_submission_integration_test PROPERTIES
    TIMEOUT 300
    LABELS "integration;raft;async;command_submission"
)

# Application failure recovery integration test
add_executable(raft_application_failure_recovery_integration_test raft_application_failure_recovery_integration_test.cpp)
target_link_libraries(raft_application_failure_recovery_integration_test PRIVATE
    network_simulator
    Boost::unit_test_framework
    boost_json
)
if(TARGET Folly::folly)
    target_link_libraries(raft_application_failure_recovery_integration_test PRIVATE Folly::folly)
endif()
target_compile_features(raft_application_failure_recovery_integration_test PRIVATE cxx_std_23)
add_test(NAME raft_application_failure_recovery_integration_test COMMAND raft_application_failure_recovery_integration_test)
set_tests_properties(raft_application_failure_recovery_integration_test PROPERTIES
    TIMEOUT 300
    LABELS "integration;raft;application;failure_recovery"
)

# Timeout classification integration test
add_executable(raft_timeout_classification_integration_test raft_timeout_classification_integration_test.cpp)
target_link_libraries(raft_timeout_classification_integration_test PRIVATE
    network_simulator
    Boost::unit_test_framework
    boost_json
)
if(TARGET Folly::folly)
    target_link_libraries(raft_timeout_classification_integration_test PRIVATE Folly::folly)
endif()
target_compile_features(raft_timeout_classification_integration_test PRIVATE cxx_std_23)
add_test(NAME raft_timeout_classification_integration_test COMMAND raft_timeout_classification_integration_test)
set_tests_properties(raft_timeout_classification_integration_test PROPERTIES
    TIMEOUT 300
    LABELS "integration;raft;timeout;classification"
)

# Retry logic with exponential backoff integration test
add_executable(raft_retry_logic_exponential_backoff_integration_test raft_retry_logic_exponential_backoff_integration_test.cpp)
target_link_libraries(raft_retry_logic_exponential_backoff_integration_test PRIVATE
    network_simulator
    Boost::unit_test_framework
    boost_json
)
if(TARGET Folly::folly)
    target_link_libraries(raft_retry_logic_exponential_backoff_integration_test PRIVATE Folly::folly)
endif()
target_compile_features(raft_retry_logic_exponential_backoff_integration_test PRIVATE cxx_std_23)
add_test(NAME raft_retry_logic_exponential_backoff_integration_test COMMAND raft_retry_logic_exponential_backoff_integration_test)
set_tests_properties(raft_retry_logic_exponential_backoff_integration_test PROPERTIES
    TIMEOUT 300
    LABELS "integration;raft;retry;exponential_backoff"
)

# CoAP integration test
# CONFIG_COAP_TRANSPORT=n means no CoAP target exists, so these are gated on the
# feature symbol rather than on Folly. They were gated on `TARGET Folly::folly`
# alone until August 10, 2026, which is why setting that symbol n produced a
# byte-identical build. The Folly conditions inside are a separate requirement,
# kept only on the tests whose source needs Folly.
if(KYTHIRA_BUILD_COAP_TRANSPORT)
    add_executable(coap_integration_test coap_integration_test.cpp)
    target_link_libraries(coap_integration_test PRIVATE
        network_simulator
        Boost::unit_test_framework
        boost_json
    )
    if(TARGET Folly::folly)
        target_link_libraries(coap_integration_test PRIVATE Folly::folly)
    endif()

    # libcoap arrives through network_simulator's INTERFACE when the root
    # CMakeLists.txt found it under CONFIG_COAP_BACKEND_LIBCOAP. No second
    # pkg_check_modules(LIBCOAP) here: one used to run whenever the transport
    # was on, so it linked libcoap into a build that had turned the libcoap
    # backend off, and refilled the global LIBCOAP_FOUND cache entry the root
    # gate had just cleared.

    # Link OpenSSL for DTLS support
    if(TARGET OpenSSL::SSL)
        target_link_libraries(coap_integration_test PRIVATE OpenSSL::SSL OpenSSL::Crypto)
    endif()

    target_compile_features(coap_integration_test PRIVATE cxx_std_23)
    add_test(NAME coap_integration_test COMMAND coap_integration_test)

    # CoAP concurrent processing property test needs Boost.JSON
    add_executable(coap_concurrent_processing_property_test coap_concurrent_processing_property_test.cpp)
    target_link_libraries(coap_concurrent_processing_property_test PRIVATE
        network_simulator
        Boost::unit_test_framework
        boost_json
    )
    if(TARGET Folly::folly)
        target_link_libraries(coap_concurrent_processing_property_test PRIVATE Folly::folly)
    endif()
    target_compile_features(coap_concurrent_processing_property_test PRIVATE cxx_std_23)
    add_test(NAME coap_concurrent_processing_property_test COMMAND coap_concurrent_processing_property_test)
    # CoAP connection reuse property test needs Boost.JSON
    add_executable(coap_connection_reuse_property_test coap_connection_reuse_property_test.cpp)
    target_link_libraries(coap_connection_reuse_property_test PRIVATE
        network_simulator
        Boost::unit_test_framework
        boost_json
    )
    if(TARGET Folly::folly)
        target_link_libraries(coap_connection_reuse_property_test PRIVATE Folly::folly)
    endif()
    target_compile_features(coap_connection_reuse_property_test PRIVATE cxx_std_23)
    add_test(NAME coap_connection_reuse_property_test COMMAND coap_connection_reuse_property_test)
    # CoAP multicast delivery property test needs Boost.JSON
    add_executable(coap_multicast_delivery_property_test coap_multicast_delivery_property_test.cpp)
    target_link_libraries(coap_multicast_delivery_property_test PRIVATE
        network_simulator
        Boost::unit_test_framework
        boost_json
    )
    if(TARGET Folly::folly)
        target_link_libraries(coap_multicast_delivery_property_test PRIVATE Folly::folly)
    endif()
    target_compile_features(coap_multicast_delivery_property_test PRIVATE cxx_std_23)
    add_test(NAME coap_multicast_delivery_property_test COMMAND coap_multicast_delivery_property_test)
    # CoAP real block transfer property test needs Boost.JSON
    add_executable(coap_real_block_transfer_property_test coap_real_block_transfer_property_test.cpp)
    target_link_libraries(coap_real_block_transfer_property_test PRIVATE
        network_simulator
        Boost::unit_test_framework
        boost_json
    )
    if(TARGET Folly::folly)
        target_link_libraries(coap_real_block_transfer_property_test PRIVATE Folly::folly)
    endif()
    target_compile_features(coap_real_block_transfer_property_test PRIVATE cxx_std_23)
    add_test(NAME coap_real_block_transfer_property_test COMMAND coap_real_block_transfer_property_test)
    set_tests_properties(coap_real_block_transfer_property_test PROPERTIES
        TIMEOUT 180
        LABELS "property;coap;block_transfer"
    )

    # CoAP enhanced block transfer test
    add_executable(coap_enhanced_block_transfer_test coap_enhanced_block_transfer_test.cpp)
    target_link_libraries(coap_enhanced_block_transfer_test PRIVATE
        network_simulator
        Boost::unit_test_framework
    )
    target_compile_features(coap_enhanced_block_transfer_test PRIVATE cxx_std_23)
    add_test(NAME coap_enhanced_block_transfer_test COMMAND coap_enhanced_block_transfer_test)
    set_tests_properties(coap_enhanced_block_transfer_test PROPERTIES
        TIMEOUT 120
        LABELS "unit;coap;block_transfer;enhanced"
    )

    # HTTP SSL Configuration Property Tests
endif()  # KYTHIRA_BUILD_COAP_TRANSPORT
if(KYTHIRA_HTTP_TLS)
    add_executable(http_ssl_configuration_property_test http_ssl_configuration_property_test.cpp)
    target_link_libraries(http_ssl_configuration_property_test PRIVATE
        network_simulator
        Boost::unit_test_framework
    )
    if(TARGET Folly::folly)
        target_link_libraries(http_ssl_configuration_property_test PRIVATE Folly::folly)
    endif()
    if(TARGET httplib::httplib)
        target_link_libraries(http_ssl_configuration_property_test PRIVATE httplib::httplib)
    endif()
    if(TARGET OpenSSL::SSL)
        target_link_libraries(http_ssl_configuration_property_test PRIVATE OpenSSL::SSL OpenSSL::Crypto)
    endif()
    if(TARGET certificate_authority)
        target_link_libraries(http_ssl_configuration_property_test PRIVATE certificate_authority)
    endif()
    if(TARGET boost_json)
        target_link_libraries(http_ssl_configuration_property_test PRIVATE boost_json)
    endif()
    target_compile_features(http_ssl_configuration_property_test PRIVATE cxx_std_23)
    add_test(NAME http_ssl_configuration_property_test COMMAND http_ssl_configuration_property_test)
    set_tests_properties(http_ssl_configuration_property_test PROPERTIES
        TIMEOUT 60
        LABELS "property;ssl;http;transport"
    )
else()
    message(STATUS "http_ssl_configuration_property_test: skipped (requires CONFIG_HTTP_TRANSPORT_TLS)")
endif()
# HTTP SSL Certificate Loading Unit Tests
add_executable(http_ssl_certificate_loading_unit_test http_ssl_certificate_loading_unit_test.cpp)
target_link_libraries(http_ssl_certificate_loading_unit_test PRIVATE
    network_simulator
    Boost::unit_test_framework
)
if(TARGET Folly::folly)
    target_link_libraries(http_ssl_certificate_loading_unit_test PRIVATE Folly::folly)
endif()
if(TARGET httplib::httplib)
    target_link_libraries(http_ssl_certificate_loading_unit_test PRIVATE httplib::httplib)
endif()
if(TARGET OpenSSL::SSL)
    target_link_libraries(http_ssl_certificate_loading_unit_test PRIVATE OpenSSL::SSL OpenSSL::Crypto)
endif()
if(TARGET certificate_authority)
    target_link_libraries(http_ssl_certificate_loading_unit_test PRIVATE certificate_authority)
endif()
target_compile_features(http_ssl_certificate_loading_unit_test PRIVATE cxx_std_23)
add_test(NAME http_ssl_certificate_loading_unit_test COMMAND http_ssl_certificate_loading_unit_test)
set_tests_properties(http_ssl_certificate_loading_unit_test PROPERTIES
    TIMEOUT 30
    LABELS "unit;ssl;certificate;http;transport"
)

# OCI Request Signing Version 1 unit tests
#
# Guarded only on OpenSSL, deliberately: oci_signing.hpp adds no dependency
# beyond it -- the whole point of hand-rolling the signing scheme rather than
# taking an OCI SDK -- so there is nothing else that could be missing. No Folly
# guard either, since signing is a pure function with no futures in it.
if(TARGET OpenSSL::SSL AND KYTHIRA_OCI_SHARED)
    add_executable(oci_signing_unit_test oci_signing_unit_test.cpp)
    target_link_libraries(oci_signing_unit_test PRIVATE
        Boost::unit_test_framework
        OpenSSL::SSL
        OpenSSL::Crypto
    )
    target_include_directories(oci_signing_unit_test PRIVATE ${CMAKE_SOURCE_DIR}/include)
    target_compile_features(oci_signing_unit_test PRIVATE cxx_std_23)
    add_test(NAME oci_signing_unit_test COMMAND oci_signing_unit_test)
    set_tests_properties(oci_signing_unit_test PROPERTIES
        TIMEOUT 60
        LABELS "unit;oci;cloud"
    )
elseif(NOT KYTHIRA_OCI_SHARED)
    message(STATUS "oci_signing_unit_test: skipped (OCI support disabled by Kconfig)")
else()
    message(STATUS "oci_signing_unit_test: skipped (requires OpenSSL)")
endif()

# Alibaba OpenAPI V3 signing unit tests
#
# Guarded only on OpenSSL, for the same reason as the OCI signing test above:
# alibaba_signing.hpp adds no dependency beyond it, and signing is a pure
# function with no futures in it.
if(TARGET OpenSSL::SSL AND KYTHIRA_ALIBABA_SHARED)
    add_executable(alibaba_signing_unit_test alibaba_signing_unit_test.cpp)
    target_link_libraries(alibaba_signing_unit_test PRIVATE
        Boost::unit_test_framework
        OpenSSL::SSL
        OpenSSL::Crypto
    )
    target_include_directories(alibaba_signing_unit_test PRIVATE ${CMAKE_SOURCE_DIR}/include)
    target_compile_features(alibaba_signing_unit_test PRIVATE cxx_std_23)
    add_test(NAME alibaba_signing_unit_test COMMAND alibaba_signing_unit_test)
    set_tests_properties(alibaba_signing_unit_test PROPERTIES
        TIMEOUT 60
        LABELS "unit;alibaba;cloud"
    )
elseif(NOT KYTHIRA_ALIBABA_SHARED)
    message(STATUS "alibaba_signing_unit_test: skipped (Alibaba support disabled by Kconfig)")
else()
    message(STATUS "alibaba_signing_unit_test: skipped (requires OpenSSL)")
endif()

# Alibaba HTTP/OSS client unit tests
#
# These need httplib (the transport, and the local mock server the tests
# point endpoint_override at) and boost::json for the control-plane client's
# response parsing, so they carry a wider guard than the pure-signing test.
if(KYTHIRA_ALIBABA_SHARED AND TARGET OpenSSL::SSL AND TARGET httplib::httplib)
    function(kythira_add_alibaba_client_test target_name)
        add_executable(${target_name} ${target_name}.cpp)
        target_link_libraries(${target_name} PRIVATE
            Boost::unit_test_framework
            httplib::httplib
            OpenSSL::SSL
            OpenSSL::Crypto
        )
        if(EXISTS "${_VCPKG_INSTALLED_DIR}/${KYTHIRA_VCPKG_TRIPLET}/lib/libboost_json.a")
            target_link_libraries(${target_name} PRIVATE
                "${_VCPKG_INSTALLED_DIR}/${KYTHIRA_VCPKG_TRIPLET}/lib/libboost_json.a")
        elseif(TARGET Boost::json)
            target_link_libraries(${target_name} PRIVATE Boost::json)
        endif()
        target_include_directories(${target_name} PRIVATE ${CMAKE_SOURCE_DIR}/include)
        target_compile_features(${target_name} PRIVATE cxx_std_23)
    endfunction()

    kythira_add_alibaba_client_test(alibaba_http_client_unit_test)
    add_test(NAME alibaba_http_client_unit_test COMMAND alibaba_http_client_unit_test)
    set_tests_properties(alibaba_http_client_unit_test PROPERTIES
        TIMEOUT 120
        LABELS "unit;alibaba;cloud"
    )

    kythira_add_alibaba_client_test(alibaba_oss_client_unit_test)
    add_test(NAME alibaba_oss_client_unit_test COMMAND alibaba_oss_client_unit_test)
    set_tests_properties(alibaba_oss_client_unit_test PROPERTIES
        TIMEOUT 120
        LABELS "unit;alibaba;cloud"
    )
elseif(NOT KYTHIRA_ALIBABA_SHARED)
    message(STATUS "alibaba client tests: skipped (Alibaba support disabled by Kconfig)")
else()
    message(STATUS "alibaba client tests: skipped (requires OpenSSL and httplib)")
endif()

# Alibaba component tests (quorum manager, OSS persistence engine).
#
# Wider guard than the client tests above: these use future_default, so they
# need a future backend, which arrives via network_simulator the same way the
# OCI provider tests get it. Any backend will do: the quorum-manager suites
# only call folly::Init under Folly's.
if(KYTHIRA_ALIBABA_SHARED AND TARGET OpenSSL::SSL AND TARGET httplib::httplib
   AND KYTHIRA_FUTURE_BACKEND_AVAILABLE)
    function(kythira_add_alibaba_component_test target_name)
        add_executable(${target_name} ${target_name}.cpp)
        target_link_libraries(${target_name} PRIVATE
            network_simulator
            Boost::unit_test_framework
            httplib::httplib
            OpenSSL::SSL
            OpenSSL::Crypto
        )
        if(EXISTS "${_VCPKG_INSTALLED_DIR}/${KYTHIRA_VCPKG_TRIPLET}/lib/libboost_json.a")
            target_link_libraries(${target_name} PRIVATE
                "${_VCPKG_INSTALLED_DIR}/${KYTHIRA_VCPKG_TRIPLET}/lib/libboost_json.a")
        elseif(TARGET Boost::json)
            target_link_libraries(${target_name} PRIVATE Boost::json)
        endif()
        if(FIU_FOUND)
            target_compile_definitions(${target_name} PRIVATE FIU_ENABLE)
            target_link_libraries(${target_name} PRIVATE ${FIU_LDFLAGS})
            target_include_directories(${target_name} PRIVATE ${FIU_INCLUDE_DIRS})
        endif()
        target_include_directories(${target_name} PRIVATE
            ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/tests)
        target_compile_features(${target_name} PRIVATE cxx_std_23)
    endfunction()

    if(_KYTHIRA_GATE_ALIBABA_QUORUM_MANAGER)
        kythira_add_alibaba_component_test(alibaba_quorum_manager_unit_test)
        add_test(NAME alibaba_quorum_manager_unit_test COMMAND alibaba_quorum_manager_unit_test)
        set_tests_properties(alibaba_quorum_manager_unit_test PROPERTIES
            TIMEOUT 120
            LABELS "unit;alibaba;quorum_manager;cloud"
        )
    endif()

    if(_KYTHIRA_GATE_ALIBABA_OSS_PERSISTENCE)
        kythira_add_alibaba_component_test(alibaba_oss_persistence_unit_test)
        add_test(NAME alibaba_oss_persistence_unit_test COMMAND alibaba_oss_persistence_unit_test)
        set_tests_properties(alibaba_oss_persistence_unit_test PROPERTIES
            TIMEOUT 120
            LABELS "unit;alibaba;persistence;cloud"
        )
    endif()

    if(_KYTHIRA_GATE_ALIBABA_QUORUM_MANAGER)
        kythira_add_alibaba_component_test(alibaba_quorum_manager_mock_test)
        add_test(NAME alibaba_quorum_manager_mock_test COMMAND alibaba_quorum_manager_mock_test)
        set_tests_properties(alibaba_quorum_manager_mock_test PROPERTIES
            TIMEOUT 300
            LABELS "integration;alibaba;mock;quorum_manager;cloud"
        )
    endif()
    if(_KYTHIRA_GATE_ALIBABA_OSS_PERSISTENCE)
        kythira_add_alibaba_component_test(alibaba_oss_persistence_mock_test)
        add_test(NAME alibaba_oss_persistence_mock_test COMMAND alibaba_oss_persistence_mock_test)
        set_tests_properties(alibaba_oss_persistence_mock_test PROPERTIES
            TIMEOUT 300
            LABELS "integration;alibaba;mock;persistence;cloud"
        )
    endif()

    # Real-Alibaba suites: built so they cannot rot, deliberately NEVER
    # registered with add_test (spec Requirement 16.8). They need real
    # credentials and spend real money, so they are run BY NAME by the
    # real-cloud-tests workflow — the same contract oci_*_real_test follows.
    # A `ctest -N` listing that included them would eventually run them.
    if(_KYTHIRA_GATE_ALIBABA_QUORUM_MANAGER)
        kythira_add_alibaba_component_test(alibaba_quorum_manager_real_test)
        target_compile_definitions(alibaba_quorum_manager_real_test PRIVATE
            KYTHIRA_ALIBABA_REAL_TESTS)
    endif()
    if(_KYTHIRA_GATE_ALIBABA_OSS_PERSISTENCE)
        kythira_add_alibaba_component_test(alibaba_oss_persistence_real_test)
        target_compile_definitions(alibaba_oss_persistence_real_test PRIVATE
            KYTHIRA_ALIBABA_REAL_TESTS)
    endif()
elseif(NOT KYTHIRA_ALIBABA_SHARED)
    message(STATUS "alibaba component tests: skipped (Alibaba support disabled by Kconfig)")
elseif(NOT KYTHIRA_FUTURE_BACKEND_AVAILABLE)
    message(STATUS "alibaba component tests: skipped (requires a future backend)")
endif()


# OCI signed-JSON HTTP client tests
#
# Additionally needs httplib -- on both sides: the client wraps it, and the
# tests stand up a real local server rather than stubbing the HTTP layer the
# class mostly consists of.
if(TARGET OpenSSL::SSL AND TARGET httplib::httplib AND KYTHIRA_OCI_SHARED)
    add_executable(oci_http_client_unit_test oci_http_client_unit_test.cpp)
    target_link_libraries(oci_http_client_unit_test PRIVATE
        Boost::unit_test_framework
        httplib::httplib
        OpenSSL::SSL
        OpenSSL::Crypto
    )
    # Boost.JSON is a compiled library here, not header-only: the vcpkg static
    # archive is preferred when present, matching what every other JSON-using
    # test in this file does rather than inventing a second convention.
    if(EXISTS "${_VCPKG_INSTALLED_DIR}/${KYTHIRA_VCPKG_TRIPLET}/lib/libboost_json.a")
        target_link_libraries(oci_http_client_unit_test PRIVATE
            "${_VCPKG_INSTALLED_DIR}/${KYTHIRA_VCPKG_TRIPLET}/lib/libboost_json.a")
    elseif(TARGET Boost::json)
        target_link_libraries(oci_http_client_unit_test PRIVATE Boost::json)
    endif()
    target_include_directories(oci_http_client_unit_test PRIVATE ${CMAKE_SOURCE_DIR}/include)
    target_compile_features(oci_http_client_unit_test PRIVATE cxx_std_23)
    add_test(NAME oci_http_client_unit_test COMMAND oci_http_client_unit_test)
    set_tests_properties(oci_http_client_unit_test PROPERTIES
        TIMEOUT 120
        LABELS "unit;oci;cloud;http"
    )
elseif(NOT KYTHIRA_OCI_SHARED)
    message(STATUS "oci_http_client_unit_test: skipped (OCI support disabled by Kconfig)")
else()
    message(STATUS "oci_http_client_unit_test: skipped (requires OpenSSL and httplib)")
endif()

# OCI real-cloud launch ladder, offline (oci-cloud-provider Req 13.12-13.15)
#
# The walk/ordering/cost-line logic the real suite uses, driven by a scripted
# launcher and injected prices. Registered with CTest, unlike the real suite:
# the advance-past-stockout path otherwise runs only when OCI happens to be
# short of capacity, plus the one stockout the real case forces.
if(TARGET OpenSSL::SSL AND TARGET httplib::httplib AND KYTHIRA_OCI_SHARED)
    add_executable(oci_launch_ladder_unit_test oci_launch_ladder_unit_test.cpp)
    target_link_libraries(oci_launch_ladder_unit_test PRIVATE
        Boost::unit_test_framework
        httplib::httplib
        OpenSSL::SSL
        OpenSSL::Crypto
    )
    if(EXISTS "${_VCPKG_INSTALLED_DIR}/${KYTHIRA_VCPKG_TRIPLET}/lib/libboost_json.a")
        target_link_libraries(oci_launch_ladder_unit_test PRIVATE
            "${_VCPKG_INSTALLED_DIR}/${KYTHIRA_VCPKG_TRIPLET}/lib/libboost_json.a")
    elseif(TARGET Boost::json)
        target_link_libraries(oci_launch_ladder_unit_test PRIVATE Boost::json)
    endif()
    target_include_directories(oci_launch_ladder_unit_test PRIVATE ${CMAKE_SOURCE_DIR}/include)
    target_compile_features(oci_launch_ladder_unit_test PRIVATE cxx_std_23)
    add_test(NAME oci_launch_ladder_unit_test COMMAND oci_launch_ladder_unit_test)
    set_tests_properties(oci_launch_ladder_unit_test PROPERTIES
        TIMEOUT 60
        LABELS "unit;oci;cloud"
    )
elseif(NOT KYTHIRA_OCI_SHARED)
    message(STATUS "oci_launch_ladder_unit_test: skipped (OCI support disabled by Kconfig)")
else()
    message(STATUS "oci_launch_ladder_unit_test: skipped (requires OpenSSL and httplib)")
endif()

# oci_object_storage_client unit test (cloud object persistence, task 10)
#
# Same dependency set as the http client's, because it is built on it: OpenSSL
# (signing and the Content-MD5 digest), httplib (transport and the local server
# the test points endpoint_override at) and Boost.JSON (error bodies and
# listings). Adds no dependency of its own — that is the point of building
# Object Storage on the transport two shipped OCI providers already use.
if(TARGET OpenSSL::SSL AND TARGET httplib::httplib AND KYTHIRA_OCI_SHARED
   AND _KYTHIRA_GATE_OCI_OBJECT_PERSISTENCE)
    add_executable(oci_object_storage_client_unit_test oci_object_storage_client_unit_test.cpp)
    target_link_libraries(oci_object_storage_client_unit_test PRIVATE
        Boost::unit_test_framework
        httplib::httplib
        OpenSSL::SSL
        OpenSSL::Crypto
    )
    if(EXISTS "${_VCPKG_INSTALLED_DIR}/${KYTHIRA_VCPKG_TRIPLET}/lib/libboost_json.a")
        target_link_libraries(oci_object_storage_client_unit_test PRIVATE
            "${_VCPKG_INSTALLED_DIR}/${KYTHIRA_VCPKG_TRIPLET}/lib/libboost_json.a")
    elseif(TARGET Boost::json)
        target_link_libraries(oci_object_storage_client_unit_test PRIVATE Boost::json)
    endif()
    target_include_directories(oci_object_storage_client_unit_test PRIVATE
        ${CMAKE_SOURCE_DIR}/include)
    target_compile_features(oci_object_storage_client_unit_test PRIVATE cxx_std_23)
    add_test(NAME oci_object_storage_client_unit_test
             COMMAND oci_object_storage_client_unit_test)
    set_tests_properties(oci_object_storage_client_unit_test PROPERTIES
        TIMEOUT 120
        LABELS "unit;oci;cloud;object-persistence"
    )
elseif(NOT _KYTHIRA_GATE_OCI_OBJECT_PERSISTENCE)
    message(STATUS "oci_object_storage_client_unit_test: skipped "
        "(CONFIG_OCI_OBJECT_PERSISTENCE disabled)")
elseif(NOT KYTHIRA_OCI_SHARED)
    message(STATUS "oci_object_storage_client_unit_test: skipped (OCI disabled by Kconfig)")
else()
    message(STATUS "oci_object_storage_client_unit_test: skipped (requires OpenSSL and httplib)")
endif()

# OCI Instance Principal federation tests (Requirement 1.6)
#
# Same dependency set as the http client's: the signer is OpenSSL + httplib +
# Boost.JSON, and the tests stand up a local server playing both the instance
# metadata service and the Auth service — including the `Bearer Oracle`
# enforcement the real v2 metadata service does, so a client that forgot the
# header fails here rather than only on a real instance.
if(TARGET OpenSSL::SSL AND TARGET httplib::httplib AND KYTHIRA_OCI_SHARED)
    add_executable(oci_federation_unit_test oci_federation_unit_test.cpp)
    target_link_libraries(oci_federation_unit_test PRIVATE
        Boost::unit_test_framework
        httplib::httplib
        OpenSSL::SSL
        OpenSSL::Crypto
    )
    if(EXISTS "${_VCPKG_INSTALLED_DIR}/${KYTHIRA_VCPKG_TRIPLET}/lib/libboost_json.a")
        target_link_libraries(oci_federation_unit_test PRIVATE
            "${_VCPKG_INSTALLED_DIR}/${KYTHIRA_VCPKG_TRIPLET}/lib/libboost_json.a")
    elseif(TARGET Boost::json)
        target_link_libraries(oci_federation_unit_test PRIVATE Boost::json)
    endif()
    target_include_directories(oci_federation_unit_test PRIVATE ${CMAKE_SOURCE_DIR}/include)
    target_compile_features(oci_federation_unit_test PRIVATE cxx_std_23)
    add_test(NAME oci_federation_unit_test COMMAND oci_federation_unit_test)
    set_tests_properties(oci_federation_unit_test PROPERTIES
        TIMEOUT 120
        LABELS "unit;oci;cloud;http"
    )
elseif(NOT KYTHIRA_OCI_SHARED)
    message(STATUS "oci_federation_unit_test: skipped (OCI support disabled by Kconfig)")
else()
    message(STATUS "oci_federation_unit_test: skipped (requires OpenSSL and httplib)")
endif()

# ── OCI provider tests (oci-cloud-provider spec, Tasks 4-5) ───────────────────
#
# Three targets, gated on their own Kconfig flag rather than on KYTHIRA_OCI_SHARED:
# the flags are independent by design (a deployment can take certificates without
# quorum management or the reverse), so the tests have to be too or turning one
# off would fail the other's build.
#
# `network_simulator` carries the include path, Folly (which future_default needs
# here, unlike the pure-signing test) and httplib; boost_json is linked
# explicitly because network_simulator defines that target without linking it.
function(kythira_add_oci_test target_name)
    add_executable(${target_name} ${target_name}.cpp)
    target_link_libraries(${target_name} PRIVATE
        network_simulator
        Boost::unit_test_framework
        httplib::httplib
        OpenSSL::SSL
        OpenSSL::Crypto
    )
    if(EXISTS "${_VCPKG_INSTALLED_DIR}/${KYTHIRA_VCPKG_TRIPLET}/lib/libboost_json.a")
        target_link_libraries(${target_name} PRIVATE
            "${_VCPKG_INSTALLED_DIR}/${KYTHIRA_VCPKG_TRIPLET}/lib/libboost_json.a")
    elseif(TARGET Boost::json)
        target_link_libraries(${target_name} PRIVATE Boost::json)
    endif()
    if(FIU_FOUND)
        target_compile_definitions(${target_name} PRIVATE FIU_ENABLE)
        target_link_libraries(${target_name} PRIVATE ${FIU_LDFLAGS})
        target_include_directories(${target_name} PRIVATE ${FIU_INCLUDE_DIRS})
    endif()
    target_include_directories(${target_name} PRIVATE ${CMAKE_SOURCE_DIR}/include)
    target_compile_features(${target_name} PRIVATE cxx_std_23)
endfunction()

if(_KYTHIRA_GATE_OCI_QUORUM_MANAGER AND TARGET OpenSSL::SSL AND TARGET httplib::httplib)
    kythira_add_oci_test(oci_quorum_manager_unit_test)
    add_test(NAME oci_quorum_manager_unit_test COMMAND oci_quorum_manager_unit_test)
    set_tests_properties(oci_quorum_manager_unit_test PROPERTIES
        TIMEOUT 300
        LABELS "unit;oci;quorum_manager;cloud"
    )

    kythira_add_oci_test(oci_quorum_manager_mock_test)
    add_test(NAME oci_quorum_manager_mock_test COMMAND oci_quorum_manager_mock_test)
    set_tests_properties(oci_quorum_manager_mock_test PROPERTIES
        TIMEOUT 600
        LABELS "integration;oci;mock;quorum_manager;cloud"
    )
    # The node-side half of the heartbeat protocol (Requirement 4.4). Gated
    # with the quorum manager because the two are one protocol: the writer
    # stamps the tag `assess_quorum` reads, and it reuses the manager header's
    # tag constants and parsing helpers.
    kythira_add_oci_test(oci_heartbeat_writer_unit_test)
    add_test(NAME oci_heartbeat_writer_unit_test COMMAND oci_heartbeat_writer_unit_test)
    set_tests_properties(oci_heartbeat_writer_unit_test PROPERTIES
        TIMEOUT 300
        LABELS "unit;oci;quorum_manager;cloud"
    )
elseif(NOT _KYTHIRA_GATE_OCI_QUORUM_MANAGER)
    message(STATUS "oci_quorum_manager tests: skipped (CONFIG_OCI_QUORUM_MANAGER disabled)")
else()
    message(STATUS "oci_quorum_manager tests: skipped (requires OpenSSL and httplib)")
endif()

# ── Real-OCI integration tests (oci-cloud-provider spec, Task 6) ─────────────
#
# Compiled whenever OCI support is on, and **never registered with CTest**.
# That is Task 6's own verify criterion ("when KYTHIRA_OCI_REAL_TESTS is unset,
# both binaries compile but are not registered in CTest"), and it is the same
# shape as oci_tenancy_check next door: a binary that needs a real tenancy can
# only fail or skip as a test entry, but it still has to *compile*, or it rots
# into a file that looks like it works.
#
# KYTHIRA_OCI_REAL_TESTS is a compile definition rather than a build gate for
# the same reason: the code must keep building for everyone, and only the
# decision to *run* it is opt-in. The suites skip themselves with exit code 77
# when the tenancy env vars are absent, so running one by hand on a machine
# with no OCI access is harmless.
if(_KYTHIRA_GATE_OCI_QUORUM_MANAGER AND TARGET OpenSSL::SSL AND TARGET httplib::httplib)
    kythira_add_oci_test(oci_quorum_manager_real_test)
    target_compile_definitions(oci_quorum_manager_real_test PRIVATE KYTHIRA_OCI_REAL_TESTS)
    message(STATUS "oci_quorum_manager_real_test: built, not registered with CTest "
                   "(needs a live tenancy — see scripts/ci-cloud-credentials/oci/README.md)")
endif()

if(_KYTHIRA_GATE_OCI_CERTIFICATES_PROVIDER AND TARGET OpenSSL::SSL AND TARGET httplib::httplib)
    kythira_add_oci_test(oci_certificates_provider_real_test)
    target_compile_definitions(oci_certificates_provider_real_test
                               PRIVATE KYTHIRA_OCI_REAL_TESTS)
    # generate_key_and_csr() lives in the certificate-authority implementation,
    # which network_simulator does not carry.
    target_sources(oci_certificates_provider_real_test PRIVATE
        ${CMAKE_SOURCE_DIR}/src/certificate_authority.cpp)
    message(STATUS "oci_certificates_provider_real_test: built, not registered with CTest "
                   "(needs a live CA — see scripts/ci-cloud-credentials/oci/README.md)")
endif()

# The OCI tenancy validator (scripts/ci-cloud-credentials/oci/).
#
# Built, and deliberately **never** registered with add_test(): it needs real
# tenancy credentials, so as a CTest entry it could only ever fail or skip. But
# it must still be *compiled*, because an unbuilt tool rots into a file that
# looks like it works — the same reasoning that pulled Task 5's tests forward
# to cover oci_signing.hpp. It found two live defects (spike-notes.md Findings
# 5 and 6) that the whole mock suite could not see, which is exactly why it is
# worth keeping compilable.
#
# The source lives beside its README rather than in tests/ because it is an
# operator tool, not a test; the build wiring lives here because this is where
# every other OCI target's wiring lives.
if(_KYTHIRA_GATE_OCI_QUORUM_MANAGER AND TARGET OpenSSL::SSL AND TARGET httplib::httplib)
    add_executable(oci_tenancy_check
        ${CMAKE_SOURCE_DIR}/scripts/ci-cloud-credentials/oci/oci_tenancy_check.cpp)
    target_link_libraries(oci_tenancy_check PRIVATE
        network_simulator
        httplib::httplib
        OpenSSL::SSL
        OpenSSL::Crypto
    )
    if(EXISTS "${_VCPKG_INSTALLED_DIR}/${KYTHIRA_VCPKG_TRIPLET}/lib/libboost_json.a")
        target_link_libraries(oci_tenancy_check PRIVATE
            "${_VCPKG_INSTALLED_DIR}/${KYTHIRA_VCPKG_TRIPLET}/lib/libboost_json.a")
    elseif(TARGET Boost::json)
        target_link_libraries(oci_tenancy_check PRIVATE Boost::json)
    endif()
    target_include_directories(oci_tenancy_check PRIVATE ${CMAKE_SOURCE_DIR}/include)
    target_compile_features(oci_tenancy_check PRIVATE cxx_std_23)
endif()

if(_KYTHIRA_GATE_OCI_CERTIFICATES_PROVIDER AND TARGET OpenSSL::SSL AND TARGET httplib::httplib)
    kythira_add_oci_test(oci_certificates_provider_mock_test)
    # The mock signs CSRs with a real certificate_authority, and the
    # composition case drives issuing_tls_material_source, which needs
    # generate_key_and_csr() (.kiro/specs/oci-ca-chain-leaf/).
    target_sources(oci_certificates_provider_mock_test PRIVATE
        ${CMAKE_SOURCE_DIR}/src/certificate_authority.cpp)
    add_test(NAME oci_certificates_provider_mock_test COMMAND oci_certificates_provider_mock_test)
    set_tests_properties(oci_certificates_provider_mock_test PROPERTIES
        TIMEOUT 600
        LABELS "integration;oci;mock;certificates;cloud"
    )
elseif(NOT _KYTHIRA_GATE_OCI_CERTIFICATES_PROVIDER)
    message(STATUS "oci_certificates_provider tests: skipped "
                   "(CONFIG_OCI_CERTIFICATES_PROVIDER disabled)")
else()
    message(STATUS "oci_certificates_provider tests: skipped (requires OpenSSL and httplib)")
endif()

# HTTP SSL Context Configuration Unit Tests
add_executable(http_ssl_context_configuration_unit_test http_ssl_context_configuration_unit_test.cpp)
target_link_libraries(http_ssl_context_configuration_unit_test PRIVATE
    network_simulator
    Boost::unit_test_framework
)
if(TARGET Folly::folly)
    target_link_libraries(http_ssl_context_configuration_unit_test PRIVATE Folly::folly)
endif()
if(TARGET httplib::httplib)
    target_link_libraries(http_ssl_context_configuration_unit_test PRIVATE httplib::httplib)
endif()
if(TARGET OpenSSL::SSL)
    target_link_libraries(http_ssl_context_configuration_unit_test PRIVATE OpenSSL::SSL OpenSSL::Crypto)
endif()
target_compile_features(http_ssl_context_configuration_unit_test PRIVATE cxx_std_23)
add_test(NAME http_ssl_context_configuration_unit_test COMMAND http_ssl_context_configuration_unit_test)
set_tests_properties(http_ssl_context_configuration_unit_test PROPERTIES
    TIMEOUT 30
    LABELS "unit;ssl;context;http;transport"
)
# cpp-httplib with textual and composite node ids
# (.kiro/specs/cloud-composite-node-ids/ tasks 6.2, 6.5): every RPC to a
# std::string and an aws_ec2_node_id target, and the HTTPS host binding with a
# textual target. Needs no Folly (http_transport_types falls back to
# SimpleFuture), only httplib built with TLS and the test CA.
if(TARGET httplib::httplib AND KYTHIRA_HTTP_TLS AND TARGET certificate_authority)
    add_executable(http_textual_node_id_test http_textual_node_id_test.cpp)
    target_link_libraries(http_textual_node_id_test PRIVATE
        httplib::httplib
        network_simulator
        certificate_authority
        Boost::unit_test_framework
        OpenSSL::SSL
        OpenSSL::Crypto
        boost_json
    )
    target_compile_features(http_textual_node_id_test PRIVATE cxx_std_23)
    add_test(NAME http_textual_node_id_test COMMAND http_textual_node_id_test)
    set_tests_properties(http_textual_node_id_test PROPERTIES
        TIMEOUT 120
        LABELS "integration;http;transport;composite_node_id"
    )
else()
    message(STATUS "http_textual_node_id_test: skipped (requires httplib, CONFIG_HTTP_TRANSPORT_TLS and certificate_authority)")
endif()
# HTTP SSL Mutual TLS Integration Tests
if(KYTHIRA_HTTP_TLS)
    add_executable(http_ssl_mutual_tls_integration_test http_ssl_mutual_tls_integration_test.cpp)
    target_link_libraries(http_ssl_mutual_tls_integration_test PRIVATE
        network_simulator
        Boost::unit_test_framework
    )
    if(TARGET Folly::folly)
        target_link_libraries(http_ssl_mutual_tls_integration_test PRIVATE Folly::folly)
    endif()
    if(TARGET httplib::httplib)
        target_link_libraries(http_ssl_mutual_tls_integration_test PRIVATE httplib::httplib)
    endif()
    if(TARGET OpenSSL::SSL)
        target_link_libraries(http_ssl_mutual_tls_integration_test PRIVATE OpenSSL::SSL OpenSSL::Crypto)
    endif()
    if(TARGET certificate_authority)
        target_link_libraries(http_ssl_mutual_tls_integration_test PRIVATE certificate_authority)
    endif()
    if(TARGET boost_json)
        target_link_libraries(http_ssl_mutual_tls_integration_test PRIVATE boost_json)
    endif()
    target_compile_features(http_ssl_mutual_tls_integration_test PRIVATE cxx_std_23)
    add_test(NAME http_ssl_mutual_tls_integration_test COMMAND http_ssl_mutual_tls_integration_test)
    set_tests_properties(http_ssl_mutual_tls_integration_test PROPERTIES
        TIMEOUT 120
        LABELS "integration;ssl;mutual_tls;http;transport"
    )
else()
    message(STATUS "http_ssl_mutual_tls_integration_test: skipped (requires CONFIG_HTTP_TRANSPORT_TLS)")
endif()
# cpp_httplib_client applies cipher_suites and the TLS version bounds to its
# live SSL_CTX (vulnerability audit 2026-10-02, M18). Real handshakes against
# a cpp_httplib_server pinned to each setting.
if(KYTHIRA_HTTP_TLS)
    add_executable(http_client_tls_settings_integration_test http_client_tls_settings_integration_test.cpp)
    target_link_libraries(http_client_tls_settings_integration_test PRIVATE
        network_simulator
        Boost::unit_test_framework
    )
    if(TARGET Folly::folly)
        target_link_libraries(http_client_tls_settings_integration_test PRIVATE Folly::folly)
    endif()
    if(TARGET httplib::httplib)
        target_link_libraries(http_client_tls_settings_integration_test PRIVATE httplib::httplib)
    endif()
    if(TARGET OpenSSL::SSL)
        target_link_libraries(http_client_tls_settings_integration_test PRIVATE OpenSSL::SSL OpenSSL::Crypto)
    endif()
    if(TARGET certificate_authority)
        target_link_libraries(http_client_tls_settings_integration_test PRIVATE certificate_authority)
    endif()
    if(TARGET boost_json)
        target_link_libraries(http_client_tls_settings_integration_test PRIVATE boost_json)
    endif()
    target_compile_features(http_client_tls_settings_integration_test PRIVATE cxx_std_23)
    add_test(NAME http_client_tls_settings_integration_test COMMAND http_client_tls_settings_integration_test)
    set_tests_properties(http_client_tls_settings_integration_test PROPERTIES
        TIMEOUT 120
        LABELS "integration;ssl;http;transport"
    )
else()
    message(STATUS "http_client_tls_settings_integration_test: skipped (requires CONFIG_HTTP_TRANSPORT_TLS)")
endif()
# Additional CoAP tests that were missing
# CONFIG_COAP_TRANSPORT=n means no CoAP target exists, so these are gated on the
# feature symbol rather than on Folly. They were gated on `TARGET Folly::folly`
# alone until August 10, 2026, which is why setting that symbol n produced a
# byte-identical build. The Folly conditions inside are a separate requirement,
# kept only on the tests whose source needs Folly.
if(KYTHIRA_BUILD_COAP_TRANSPORT)
    # Properties 35 and 36: real DTLS handshakes against a live coap_server,
    # with certificates the tests generate (coap_dtls_test_pki.hpp). They run
    # on every future backend; without libcoap only the configuration checks
    # run.
    add_network_test(coap_cipher_suite_property_test coap_cipher_suite_property_test.cpp)
    set_tests_properties(coap_cipher_suite_property_test PROPERTIES
        TIMEOUT 300
        LABELS "property;coap;dtls;cipher_suite"
    )
    add_network_test(coap_dtls_handshake_property_test coap_dtls_handshake_property_test.cpp)
    set_tests_properties(coap_dtls_handshake_property_test PROPERTIES
        TIMEOUT 300
        LABELS "property;coap;dtls;handshake"
    )
    # Properties 9 and 10: DTLS connections to a live coap_server, and
    # certificate validation against the same generated test PKI.
    add_network_test(coap_dtls_connection_establishment_property_test
        coap_dtls_connection_establishment_property_test.cpp)
    set_tests_properties(coap_dtls_connection_establishment_property_test PROPERTIES
        TIMEOUT 300
        LABELS "property;coap;dtls"
    )
    add_network_test(coap_certificate_validation_failure_property_test
        coap_certificate_validation_failure_property_test.cpp)
    set_tests_properties(coap_certificate_validation_failure_property_test PROPERTIES
        TIMEOUT 300
        LABELS "property;coap;dtls;certificate"
    )

    if(TARGET certificate_authority)
        add_executable(coap_transport_reload_property_test coap_transport_reload_property_test.cpp)
        target_link_libraries(coap_transport_reload_property_test PRIVATE
            network_simulator
            Boost::unit_test_framework
            boost_json
            certificate_authority
        )
        if(TARGET Folly::folly)
            target_link_libraries(coap_transport_reload_property_test PRIVATE Folly::folly)
        endif()
        if(TARGET httplib::httplib)
            target_link_libraries(coap_transport_reload_property_test PRIVATE httplib::httplib)
        endif()
        target_compile_features(coap_transport_reload_property_test PRIVATE cxx_std_23)
        add_test(NAME coap_transport_reload_property_test COMMAND coap_transport_reload_property_test)
        set_tests_properties(coap_transport_reload_property_test PROPERTIES
            TIMEOUT 60
            LABELS "property;coap;dtls;reload;ca"
        )
    else()
        message(STATUS "certificate_authority not available — coap_transport_reload_property_test will not be built")
    endif()

    add_executable(coap_thread_safety_property_test coap_thread_safety_property_test.cpp)
    target_link_libraries(coap_thread_safety_property_test PRIVATE
        network_simulator
        Boost::unit_test_framework
        boost_json
    )
    if(TARGET Folly::folly)
        target_link_libraries(coap_thread_safety_property_test PRIVATE Folly::folly)
    endif()
    target_compile_features(coap_thread_safety_property_test PRIVATE cxx_std_23)
    add_test(NAME coap_thread_safety_property_test COMMAND coap_thread_safety_property_test)
    set_tests_properties(coap_thread_safety_property_test PROPERTIES
        TIMEOUT 180
        LABELS "property;coap;thread_safety;concurrency"
    )

endif()  # KYTHIRA_BUILD_COAP_TRANSPORT
# Namespace consistency property test
add_network_test(namespace_consistency_property_test namespace_consistency_property_test.cpp)

# Debug accept test (not registered as it's for debugging only)
add_executable(debug_accept_test debug_accept_test.cpp)
target_link_libraries(debug_accept_test PRIVATE
    network_simulator
    Boost::unit_test_framework
)
if(TARGET Folly::folly)
    target_link_libraries(debug_accept_test PRIVATE Folly::folly)
endif()
target_compile_features(debug_accept_test PRIVATE cxx_std_23)
# Note: debug_accept_test is not added to CTest as it's for manual debugging only

# Counter state machine test (example state machine)
add_executable(counter_state_machine_test counter_state_machine_test.cpp)
target_link_libraries(counter_state_machine_test PRIVATE
    network_simulator
    Boost::unit_test_framework
)
target_compile_features(counter_state_machine_test PRIVATE cxx_std_23)
add_test(NAME counter_state_machine_test COMMAND counter_state_machine_test)
set_tests_properties(counter_state_machine_test PROPERTIES
    TIMEOUT 30
    LABELS "unit;state_machine;example"
)

# Register state machine test (example state machine)
add_executable(register_state_machine_test register_state_machine_test.cpp)
target_link_libraries(register_state_machine_test PRIVATE
    network_simulator
    Boost::unit_test_framework
)
target_compile_features(register_state_machine_test PRIVATE cxx_std_23)
add_test(NAME register_state_machine_test COMMAND register_state_machine_test)
set_tests_properties(register_state_machine_test PROPERTIES
    TIMEOUT 30
    LABELS "unit;state_machine;example"
)

# Replicated log state machine test (example state machine)
add_executable(replicated_log_state_machine_test replicated_log_state_machine_test.cpp)
target_link_libraries(replicated_log_state_machine_test PRIVATE
    network_simulator
    Boost::unit_test_framework
)
target_compile_features(replicated_log_state_machine_test PRIVATE cxx_std_23)
add_test(NAME replicated_log_state_machine_test COMMAND replicated_log_state_machine_test)
set_tests_properties(replicated_log_state_machine_test PROPERTIES
    TIMEOUT 30
    LABELS "unit;state_machine;example"
)

# Distributed lock state machine test (example state machine)
add_executable(distributed_lock_state_machine_test distributed_lock_state_machine_test.cpp)
target_link_libraries(distributed_lock_state_machine_test PRIVATE
    network_simulator
    Boost::unit_test_framework
)
target_compile_features(distributed_lock_state_machine_test PRIVATE cxx_std_23)
add_test(NAME distributed_lock_state_machine_test COMMAND distributed_lock_state_machine_test)
set_tests_properties(distributed_lock_state_machine_test PROPERTIES
    TIMEOUT 30
    LABELS "unit;state_machine;example"
)

# State machine integration test (end-to-end command application)
add_executable(raft_state_machine_integration_test raft_state_machine_integration_test.cpp)
target_link_libraries(raft_state_machine_integration_test PRIVATE
    network_simulator
    Boost::unit_test_framework
    boost_json
)
if(TARGET Folly::folly)
    target_link_libraries(raft_state_machine_integration_test PRIVATE Folly::folly)
endif()
target_compile_features(raft_state_machine_integration_test PRIVATE cxx_std_23)
add_test(NAME raft_state_machine_integration_test COMMAND raft_state_machine_integration_test)
set_tests_properties(raft_state_machine_integration_test PROPERTIES
    TIMEOUT 60
    LABELS "integration;state_machine;raft"
)

# State machine commutativity property test
add_executable(state_machine_commutativity_property_test state_machine_commutativity_property_test.cpp)
target_link_libraries(state_machine_commutativity_property_test PRIVATE
    network_simulator
    Boost::unit_test_framework
)
if(TARGET Folly::folly)
    target_link_libraries(state_machine_commutativity_property_test PRIVATE Folly::folly)
endif()
target_compile_features(state_machine_commutativity_property_test PRIVATE cxx_std_23)
add_test(NAME state_machine_commutativity_property_test COMMAND state_machine_commutativity_property_test)

# State machine crash recovery property test
add_executable(state_machine_crash_recovery_property_test state_machine_crash_recovery_property_test.cpp)
target_link_libraries(state_machine_crash_recovery_property_test PRIVATE
    network_simulator
    Boost::unit_test_framework
)
if(TARGET Folly::folly)
    target_link_libraries(state_machine_crash_recovery_property_test PRIVATE Folly::folly)
endif()
target_compile_features(state_machine_crash_recovery_property_test PRIVATE cxx_std_23)
add_test(NAME state_machine_crash_recovery_property_test COMMAND state_machine_crash_recovery_property_test)


# Raft multi-node tests (raft-consensus tasks 700-713, 730, 731): real nodes
# over the network simulator, driven by raft_multi_node_test_fixture.hpp.
foreach(_multi_node_test
        raft_multi_node_fixture_test
        raft_multi_node_partition_test
        raft_multi_node_property_test)
    add_raft_completion_test(${_multi_node_test} ${_multi_node_test}.cpp)
    set_tests_properties(${_multi_node_test} PROPERTIES
        TIMEOUT 300
        LABELS "integration;raft;multi-node"
    )
endforeach()

# Cluster initialization unit test (simplified version without network simulator)
add_executable(raft_cluster_initialization_unit_test raft_cluster_initialization_unit_test.cpp)
target_link_libraries(raft_cluster_initialization_unit_test PRIVATE
    network_simulator
    Boost::unit_test_framework
    boost_json
    Boost::context
)
if(TARGET Folly::folly)
    target_link_libraries(raft_cluster_initialization_unit_test PRIVATE Folly::folly)
endif()
target_compile_features(raft_cluster_initialization_unit_test PRIVATE cxx_std_23)
add_test(NAME raft_cluster_initialization_unit_test COMMAND raft_cluster_initialization_unit_test)
set_tests_properties(raft_cluster_initialization_unit_test PROPERTIES
    TIMEOUT 60
    LABELS "unit;raft;cluster;initialization"
)

# Membership management on a real cluster (raft-consensus task 702)
add_raft_completion_test(raft_membership_management_unit_test raft_membership_management_unit_test.cpp)
set_tests_properties(raft_membership_management_unit_test PROPERTIES
    TIMEOUT 300
    LABELS "integration;raft;membership;configuration"
)

# Coverage-targeted tests
add_raft_completion_test(error_handler_coverage_test error_handler_coverage_test.cpp)
set_tests_properties(error_handler_coverage_test PROPERTIES
    TIMEOUT 60
    LABELS "unit;coverage;error_handler"
)

add_executable(commit_waiter_coverage_test commit_waiter_coverage_test.cpp)
target_link_libraries(commit_waiter_coverage_test PRIVATE
    network_simulator
    Boost::unit_test_framework
)
target_compile_features(commit_waiter_coverage_test PRIVATE cxx_std_23)
add_test(NAME commit_waiter_coverage_test COMMAND commit_waiter_coverage_test)
set_tests_properties(commit_waiter_coverage_test PROPERTIES
    TIMEOUT 30
    LABELS "unit;coverage;commit_waiter"
)

add_raft_completion_test(raft_node_rpc_handler_test raft_node_rpc_handler_test.cpp)
target_link_libraries(raft_node_rpc_handler_test PRIVATE kythira_test_raft_instantiations)
set_tests_properties(raft_node_rpc_handler_test PROPERTIES
    TIMEOUT 60
    LABELS "unit;coverage;raft"
)

add_raft_completion_test(simulator_network_coverage_test simulator_network_coverage_test.cpp)
target_link_libraries(simulator_network_coverage_test PRIVATE OpenSSL::Crypto)
set_tests_properties(simulator_network_coverage_test PROPERTIES
    TIMEOUT 60
    LABELS "unit;coverage;simulator_network"
)

add_raft_completion_test(raft_rpc_handler_coverage_test raft_rpc_handler_coverage_test.cpp)
target_link_libraries(raft_rpc_handler_coverage_test PRIVATE kythira_test_raft_instantiations)
set_tests_properties(raft_rpc_handler_coverage_test PROPERTIES
    TIMEOUT 60
    LABELS "unit;coverage;raft"
)

# DNS peer discovery unit tests — require libldns; tests are no-ops if not available.
if(LIBLDNS_FOUND)
    add_executable(dns_peer_discovery_unit_test dns_peer_discovery_unit_test.cpp)
    target_link_libraries(dns_peer_discovery_unit_test PRIVATE
        network_simulator
        Boost::unit_test_framework
        ${LIBLDNS_LIBRARIES}
    )
    if(TARGET Folly::folly)
        target_link_libraries(dns_peer_discovery_unit_test PRIVATE Folly::folly)
    endif()
    if(EXISTS "${_VCPKG_INSTALLED_DIR}/${KYTHIRA_VCPKG_TRIPLET}/lib/libboost_json.a")
        target_link_libraries(dns_peer_discovery_unit_test PRIVATE
            "${_VCPKG_INSTALLED_DIR}/${KYTHIRA_VCPKG_TRIPLET}/lib/libboost_json.a")
    elseif(TARGET Boost::json)
        target_link_libraries(dns_peer_discovery_unit_test PRIVATE Boost::json)
    endif()
    if(EXISTS "${_VCPKG_INSTALLED_DIR}/${KYTHIRA_VCPKG_TRIPLET}/lib/libboost_context.a")
        target_link_libraries(dns_peer_discovery_unit_test PRIVATE
            "${_VCPKG_INSTALLED_DIR}/${KYTHIRA_VCPKG_TRIPLET}/lib/libboost_context.a")
    elseif(TARGET Boost::context)
        target_link_libraries(dns_peer_discovery_unit_test PRIVATE Boost::context)
    endif()
    target_include_directories(dns_peer_discovery_unit_test PRIVATE ${LIBLDNS_INCLUDE_DIRS})
    target_compile_features(dns_peer_discovery_unit_test PRIVATE cxx_std_23)
    add_test(NAME dns_peer_discovery_unit_test COMMAND dns_peer_discovery_unit_test)
    set_tests_properties(dns_peer_discovery_unit_test PROPERTIES
        TIMEOUT 120
        LABELS "unit;dns;peer_discovery"
    )
else()
    message(STATUS "libldns not found — dns_peer_discovery_unit_test will not be built")
endif()

# Poco DNSSD peer discovery unit tests — require the vcpkg poco-dnssd port
# (manifest feature `poco-dnssd`) and the host's Avahi client library.
if(POCO_DNSSD_FOUND)
    add_executable(poco_peer_discovery_unit_test poco_peer_discovery_unit_test.cpp)
    target_link_libraries(poco_peer_discovery_unit_test PRIVATE
        network_simulator
        Boost::unit_test_framework
        ${POCO_DNSSD_LIBRARIES}
    )
    if(TARGET Folly::folly)
        target_link_libraries(poco_peer_discovery_unit_test PRIVATE Folly::folly)
    endif()
    if(EXISTS "${_VCPKG_INSTALLED_DIR}/${KYTHIRA_VCPKG_TRIPLET}/lib/libboost_json.a")
        target_link_libraries(poco_peer_discovery_unit_test PRIVATE
            "${_VCPKG_INSTALLED_DIR}/${KYTHIRA_VCPKG_TRIPLET}/lib/libboost_json.a")
    elseif(TARGET Boost::json)
        target_link_libraries(poco_peer_discovery_unit_test PRIVATE Boost::json)
    endif()
    if(EXISTS "${_VCPKG_INSTALLED_DIR}/${KYTHIRA_VCPKG_TRIPLET}/lib/libboost_context.a")
        target_link_libraries(poco_peer_discovery_unit_test PRIVATE
            "${_VCPKG_INSTALLED_DIR}/${KYTHIRA_VCPKG_TRIPLET}/lib/libboost_context.a")
    elseif(TARGET Boost::context)
        target_link_libraries(poco_peer_discovery_unit_test PRIVATE Boost::context)
    endif()
    target_compile_features(poco_peer_discovery_unit_test PRIVATE cxx_std_23)
    add_test(NAME poco_peer_discovery_unit_test COMMAND poco_peer_discovery_unit_test)
    set_tests_properties(poco_peer_discovery_unit_test PROPERTIES
        TIMEOUT 120
        LABELS "unit;poco;peer_discovery"
    )
else()
    message(STATUS "Poco DNSSD not found — poco_peer_discovery_unit_test will not be built")
endif()

# ── private_file: 0600-from-creation atomic writes for key material ─────────

add_executable(private_file_unit_test private_file_unit_test.cpp)
target_link_libraries(private_file_unit_test PRIVATE Boost::unit_test_framework)
target_compile_features(private_file_unit_test PRIVATE cxx_std_23)
add_test(NAME private_file_unit_test COMMAND private_file_unit_test)
set_tests_properties(private_file_unit_test PROPERTIES
    TIMEOUT 30
    LABELS "unit;security"
)

# ── certificate_authority tests (OpenSSL required) ────────────────────────────

if(TARGET certificate_authority)

add_executable(certificate_authority_unit_test certificate_authority_unit_test.cpp)
target_link_libraries(certificate_authority_unit_test PRIVATE
    certificate_authority
    Boost::unit_test_framework
    OpenSSL::SSL
    OpenSSL::Crypto
)
target_compile_features(certificate_authority_unit_test PRIVATE cxx_std_23)
add_test(NAME certificate_authority_unit_test COMMAND certificate_authority_unit_test)
set_tests_properties(certificate_authority_unit_test PROPERTIES
    TIMEOUT 30
    LABELS "unit;certificate_authority;ca"
)

# Intermediate CAs, certificate policies and the bootstrap identity
# hierarchy (.kiro/specs/az-cold-start/ Requirements 3.4 and 9.4).
add_executable(certificate_authority_intermediate_unit_test
    certificate_authority_intermediate_unit_test.cpp)
target_link_libraries(certificate_authority_intermediate_unit_test PRIVATE
    certificate_authority
    Boost::unit_test_framework
    OpenSSL::SSL
    OpenSSL::Crypto
)
target_compile_features(certificate_authority_intermediate_unit_test PRIVATE cxx_std_23)
add_test(NAME certificate_authority_intermediate_unit_test
    COMMAND certificate_authority_intermediate_unit_test)
set_tests_properties(certificate_authority_intermediate_unit_test PROPERTIES
    TIMEOUT 30
    LABELS "unit;certificate_authority;ca"
)

# certificate_serial: the up-to-20-octet serial type and its OpenSSL
# conversions (.kiro/specs/cloud-composite-node-ids/ Requirement 12.5).
add_executable(certificate_serial_unit_test certificate_serial_unit_test.cpp)
target_link_libraries(certificate_serial_unit_test PRIVATE
    certificate_authority
    Boost::unit_test_framework
    OpenSSL::SSL
    OpenSSL::Crypto
)
target_compile_features(certificate_serial_unit_test PRIVATE cxx_std_23)
add_test(NAME certificate_serial_unit_test COMMAND certificate_serial_unit_test)
set_tests_properties(certificate_serial_unit_test PROPERTIES
    TIMEOUT 30
    LABELS "unit;certificate_authority;ca"
)

add_executable(certificate_authority_property_test certificate_authority_property_test.cpp)
target_link_libraries(certificate_authority_property_test PRIVATE
    certificate_authority
    Boost::unit_test_framework
    OpenSSL::SSL
    OpenSSL::Crypto
)
target_compile_features(certificate_authority_property_test PRIVATE cxx_std_23)
add_test(NAME certificate_authority_property_test COMMAND certificate_authority_property_test)
set_tests_properties(certificate_authority_property_test PROPERTIES
    TIMEOUT 90
    LABELS "property;certificate_authority;ca"
)

add_executable(ca_state_machine_unit_test ca_state_machine_unit_test.cpp)
target_link_libraries(ca_state_machine_unit_test PRIVATE
    certificate_authority
    Boost::unit_test_framework
    OpenSSL::SSL
    OpenSSL::Crypto
    boost_json
)
target_compile_features(ca_state_machine_unit_test PRIVATE cxx_std_23)
add_test(NAME ca_state_machine_unit_test COMMAND ca_state_machine_unit_test)
set_tests_properties(ca_state_machine_unit_test PROPERTIES
    TIMEOUT 30
    LABELS "unit;certificate_authority;ca;raft;state_machine"
)

# az-cold-start Requirement 10: the time floor and issuing-clock checks.
add_executable(time_floor_unit_test time_floor_unit_test.cpp)
target_link_libraries(time_floor_unit_test PRIVATE
    kythira_core_headers
    Boost::unit_test_framework
)
target_compile_features(time_floor_unit_test PRIVATE cxx_std_23)
add_test(NAME time_floor_unit_test COMMAND time_floor_unit_test)
set_tests_properties(time_floor_unit_test PROPERTIES
    TIMEOUT 30
    LABELS "unit;ca;cold_start"
)

# az-cold-start Requirement 7: recovery mode after a cold start.
add_executable(recovery_mode_unit_test recovery_mode_unit_test.cpp)
target_link_libraries(recovery_mode_unit_test PRIVATE
    kythira_core_headers
    Boost::unit_test_framework
)
target_compile_features(recovery_mode_unit_test PRIVATE cxx_std_23)
add_test(NAME recovery_mode_unit_test COMMAND recovery_mode_unit_test)
set_tests_properties(recovery_mode_unit_test PROPERTIES
    TIMEOUT 30
    LABELS "unit;cold_start"
)

add_executable(acme_jws_unit_test acme_jws_unit_test.cpp)
target_link_libraries(acme_jws_unit_test PRIVATE
    Boost::unit_test_framework
    OpenSSL::SSL
    OpenSSL::Crypto
    boost_json
)
target_compile_features(acme_jws_unit_test PRIVATE cxx_std_23)
add_test(NAME acme_jws_unit_test COMMAND acme_jws_unit_test)
set_tests_properties(acme_jws_unit_test PROPERTIES
    TIMEOUT 30
    LABELS "unit;certificate_authority;ca;acme;jws"
)

# IAM spec task 1 (.kiro/specs/iam-compatible-auth/): the JOSE library the
# OIDC issuer signs with, checked against RFC 7515/7520/7638 vectors.
add_executable(jwt_unit_test jwt_unit_test.cpp)
target_link_libraries(jwt_unit_test PRIVATE
    Boost::unit_test_framework
    OpenSSL::SSL
    OpenSSL::Crypto
    boost_json
)
target_compile_features(jwt_unit_test PRIVATE cxx_std_23)
add_test(NAME jwt_unit_test COMMAND jwt_unit_test)
set_tests_properties(jwt_unit_test PROPERTIES
    TIMEOUT 30
    LABELS "unit;jose;jwt;oidc;iam"
)

# Virtual HSM spec task 12: RFC 7512 PKCS#11 URIs and the DER helpers of
# the consumer wrapper (raft/pkcs11_uri.hpp, raft/pkcs11_module.hpp); the
# wrapper against real modules is services/hsm's hsm_pkcs11_module_test.
add_executable(pkcs11_uri_test pkcs11_uri_test.cpp)
target_link_libraries(pkcs11_uri_test PRIVATE Boost::unit_test_framework ${CMAKE_DL_LIBS})
target_compile_features(pkcs11_uri_test PRIVATE cxx_std_23)
add_test(NAME pkcs11_uri_test COMMAND pkcs11_uri_test)
set_tests_properties(pkcs11_uri_test PROPERTIES
    TIMEOUT 30
    LABELS "unit;pkcs11"
)

# IAM spec task 1: the OIDC issuer's signing-key rotation planner and its
# ca_state_machine commands and snapshot checks.
add_executable(oidc_issuer_unit_test oidc_issuer_unit_test.cpp)
target_link_libraries(oidc_issuer_unit_test PRIVATE
    certificate_authority
    Boost::unit_test_framework
    OpenSSL::SSL
    OpenSSL::Crypto
    boost_json
)
target_compile_features(oidc_issuer_unit_test PRIVATE cxx_std_23)
add_test(NAME oidc_issuer_unit_test COMMAND oidc_issuer_unit_test)
set_tests_properties(oidc_issuer_unit_test PROPERTIES
    TIMEOUT 60
    LABELS "unit;certificate_authority;ca;oidc;iam;state_machine"
)

# IAM spec task 2: the OIDC token endpoint's decisions (subject, audience,
# lifetime, every refusal) against real CA-issued certificates.
add_executable(oidc_token_unit_test oidc_token_unit_test.cpp)
target_link_libraries(oidc_token_unit_test PRIVATE
    certificate_authority
    Boost::unit_test_framework
    OpenSSL::SSL
    OpenSSL::Crypto
    boost_json
)
target_compile_features(oidc_token_unit_test PRIVATE cxx_std_23)
add_test(NAME oidc_token_unit_test COMMAND oidc_token_unit_test)
set_tests_properties(oidc_token_unit_test PROPERTIES
    TIMEOUT 60
    LABELS "unit;certificate_authority;ca;oidc;iam"
)

# IAM spec task 2: publishing the OIDC documents to a bucket (URL parsing,
# object keys, upload order, and the upload schedule).
add_executable(oidc_publisher_unit_test oidc_publisher_unit_test.cpp)
target_link_libraries(oidc_publisher_unit_test PRIVATE
    Boost::unit_test_framework
    OpenSSL::SSL
    OpenSSL::Crypto
    boost_json
)
target_compile_features(oidc_publisher_unit_test PRIVATE cxx_std_23)
add_test(NAME oidc_publisher_unit_test COMMAND oidc_publisher_unit_test)
set_tests_properties(oidc_publisher_unit_test PROPERTIES
    TIMEOUT 30
    LABELS "unit;oidc;iam"
)

# IAM spec tasks 3 and 4: the OIDC token source and the AWS, GCP, Azure,
# Alibaba and OCI credential exchanges, against local mock endpoints (plus
# TLS servers for the mTLS token fetch, whose certificates come from
# certificate_authority), and the Alibaba and OCI signers reading the
# exchanged credentials. Those signers are header-only, so no gate applies.
if(TARGET httplib::httplib)
    add_executable(cloud_credential_exchange_test cloud_credential_exchange_test.cpp)
    target_link_libraries(cloud_credential_exchange_test PRIVATE
        certificate_authority
        Boost::unit_test_framework
        httplib::httplib
        OpenSSL::SSL
        OpenSSL::Crypto
        boost_json
    )
    target_compile_features(cloud_credential_exchange_test PRIVATE cxx_std_23)
    add_test(NAME cloud_credential_exchange_test COMMAND cloud_credential_exchange_test)
    set_tests_properties(cloud_credential_exchange_test PROPERTIES
        TIMEOUT 60
        LABELS "unit;oidc;iam;cloud_credentials"
    )
endif()

# IAM spec task 6: server-side SigV4 verification, run against every case of
# AWS's signing test suite (vendored, Apache-2.0, under sigv4_suite/).
add_executable(sigv4_verifier_test sigv4_verifier_test.cpp)
target_link_libraries(sigv4_verifier_test PRIVATE
    Boost::unit_test_framework
    OpenSSL::SSL
    OpenSSL::Crypto
    boost_json
)
target_compile_definitions(sigv4_verifier_test PRIVATE
    SIGV4_SUITE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/sigv4_suite/v4")
target_compile_features(sigv4_verifier_test PRIVATE cxx_std_23)
add_test(NAME sigv4_verifier_test COMMAND sigv4_verifier_test)
set_tests_properties(sigv4_verifier_test PROPERTIES
    TIMEOUT 30
    LABELS "unit;sigv4;aws;iam"
)

# IAM spec task 14: the AWS Query protocol codec (form member lists, the XML
# documents, sealed pagination markers).
add_executable(aws_query_protocol_test aws_query_protocol_test.cpp)
target_link_libraries(aws_query_protocol_test PRIVATE
    Boost::unit_test_framework
    OpenSSL::Crypto
)
target_compile_features(aws_query_protocol_test PRIVATE cxx_std_23)
add_test(NAME aws_query_protocol_test COMMAND aws_query_protocol_test)
set_tests_properties(aws_query_protocol_test PROPERTIES
    TIMEOUT 30
    LABELS "unit;aws;iam"
)

# S3 spec task 3: the AWS REST-XML protocol codec (query strings,
# addressing and bucket names, the router, the strict XML reader, error and
# response documents). S3's own route table is checked against recorded
# client traffic in services/s3/tests (s3_routing_test).
add_executable(aws_rest_xml_protocol_test aws_rest_xml_protocol_test.cpp)
target_link_libraries(aws_rest_xml_protocol_test PRIVATE
    Boost::unit_test_framework
    OpenSSL::Crypto
)
target_compile_features(aws_rest_xml_protocol_test PRIVATE cxx_std_23)
add_test(NAME aws_rest_xml_protocol_test COMMAND aws_rest_xml_protocol_test)
set_tests_properties(aws_rest_xml_protocol_test PROPERTIES
    TIMEOUT 30
    LABELS "unit;aws;s3"
)

# EC2 spec task 2: the EC2 query protocol codec (Name.N flattening at every
# depth, filters, tags and tag specifications, the answer and error
# documents), and its fuzz target over mutated recorded requests. Core, like
# the query codec beside it; the EC2 module decodes every recording with it
# in ec2_protocol_evidence_test. Labelled ec2, not ec2-module: they exist
# with the module off.
foreach(_ec2_codec_test IN ITEMS aws_ec2_protocol_test aws_ec2_protocol_fuzz_test)
    add_executable(${_ec2_codec_test} ${_ec2_codec_test}.cpp)
    target_link_libraries(${_ec2_codec_test} PRIVATE
        Boost::unit_test_framework
        OpenSSL::Crypto
    )
    target_compile_features(${_ec2_codec_test} PRIVATE cxx_std_23)
    add_test(NAME ${_ec2_codec_test} COMMAND ${_ec2_codec_test})
    set_tests_properties(${_ec2_codec_test} PROPERTIES
        TIMEOUT 120
        LABELS "unit;aws;ec2"
    )
endforeach()

# DynamoDB spec task 2: the AWS JSON protocol codec shared by the DynamoDB
# and Kinesis modules (framing, the generated shape tables, AWS's two-pass
# validation, the standard response headers, dispatch), on a fixture model.
add_executable(aws_json_protocol_test aws_json_protocol_test.cpp)
target_link_libraries(aws_json_protocol_test PRIVATE
    Boost::unit_test_framework
    boost_json
)
target_compile_features(aws_json_protocol_test PRIVATE cxx_std_23)
add_test(NAME aws_json_protocol_test COMMAND aws_json_protocol_test)
set_tests_properties(aws_json_protocol_test PROPERTIES
    TIMEOUT 30
    LABELS "unit;aws;aws_json"
)

# Kinesis spec task 2: the codec's CBOR side (application/x-amz-cbor-1.1),
# RFC 8949 vectors, the shape-guided blob and timestamp mapping, and the
# codec and dispatcher answering in the request's encoding.
add_executable(aws_json_cbor_test aws_json_cbor_test.cpp)
target_link_libraries(aws_json_cbor_test PRIVATE
    Boost::unit_test_framework
    boost_json
)
target_compile_features(aws_json_cbor_test PRIVATE cxx_std_23)
add_test(NAME aws_json_cbor_test COMMAND aws_json_cbor_test)
set_tests_properties(aws_json_cbor_test PROPERTIES
    TIMEOUT 30
    LABELS "unit;aws;aws_json;kinesis"
)

# Kinesis spec task 2: event-stream framing (SubscribeToShard), against
# vectors botocore's parser accepts.
# include/raft/crc32.hpp's slicing-by-8 loop against a bitwise reference
# (GitHub issue 942): logs and packs already on disk depend on the result.
add_executable(crc32_unit_test crc32_unit_test.cpp)
target_link_libraries(crc32_unit_test PRIVATE kythira_core_headers Boost::unit_test_framework)
target_compile_features(crc32_unit_test PRIVATE cxx_std_23)
add_test(NAME crc32_unit_test COMMAND crc32_unit_test)
set_tests_properties(crc32_unit_test PROPERTIES
    TIMEOUT 30
    LABELS "unit;persistence"
)

add_executable(aws_eventstream_test aws_eventstream_test.cpp)
target_link_libraries(aws_eventstream_test PRIVATE Boost::unit_test_framework)
target_compile_features(aws_eventstream_test PRIVATE cxx_std_23)
add_test(NAME aws_eventstream_test COMMAND aws_eventstream_test)
set_tests_properties(aws_eventstream_test PROPERTIES
    TIMEOUT 30
    LABELS "unit;aws;kinesis"
)

# The checked-in fixture header is what scripts/gen_aws_json_shapes.py makes
# of the fixture model, so a generator change cannot land without its output.
# Each module registers the same check for its own pinned models.
if(Python3_EXECUTABLE)
    add_test(NAME aws_json_fixture_model_fresh
        COMMAND ${Python3_EXECUTABLE} scripts/gen_aws_json_shapes.py
            tests/aws_json_protocol/fixture-service-2.json
            tests/aws_json_protocol/fixture_model.hpp
            --namespace kythira::aws_json_fixture --check
        WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}")
    set_tests_properties(aws_json_fixture_model_fresh PROPERTIES
        TIMEOUT 30
        LABELS "unit;aws;aws_json"
    )
endif()

# DynamoDB spec task 4 (and Kinesis): the static access-key authorizer for
# clusters without IAM (SigV4 against a key table, three roles over
# per-service action patterns).
add_executable(static_key_authorizer_test static_key_authorizer_test.cpp)
target_link_libraries(static_key_authorizer_test PRIVATE
    Boost::unit_test_framework
    OpenSSL::SSL
    OpenSSL::Crypto
)
target_compile_features(static_key_authorizer_test PRIVATE cxx_std_23)
add_test(NAME static_key_authorizer_test COMMAND static_key_authorizer_test)
set_tests_properties(static_key_authorizer_test PROPERTIES
    TIMEOUT 30
    LABELS "unit;sigv4;aws;dynamodb;kinesis"
)

# DynamoDB spec task 28: a gateway's sign-in by static keys, IAM hooks or
# both, split by access key id (the DynamoDB and Kinesis gateways).
add_executable(static_or_iam_authorizer_test static_or_iam_authorizer_test.cpp)
target_link_libraries(static_or_iam_authorizer_test PRIVATE
    Boost::unit_test_framework
    OpenSSL::SSL
    OpenSSL::Crypto
)
target_compile_features(static_or_iam_authorizer_test PRIVATE cxx_std_23)
add_test(NAME static_or_iam_authorizer_test COMMAND static_or_iam_authorizer_test)
set_tests_properties(static_or_iam_authorizer_test PROPERTIES
    TIMEOUT 30
    LABELS "unit;sigv4;aws;dynamodb;kinesis"
)

# IAM spec task 7: streaming (aws-chunked) payloads and the SigV4 failure
# limiter, against vectors a pinned botocore signed (sigv4_chunked/).
add_executable(sigv4_chunk_decoder_test sigv4_chunk_decoder_test.cpp)
target_link_libraries(sigv4_chunk_decoder_test PRIVATE
    Boost::unit_test_framework
    OpenSSL::SSL
    OpenSSL::Crypto
    boost_json
)
target_compile_definitions(sigv4_chunk_decoder_test PRIVATE
    SIGV4_CHUNKED_VECTORS="${CMAKE_CURRENT_SOURCE_DIR}/sigv4_chunked/vectors.json")
target_compile_features(sigv4_chunk_decoder_test PRIVATE cxx_std_23)
add_test(NAME sigv4_chunk_decoder_test COMMAND sigv4_chunk_decoder_test)
set_tests_properties(sigv4_chunk_decoder_test PROPERTIES
    TIMEOUT 60
    LABELS "unit;sigv4;aws;iam"
)

# IAM spec task 9: the Beast HTTPS server iam_node serves IAM and STS on, and
# the Kinesis, DynamoDB and S3 front ends will reuse. Its certificates come
# from the test CA.
if(TARGET certificate_authority)
    find_package(Threads REQUIRED)
    add_executable(beast_https_server_test beast_https_server_test.cpp)
    target_link_libraries(beast_https_server_test PRIVATE
        Boost::unit_test_framework
        certificate_authority
        OpenSSL::SSL
        OpenSSL::Crypto
        Threads::Threads
    )
    target_compile_features(beast_https_server_test PRIVATE cxx_std_23)
    add_test(NAME beast_https_server_test COMMAND beast_https_server_test)
    set_tests_properties(beast_https_server_test PROPERTIES
        TIMEOUT 60
        LABELS "unit;https;iam"
    )
    # kinesis-independent-layers task 3: layer identities (SAN URI roles),
    # per-route role checks and certificate rotation on the Beast server.
    add_executable(layer_identity_test layer_identity_test.cpp)
    target_link_libraries(layer_identity_test PRIVATE
        Boost::unit_test_framework
        certificate_authority
        OpenSSL::SSL
        OpenSSL::Crypto
        Threads::Threads
    )
    target_compile_features(layer_identity_test PRIVATE cxx_std_23)
    add_test(NAME layer_identity_test COMMAND layer_identity_test)
    set_tests_properties(layer_identity_test PROPERTIES
        TIMEOUT 60
        LABELS "unit;https;layers"
    )
else()
    message(STATUS "beast_https_server_test: skipped (requires certificate_authority)")
endif()

# Chunk reads and writes between nodes (chunk_service.hpp;
# .kiro/specs/s3-compatible-storage/ task 2): the local access, the routes,
# and the remote access over mutual TLS against a real listener, with
# certificates from the test CA.
if(TARGET certificate_authority)
    add_executable(chunk_service_test chunk_service_test.cpp)
    target_link_libraries(chunk_service_test PRIVATE
        Boost::unit_test_framework
        certificate_authority
        OpenSSL::SSL
        OpenSSL::Crypto
        Threads::Threads
    )
    target_compile_features(chunk_service_test PRIVATE cxx_std_23)
    add_test(NAME chunk_service_test COMMAND chunk_service_test)
    set_tests_properties(chunk_service_test PROPERTIES
        TIMEOUT 120
        LABELS "unit;https;persistence;s3"
    )
else()
    message(STATUS "chunk_service_test: skipped (requires certificate_authority)")
endif()

# The mutual-TLS client's kept connections (mtls_https_client.hpp): reuse
# per endpoint, the pool's bounds, certificate rotation, and a connection
# the server closes or is closing, against the core HTTPS server and a
# scripted plaintext one.
if(TARGET certificate_authority)
    add_executable(mtls_https_client_test mtls_https_client_test.cpp)
    target_link_libraries(mtls_https_client_test PRIVATE
        Boost::unit_test_framework
        certificate_authority
        OpenSSL::SSL
        OpenSSL::Crypto
        Threads::Threads
    )
    target_compile_features(mtls_https_client_test PRIVATE cxx_std_23)
    add_test(NAME mtls_https_client_test COMMAND mtls_https_client_test)
    set_tests_properties(mtls_https_client_test PROPERTIES
        TIMEOUT 60
        LABELS "unit;https"
    )
else()
    message(STATUS "mtls_https_client_test: skipped (requires certificate_authority)")
endif()

# HTTP/2 in the core HTTPS server (h2_server_session.hpp; Kinesis task 13):
# h2c and h2 over TLS, multiplexing, streamed bodies, resets and shutdown,
# driven by the nghttp2 client in h2_test_client.hpp.
if(TARGET certificate_authority AND TARGET kythira_nghttp2)
    add_executable(h2_server_test h2_server_test.cpp)
    target_link_libraries(h2_server_test PRIVATE
        Boost::unit_test_framework
        certificate_authority
        kythira_nghttp2
        OpenSSL::SSL
        OpenSSL::Crypto
        Threads::Threads
    )
    target_compile_features(h2_server_test PRIVATE cxx_std_23)
    add_test(NAME h2_server_test COMMAND h2_server_test)
    set_tests_properties(h2_server_test PROPERTIES
        TIMEOUT 60
        LABELS "unit;https"
    )
else()
    message(STATUS "h2_server_test: skipped (requires certificate_authority and nghttp2)")
endif()

# Guarded on httplib_FOUND: acme_test_server.hpp (this trio's shared mock
# ACME server) uses httplib directly, and these three were previously
# unconditional here even though every other httplib::httplib-using target
# in this file guards on it. Surfaced by the minimal in-container CMake
# configure docker/chaos_node/Dockerfile uses (no vcpkg, chaos_node target
# only), where httplib is unavailable.
if(httplib_FOUND)
add_executable(acme_test_server_unit_test acme_test_server_unit_test.cpp)
target_link_libraries(acme_test_server_unit_test PRIVATE
    certificate_authority   # transitively brings in KYTHIRA_HAS_LDNS via network_simulator, when libldns is found
    Boost::unit_test_framework
    OpenSSL::SSL
    OpenSSL::Crypto
    httplib::httplib
    boost_json
)
target_compile_features(acme_test_server_unit_test PRIVATE cxx_std_23)
add_test(NAME acme_test_server_unit_test COMMAND acme_test_server_unit_test)
set_tests_properties(acme_test_server_unit_test PROPERTIES
    TIMEOUT 60
    LABELS "unit;certificate_authority;ca;acme;test_server"
)

add_executable(acme_certificate_provider_test acme_certificate_provider_test.cpp)
target_link_libraries(acme_certificate_provider_test PRIVATE
    certificate_authority   # transitively brings in KYTHIRA_HAS_LDNS via network_simulator, when libldns is found
    Boost::unit_test_framework
    OpenSSL::SSL
    OpenSSL::Crypto
    httplib::httplib
    boost_json
)
target_compile_features(acme_certificate_provider_test PRIVATE cxx_std_23)
add_test(NAME acme_certificate_provider_test COMMAND acme_certificate_provider_test)
set_tests_properties(acme_certificate_provider_test PROPERTIES
    TIMEOUT 90
    LABELS "integration;certificate_authority;ca;acme;provider"
)

add_executable(acme_identifier_type_test acme_identifier_type_test.cpp)
target_link_libraries(acme_identifier_type_test PRIVATE
    certificate_authority   # transitively brings in KYTHIRA_HAS_LDNS via network_simulator, when libldns is found
    Boost::unit_test_framework
    OpenSSL::SSL
    OpenSSL::Crypto
    httplib::httplib
    boost_json
)
target_compile_features(acme_identifier_type_test PRIVATE cxx_std_23)
add_test(NAME acme_identifier_type_test COMMAND acme_identifier_type_test)
set_tests_properties(acme_identifier_type_test PROPERTIES
    TIMEOUT 90
    LABELS "integration;certificate_authority;ca;acme;provider"
)

# DNS discovery and ACME dns-01 against a real BIND 9 server. Registered only
# when both libldns and named are present; scripts/dns-test-server.sh starts
# a throwaway named on 127.0.0.1:KYTHIRA_DNS_TEST_PORT as a CTest fixture and
# stops it afterwards, so `ctest` alone runs it with no setup by hand. The
# test fails rather than skips without that fixture.
if(LIBLDNS_FOUND)
    find_program(KYTHIRA_NAMED_EXECUTABLE named PATHS /usr/sbin /usr/local/sbin)
endif()
if(LIBLDNS_FOUND AND KYTHIRA_NAMED_EXECUTABLE)
    set(KYTHIRA_DNS_TEST_PORT 15353 CACHE STRING
        "Loopback UDP/TCP port for the BIND fixture used by dns_discovery_bind_integration_test")
    set(_dns_test_state_dir "${CMAKE_CURRENT_BINARY_DIR}/dns-test-server")

    add_executable(dns_discovery_bind_integration_test dns_discovery_bind_integration_test.cpp)
    target_link_libraries(dns_discovery_bind_integration_test PRIVATE
        certificate_authority
        Boost::unit_test_framework
        OpenSSL::SSL
        OpenSSL::Crypto
        httplib::httplib
        boost_json
        ${LIBLDNS_LIBRARIES}
    )
    target_include_directories(dns_discovery_bind_integration_test PRIVATE ${LIBLDNS_INCLUDE_DIRS})
    target_compile_features(dns_discovery_bind_integration_test PRIVATE cxx_std_23)

    add_test(NAME dns_bind_fixture_start
        COMMAND "${CMAKE_SOURCE_DIR}/scripts/dns-test-server.sh" start
                "${_dns_test_state_dir}" ${KYTHIRA_DNS_TEST_PORT} "${KYTHIRA_NAMED_EXECUTABLE}")
    add_test(NAME dns_bind_fixture_stop
        COMMAND "${CMAKE_SOURCE_DIR}/scripts/dns-test-server.sh" stop "${_dns_test_state_dir}")
    add_test(NAME dns_discovery_bind_integration_test COMMAND dns_discovery_bind_integration_test)
    set_tests_properties(dns_bind_fixture_start PROPERTIES
        FIXTURES_SETUP dns_bind TIMEOUT 30 LABELS "integration;dns")
    set_tests_properties(dns_bind_fixture_stop PROPERTIES
        FIXTURES_CLEANUP dns_bind TIMEOUT 30 LABELS "integration;dns")
    set_tests_properties(dns_discovery_bind_integration_test PROPERTIES
        FIXTURES_REQUIRED dns_bind
        ENVIRONMENT "KYTHIRA_DNS_TEST_PORT=${KYTHIRA_DNS_TEST_PORT};KYTHIRA_DNS_TEST_STATE_DIR=${_dns_test_state_dir}"
        TIMEOUT 120
        LABELS "integration;dns;peer_discovery;acme"
    )
elseif(LIBLDNS_FOUND)
    message(STATUS "named not found — dns_discovery_bind_integration_test will not be built")
endif()
endif()

# ── ca-cluster-rpc-mtls (.kiro/specs/ca-cluster-rpc-mtls/) ──────────────────
# tls_tcp_rpc_unit_test/tls_tcp_rpc_integration_test exercise
# include/raft/tls_tcp_rpc.hpp directly (no ca_cluster_node subprocess
# needed) so they only require certificate_authority, already satisfied by
# this enclosing if(TARGET certificate_authority) block. Deliberately placed
# BEFORE the if(TARGET ca_service) block below: ca_service (and therefore
# ca_cluster_node) is unavailable under coverage builds (ENABLE_COVERAGE
# disables both cmd/ca_service and cmd/ca_cluster_node subdirectories), and
# nesting these two here would silently drop them — and all coverage of
# tls_tcp_rpc.hpp — from every coverage build.

# tls_tcp_rpc.hpp and ca_bootstrap_client.hpp use httplib's TLS API and
# ca_http_helpers.hpp's TLS-only helpers, so these three need
# CONFIG_HTTP_TRANSPORT_TLS (absent under minimal_defconfig).
if(KYTHIRA_HTTP_TLS)
add_executable(tls_tcp_rpc_unit_test tls_tcp_rpc_unit_test.cpp)
target_link_libraries(tls_tcp_rpc_unit_test PRIVATE
    certificate_authority
    Boost::unit_test_framework
    OpenSSL::SSL
    OpenSSL::Crypto
)
target_compile_features(tls_tcp_rpc_unit_test PRIVATE cxx_std_23)
add_test(NAME tls_tcp_rpc_unit_test COMMAND tls_tcp_rpc_unit_test)
set_tests_properties(tls_tcp_rpc_unit_test PROPERTIES
    TIMEOUT 60
    LABELS "unit;certificate_authority;ca;ca_cluster_node;rpc_tls"
)

add_executable(tls_tcp_rpc_integration_test tls_tcp_rpc_integration_test.cpp)
target_link_libraries(tls_tcp_rpc_integration_test PRIVATE
    certificate_authority
    Boost::unit_test_framework
    OpenSSL::SSL
    OpenSSL::Crypto
    boost_json
)
target_compile_features(tls_tcp_rpc_integration_test PRIVATE cxx_std_23)
add_test(NAME tls_tcp_rpc_integration_test COMMAND tls_tcp_rpc_integration_test)
set_tests_properties(tls_tcp_rpc_integration_test PROPERTIES
    TIMEOUT 90
    LABELS "integration;certificate_authority;ca;ca_cluster_node;rpc_tls"
)

# Textual and composite node ids over the same transport
# (.kiro/specs/cloud-composite-node-ids/ tasks 6.2, 6.3, 6.5).
add_executable(tls_tcp_rpc_textual_node_id_test tls_tcp_rpc_textual_node_id_test.cpp)
target_link_libraries(tls_tcp_rpc_textual_node_id_test PRIVATE
    certificate_authority
    Boost::unit_test_framework
    OpenSSL::SSL
    OpenSSL::Crypto
    boost_json
)
target_compile_features(tls_tcp_rpc_textual_node_id_test PRIVATE cxx_std_23)
add_test(NAME tls_tcp_rpc_textual_node_id_test COMMAND tls_tcp_rpc_textual_node_id_test)
set_tests_properties(tls_tcp_rpc_textual_node_id_test PROPERTIES
    TIMEOUT 90
    LABELS "integration;certificate_authority;ca;rpc_tls;composite_node_id"
)

add_executable(ca_issuance_hardening_unit_test ca_issuance_hardening_unit_test.cpp)
target_link_libraries(ca_issuance_hardening_unit_test PRIVATE
    certificate_authority
    Boost::unit_test_framework
    OpenSSL::SSL
    OpenSSL::Crypto
    boost_json
)
target_compile_features(ca_issuance_hardening_unit_test PRIVATE cxx_std_23)
add_test(NAME ca_issuance_hardening_unit_test COMMAND ca_issuance_hardening_unit_test)
set_tests_properties(ca_issuance_hardening_unit_test PROPERTIES
    TIMEOUT 60
    LABELS "unit;certificate_authority;ca;ca_cluster_node;rpc_tls"
)
endif()  # KYTHIRA_HTTP_TLS

if(TARGET ca_service)

# Needs CONFIG_HTTP_TRANSPORT_TLS: it talks to ca_service over HTTPS.
if(KYTHIRA_HTTP_TLS)
add_executable(ca_test_fixture_unit_test ca_test_fixture_unit_test.cpp)
target_link_libraries(ca_test_fixture_unit_test PRIVATE
    certificate_authority
    Boost::unit_test_framework
    OpenSSL::SSL
    OpenSSL::Crypto
    httplib::httplib
    boost_json
)
target_compile_definitions(ca_test_fixture_unit_test PRIVATE
    CA_SERVICE_PATH="$<TARGET_FILE:ca_service>"
)
add_dependencies(ca_test_fixture_unit_test ca_service)
target_compile_features(ca_test_fixture_unit_test PRIVATE cxx_std_23)
add_test(NAME ca_test_fixture_unit_test COMMAND ca_test_fixture_unit_test)
set_tests_properties(ca_test_fixture_unit_test PROPERTIES
    TIMEOUT 60
    LABELS "unit;certificate_authority;ca;fixture"
)
endif()  # KYTHIRA_HTTP_TLS

if(KYTHIRA_HTTP_TLS)
    add_executable(http_transport_reload_property_test http_transport_reload_property_test.cpp)
    target_link_libraries(http_transport_reload_property_test PRIVATE
        network_simulator
        Boost::unit_test_framework
        certificate_authority
        httplib::httplib
        boost_json
    )
    if(TARGET Folly::folly)
        target_link_libraries(http_transport_reload_property_test PRIVATE Folly::folly)
    endif()
    target_compile_features(http_transport_reload_property_test PRIVATE cxx_std_23)
    add_test(NAME http_transport_reload_property_test COMMAND http_transport_reload_property_test)
    set_tests_properties(http_transport_reload_property_test PROPERTIES
        TIMEOUT 60
        LABELS "property;ssl;http;transport;reload;ca"
    )
else()
    message(STATUS "http_transport_reload_property_test: skipped (requires CONFIG_HTTP_TRANSPORT_TLS)")
endif()

# Needs CONFIG_HTTP_TRANSPORT_TLS: it talks to ca_service over HTTPS.
if(KYTHIRA_HTTP_TLS)
add_executable(ca_service_serve_integration_test ca_service_serve_integration_test.cpp)
target_link_libraries(ca_service_serve_integration_test PRIVATE
    certificate_authority
    Boost::unit_test_framework
    OpenSSL::SSL
    OpenSSL::Crypto
    httplib::httplib
    boost_json
)
target_compile_definitions(ca_service_serve_integration_test PRIVATE
    CA_SERVICE_PATH="$<TARGET_FILE:ca_service>"
)
add_dependencies(ca_service_serve_integration_test ca_service)
target_compile_features(ca_service_serve_integration_test PRIVATE cxx_std_23)
add_test(NAME ca_service_serve_integration_test COMMAND ca_service_serve_integration_test)
set_tests_properties(ca_service_serve_integration_test PROPERTIES
    TIMEOUT 90
    LABELS "integration;certificate_authority;ca;ca_service;serve"
)
endif()  # KYTHIRA_HTTP_TLS

# Needs CONFIG_HTTP_TRANSPORT_TLS: it talks to ca_service over HTTPS.
if(KYTHIRA_HTTP_TLS)
add_executable(ca_bootstrap_client_test ca_bootstrap_client_test.cpp)
target_link_libraries(ca_bootstrap_client_test PRIVATE
    certificate_authority
    Boost::unit_test_framework
    OpenSSL::SSL
    OpenSSL::Crypto
    httplib::httplib
    boost_json
)
target_compile_definitions(ca_bootstrap_client_test PRIVATE
    CA_SERVICE_PATH="$<TARGET_FILE:ca_service>"
)
add_dependencies(ca_bootstrap_client_test ca_service)
target_compile_features(ca_bootstrap_client_test PRIVATE cxx_std_23)
add_test(NAME ca_bootstrap_client_test COMMAND ca_bootstrap_client_test)
set_tests_properties(ca_bootstrap_client_test PROPERTIES
    TIMEOUT 90
    LABELS "integration;certificate_authority;ca;ca_service;bootstrap"
)
endif()  # KYTHIRA_HTTP_TLS

if(TARGET ca_cluster_node)

add_executable(ca_cluster_node_test ca_cluster_node_test.cpp)
target_link_libraries(ca_cluster_node_test PRIVATE
    certificate_authority
    Boost::unit_test_framework
    OpenSSL::SSL
    OpenSSL::Crypto
    httplib::httplib
    boost_json
)
target_compile_definitions(ca_cluster_node_test PRIVATE
    CA_CLUSTER_NODE_PATH="$<TARGET_FILE:ca_cluster_node>"
    OIDC_PYJWT_SCRIPT="${CMAKE_CURRENT_SOURCE_DIR}/oidc_pyjwt_verify.py"
)
add_dependencies(ca_cluster_node_test ca_cluster_node)
target_compile_features(ca_cluster_node_test PRIVATE cxx_std_23)
add_test(NAME ca_cluster_node_test COMMAND ca_cluster_node_test)
set_tests_properties(ca_cluster_node_test PROPERTIES
    # This binary runs 4 Boost.Test cases sequentially in one process — the
    # per-case *boost::unit_test::timeout(...) markers (up to 450s each) sum
    # well past a single-test-scale ceiling, so the outer ctest TIMEOUT must
    # cover the whole suite, not one case.
    TIMEOUT 1800
    # Each test case brings up a real 3-node Raft cluster as 3 real
    # posix_spawn'd ca_cluster_node subprocesses plus this test process
    # itself, all doing real (150-300ms) election timing over loopback TCP.
    # Left free to run alongside the rest of the suite under `ctest -j`, CPU
    # contention on CI's 4-vCPU runners routinely delayed those timers enough
    # to flake — the test would retry/timeout waiting on elections that never
    # converge fast enough, sometimes running long enough to hit the TIMEOUT
    # above. PROCESSORS matches this to the runner's core count so ctest's
    # scheduler won't start other tests alongside it, without hard-serializing
    # the entire suite around it (RUN_SERIAL would do that unconditionally).
    PROCESSORS 4
    LABELS "integration;certificate_authority;ca;ca_cluster_node;raft;multi_node"
)

# IAM spec task 5: the real-cloud OIDC federation run
# (.github/workflows/oidc-federation.yml). One ca_cluster_node publishes its
# issuer documents to S3; the test exchanges its JWT with each configured
# cloud (AWS, GCP, Azure, Alibaba, OCI) and reads one object in each. Needs the AWS SDK with the S3 gate (the
# node's publisher and the AWS read); google-cloud-cpp storage adds the GCP
# read. Without KYTHIRA_OIDC_FED_ISSUER_URL it exits 77, which ctest reports
# as skipped, so a normal ctest run never touches a cloud.
if(AWSSDK_FOUND AND _KYTHIRA_GATE_AWS_S3_PERSISTENCE AND TARGET httplib::httplib)
    add_executable(oidc_federation_real_test oidc_federation_real_test.cpp)
    target_compile_definitions(oidc_federation_real_test PRIVATE
        KYTHIRA_HAS_AWS_SDK
        CA_CLUSTER_NODE_PATH="$<TARGET_FILE:ca_cluster_node>")
    target_link_libraries(oidc_federation_real_test PRIVATE
        certificate_authority
        Boost::unit_test_framework
        OpenSSL::SSL
        OpenSSL::Crypto
        httplib::httplib
        boost_json
        ${AWSSDK_LINK_LIBRARIES}
    )
    if(TARGET google-cloud-cpp::storage AND _KYTHIRA_GATE_GCP_STORAGE_PERSISTENCE)
        target_compile_definitions(oidc_federation_real_test PRIVATE KYTHIRA_HAS_GCP_STORAGE)
        target_link_libraries(oidc_federation_real_test PRIVATE google-cloud-cpp::storage)
    endif()
    # Azure, Alibaba and OCI legs (task 5's second half): each compiles in
    # when its client does, and a leg configured at run time against a
    # binary without it fails rather than skipping.
    if(azure-core-cpp_FOUND AND azure-identity-cpp_FOUND AND _KYTHIRA_GATE_AZURE_BLOB_PERSISTENCE)
        target_compile_definitions(oidc_federation_real_test PRIVATE KYTHIRA_HAS_AZURE_SDK)
        target_link_libraries(oidc_federation_real_test PRIVATE
            Azure::azure-core Azure::azure-identity)
    endif()
    if(KYTHIRA_ALIBABA_SHARED AND _KYTHIRA_GATE_ALIBABA_OSS_PERSISTENCE)
        target_compile_definitions(oidc_federation_real_test PRIVATE KYTHIRA_OIDC_FED_ALIBABA)
    endif()
    if(KYTHIRA_OCI_SHARED AND _KYTHIRA_GATE_OCI_OBJECT_PERSISTENCE)
        target_compile_definitions(oidc_federation_real_test PRIVATE KYTHIRA_OIDC_FED_OCI)
    endif()
    add_dependencies(oidc_federation_real_test ca_cluster_node)
    target_compile_features(oidc_federation_real_test PRIVATE cxx_std_23)
    add_test(NAME oidc_federation_real_test COMMAND oidc_federation_real_test)
    set_tests_properties(oidc_federation_real_test PROPERTIES
        SKIP_RETURN_CODE 77
        TIMEOUT 1000
        # slow: keeps it out of every default ctest run (ci.yml -LE), like
        # the other real-cloud tests, so its skip is never reported there.
        LABELS "real-cloud;oidc;iam;slow"
    )
endif()

add_executable(ca_cluster_node_rpc_tls_test ca_cluster_node_rpc_tls_test.cpp)
target_link_libraries(ca_cluster_node_rpc_tls_test PRIVATE
    certificate_authority
    Boost::unit_test_framework
    OpenSSL::SSL
    OpenSSL::Crypto
    httplib::httplib
    boost_json
)
target_compile_definitions(ca_cluster_node_rpc_tls_test PRIVATE
    CA_CLUSTER_NODE_PATH="$<TARGET_FILE:ca_cluster_node>"
)
add_dependencies(ca_cluster_node_rpc_tls_test ca_cluster_node)
target_compile_features(ca_cluster_node_rpc_tls_test PRIVATE cxx_std_23)
add_test(NAME ca_cluster_node_rpc_tls_test COMMAND ca_cluster_node_rpc_tls_test)
set_tests_properties(ca_cluster_node_rpc_tls_test PROPERTIES
    TIMEOUT 600
    PROCESSORS 4
    LABELS "integration;certificate_authority;ca;ca_cluster_node;raft;multi_node;rpc_tls"
)

add_executable(ca_cluster_node_rpc_tls_restart_test ca_cluster_node_rpc_tls_restart_test.cpp)
target_link_libraries(ca_cluster_node_rpc_tls_restart_test PRIVATE
    certificate_authority
    Boost::unit_test_framework
    OpenSSL::SSL
    OpenSSL::Crypto
    httplib::httplib
    boost_json
)
target_compile_definitions(ca_cluster_node_rpc_tls_restart_test PRIVATE
    CA_CLUSTER_NODE_PATH="$<TARGET_FILE:ca_cluster_node>"
)
add_dependencies(ca_cluster_node_rpc_tls_restart_test ca_cluster_node)
target_compile_features(ca_cluster_node_rpc_tls_restart_test PRIVATE cxx_std_23)
add_test(NAME ca_cluster_node_rpc_tls_restart_test COMMAND ca_cluster_node_rpc_tls_restart_test)
set_tests_properties(ca_cluster_node_rpc_tls_restart_test PROPERTIES
    TIMEOUT 600
    PROCESSORS 4
    LABELS "integration;certificate_authority;ca;ca_cluster_node;raft;multi_node;rpc_tls"
)

else()
    message(STATUS "ca_cluster_node not available — ca_cluster_node_test will not be built")
endif()

else()
    message(STATUS "ca_service not available — ca_test_fixture_unit_test / ca_service_serve_integration_test will not be built")
endif()

else()
    message(STATUS "OpenSSL not found — certificate_authority tests will not be built")
endif()

# ── AWS quorum manager tests (AWS SDK required) ───────────────────────────────

if(AWSSDK_FOUND)

# Unit tests — no live AWS required; fault-injection tests gated by FIU_ENABLE.
add_executable(aws_quorum_manager_unit_test aws_quorum_manager_unit_test.cpp)
target_link_libraries(aws_quorum_manager_unit_test PRIVATE
    network_simulator
    Boost::unit_test_framework
)
if(TARGET Folly::folly)
    target_link_libraries(aws_quorum_manager_unit_test PRIVATE Folly::folly)
endif()
if(FIU_FOUND)
    target_compile_definitions(aws_quorum_manager_unit_test PRIVATE FIU_ENABLE)
    target_link_libraries(aws_quorum_manager_unit_test PRIVATE ${FIU_LDFLAGS})
    target_include_directories(aws_quorum_manager_unit_test PRIVATE ${FIU_INCLUDE_DIRS})
endif()
target_compile_features(aws_quorum_manager_unit_test PRIVATE cxx_std_23)
add_test(NAME aws_quorum_manager_unit_test COMMAND aws_quorum_manager_unit_test)
set_tests_properties(aws_quorum_manager_unit_test PROPERTIES
    TIMEOUT 60
    LABELS "unit;raft;quorum;aws"
)

# Both AWS managers in composite, string and numeric id mode against a local
# fake of the EC2 and Auto Scaling query APIs (cloud-composite-node-ids
# Requirement 13.1): the ids that crashed the old stoull derivation, offline.
if(TARGET httplib::httplib)
    add_executable(aws_ec2_node_id_mock_test aws_ec2_node_id_mock_test.cpp)
    target_link_libraries(aws_ec2_node_id_mock_test PRIVATE
        network_simulator
        httplib::httplib
        Boost::unit_test_framework
    )
    if(TARGET Folly::folly)
        target_link_libraries(aws_ec2_node_id_mock_test PRIVATE Folly::folly)
    endif()
    target_compile_features(aws_ec2_node_id_mock_test PRIVATE cxx_std_23)
    add_test(NAME aws_ec2_node_id_mock_test COMMAND aws_ec2_node_id_mock_test)
    set_tests_properties(aws_ec2_node_id_mock_test PROPERTIES
        TIMEOUT 120
        LABELS "unit;raft;quorum;aws;node_id"
    )
else()
    message(STATUS "aws_ec2_node_id_mock_test: skipped (requires httplib for the local fake)")
endif()

# ASG timeout rollback and scale-in protection against in-process Auto
# Scaling/EC2 client doubles (.kiro/specs/group-scale-up-rollback/ task 6).
# No FIU: the constructor's group checks must run against the doubles.
add_executable(aws_asg_quorum_manager_mock_test aws_asg_quorum_manager_mock_test.cpp)
target_link_libraries(aws_asg_quorum_manager_mock_test PRIVATE
    network_simulator
    Boost::unit_test_framework
)
if(TARGET Folly::folly)
    target_link_libraries(aws_asg_quorum_manager_mock_test PRIVATE Folly::folly)
endif()
target_compile_features(aws_asg_quorum_manager_mock_test PRIVATE cxx_std_23)
add_test(NAME aws_asg_quorum_manager_mock_test COMMAND aws_asg_quorum_manager_mock_test)
set_tests_properties(aws_asg_quorum_manager_mock_test PROPERTIES
    TIMEOUT 120
    LABELS "unit;raft;quorum;aws"
)

# LocalStack integration tests — requires LocalStack running on localhost:4566.
add_executable(aws_quorum_manager_localstack_test aws_quorum_manager_localstack_test.cpp)
target_compile_definitions(aws_quorum_manager_localstack_test PRIVATE
    KYTHIRA_AWS_LOCALSTACK_TESTS
)
target_link_libraries(aws_quorum_manager_localstack_test PRIVATE
    network_simulator
    Boost::unit_test_framework
)
if(TARGET Folly::folly)
    target_link_libraries(aws_quorum_manager_localstack_test PRIVATE Folly::folly)
endif()
target_compile_features(aws_quorum_manager_localstack_test PRIVATE cxx_std_23)
add_test(NAME aws_quorum_manager_localstack_test COMMAND aws_quorum_manager_localstack_test)
set_tests_properties(aws_quorum_manager_localstack_test PROPERTIES
    TIMEOUT 300
    LABELS "integration;raft;quorum;aws;localstack;slow"
    # PreflightSkipFixture (a BOOST_GLOBAL_FIXTURE, registered first) exits
    # with this code before any Boost.Test case runs if LocalStack isn't
    # reachable, so ctest reports "Not Run" instead of "Failed" when this
    # environment isn't available.
    SKIP_RETURN_CODE 77
)

# LocalStack coverage for the EC2 tag-scan peer-discovery back-end
# (.kiro/specs/multi-machine-placement/ task 8). LocalStack rather than real
# EC2 because the subject is DescribeInstances filter syntax and tag round
# tripping, which a hand-written mock would get wrong in the same direction as
# the code under test. What LocalStack cannot check is IAM -- it authorises
# everything -- and the file says so.
add_executable(aws_ec2_peer_discovery_localstack_test
    aws_ec2_peer_discovery_localstack_test.cpp)
target_compile_definitions(aws_ec2_peer_discovery_localstack_test PRIVATE
    KYTHIRA_AWS_LOCALSTACK_TESTS
)
target_link_libraries(aws_ec2_peer_discovery_localstack_test PRIVATE
    network_simulator
    Boost::unit_test_framework
)
if(TARGET Folly::folly)
    target_link_libraries(aws_ec2_peer_discovery_localstack_test PRIVATE Folly::folly)
endif()
target_compile_features(aws_ec2_peer_discovery_localstack_test PRIVATE cxx_std_23)
add_test(NAME aws_ec2_peer_discovery_localstack_test
         COMMAND aws_ec2_peer_discovery_localstack_test)
set_tests_properties(aws_ec2_peer_discovery_localstack_test PROPERTIES
    TIMEOUT 300
    LABELS "integration;raft;discovery;aws;localstack;slow"
    SKIP_RETURN_CODE 77
)

# LocalStack coverage for the ca_cluster_node-specific 3-AZ topology shape
# (Requirement 17.12(b)) — see file header for what this does and doesn't
# re-test relative to aws_quorum_manager_localstack_test.cpp above.
add_executable(ca_cluster_node_localstack_test ca_cluster_node_localstack_test.cpp)
target_compile_definitions(ca_cluster_node_localstack_test PRIVATE
    KYTHIRA_AWS_LOCALSTACK_TESTS
)
target_link_libraries(ca_cluster_node_localstack_test PRIVATE
    network_simulator
    Boost::unit_test_framework
)
if(TARGET Folly::folly)
    target_link_libraries(ca_cluster_node_localstack_test PRIVATE Folly::folly)
endif()
target_compile_features(ca_cluster_node_localstack_test PRIVATE cxx_std_23)
add_test(NAME ca_cluster_node_localstack_test COMMAND ca_cluster_node_localstack_test)
set_tests_properties(ca_cluster_node_localstack_test PROPERTIES
    TIMEOUT 300
    LABELS "integration;raft;quorum;aws;localstack;slow;ca;ca_cluster_node"
    SKIP_RETURN_CODE 77
)

# Real-AWS Auto Scaling coverage for aws_asg_quorum_manager
# (.kiro/specs/aws-asg-real-cloud-tests/). Outside the LIBSSH2_FOUND block on
# purpose: unlike its EC2 sibling this suite never connects to an instance.
# Same compile definition as the other real-EC2 binaries, so the workflow's
# existing real-EC2 build switch covers it, and the same preflight skip.
add_executable(aws_asg_quorum_manager_real_test aws_asg_quorum_manager_real_test.cpp)
target_compile_definitions(aws_asg_quorum_manager_real_test PRIVATE
    KYTHIRA_AWS_REAL_EC2_TESTS
)
target_link_libraries(aws_asg_quorum_manager_real_test PRIVATE
    network_simulator
    Boost::unit_test_framework
)
if(TARGET Folly::folly)
    target_link_libraries(aws_asg_quorum_manager_real_test PRIVATE Folly::folly)
endif()
target_compile_features(aws_asg_quorum_manager_real_test PRIVATE cxx_std_23)
add_test(NAME aws_asg_quorum_manager_real_test COMMAND aws_asg_quorum_manager_real_test)
set_tests_properties(aws_asg_quorum_manager_real_test PROPERTIES
    # Derived, not guessed (Requirement 1.3), and re-derived whenever a case
    # is added. ctest kills with SIGKILL on expiry, which runs no destructor
    # and strands whatever the in-flight case created, so this must exceed
    # the sum of the cases' own Boost timeouts rather than approximate it.
    # Per-case fixture setup and teardown run inside each case's Boost
    # timeout, so the sum already includes them. Each case's timeout is
    # teardown's 1455s worst case plus setup plus its own body.
    #   fixture_provisions_idle_ec2_health_groups   1800
    #   rejects_non_ec2_health_check                1800
    #   provision_node_increases_desired_capacity   2100
    #   assess_quorum_reports_live_nodes            2100
    #   assess_detects_stopped_instance             2400
    #   decommission_removes_instance               2400
    #   decommission_is_idempotent                  2700
    #   maintain_quorum_restores_full_cluster       2700
    #   multi_az_topology                           2400
    #   ----------------------------------------------------
    #   sum of case timeouts                       20400
    #   + process start, SDK init, cost summary      300
    #   = TIMEOUT                                  20700
    # That worst case (345 min) sits just under the 360-minute cap of
    # real-cloud-tests.yml's aws job, which also runs the other AWS suites.
    # Expected runs are far shorter: the budgets are dominated by
    # teardown's bounded waits, which a healthy run never exhausts. Spec
    # task 10 has to account for this when it wires the bundle in.
    TIMEOUT 20700
    LABELS "integration;raft;quorum;aws;real-ec2;asg;slow"
    # PreflightSkipFixture exits 77 before any case runs when no AWS region
    # is set, so ctest reports "Not Run" rather than "Failed".
    SKIP_RETURN_CODE 77
)

# Real-EC2 integration tests — requires AWS credentials + env vars.
if(LIBSSH2_FOUND)
add_executable(aws_quorum_manager_real_ec2_test aws_quorum_manager_real_ec2_test.cpp)
target_compile_definitions(aws_quorum_manager_real_ec2_test PRIVATE
    KYTHIRA_AWS_REAL_EC2_TESTS
    LIBSSH2_FOUND
)
target_link_libraries(aws_quorum_manager_real_ec2_test PRIVATE
    network_simulator
    Boost::unit_test_framework
    ${LIBSSH2_LIBRARIES}
)
if(TARGET Folly::folly)
    target_link_libraries(aws_quorum_manager_real_ec2_test PRIVATE Folly::folly)
endif()
target_include_directories(aws_quorum_manager_real_ec2_test PRIVATE
    ${LIBSSH2_INCLUDE_DIRS}
)
target_compile_features(aws_quorum_manager_real_ec2_test PRIVATE cxx_std_23)
add_test(NAME aws_quorum_manager_real_ec2_test COMMAND aws_quorum_manager_real_ec2_test)
set_tests_properties(aws_quorum_manager_real_ec2_test PROPERTIES
    # This single ctest invocation runs all 10 Boost.Test cases in the
    # binary sequentially; individual cases already carry their own
    # up-to-1200s Boost.Test timeouts (6 at 600s, 3 at 1200s, plus the
    # nine-node case at 1200s), and doc/aws_acm_pca_test_cost_estimate.md
    # estimates ~157 min for a full run. The previous 600s value could
    # never let more than the first case finish before ctest force-killed
    # the whole binary. 10800s (180 min) comfortably exceeds the sum of
    # every case's own worst-case timeout plus fixture setup/teardown
    # overhead, and matches real-cloud-tests.yml's own job-level
    # timeout-minutes: 180. Raised by 1500s (one case's bound) for
    # numeric_id_claim_skips_an_id_another_launch_holds.
    TIMEOUT 12300
    LABELS "integration;raft;quorum;aws;real-ec2;slow"
    # PreflightSkipFixture (a BOOST_GLOBAL_FIXTURE, registered first) exits
    # with this code before any Boost.Test case runs if
    # AWS_DEFAULT_REGION/AWS_REGION isn't set, so ctest reports "Not Run"
    # instead of "Failed" when this environment isn't available.
    SKIP_RETURN_CODE 77
)

# Real-EC2 coverage for the ca_cluster_node-specific 3-AZ deployment — see
# file header for what this verifies beyond aws_quorum_manager_real_ec2_test.cpp.
# certificate_authority (CSR generation) and boost_json (issuance request
# bodies): the case issues certificates before and after a node is lost.
if(TARGET certificate_authority)
add_executable(ca_cluster_node_real_ec2_test ca_cluster_node_real_ec2_test.cpp)
target_compile_definitions(ca_cluster_node_real_ec2_test PRIVATE
    KYTHIRA_AWS_REAL_EC2_TESTS
    LIBSSH2_FOUND
)
target_link_libraries(ca_cluster_node_real_ec2_test PRIVATE
    network_simulator
    certificate_authority
    boost_json
    Boost::unit_test_framework
    ${LIBSSH2_LIBRARIES}
)
if(TARGET Folly::folly)
    target_link_libraries(ca_cluster_node_real_ec2_test PRIVATE Folly::folly)
endif()
target_include_directories(ca_cluster_node_real_ec2_test PRIVATE
    ${LIBSSH2_INCLUDE_DIRS}
)
target_compile_features(ca_cluster_node_real_ec2_test PRIVATE cxx_std_23)
add_test(NAME ca_cluster_node_real_ec2_test COMMAND ca_cluster_node_real_ec2_test)
set_tests_properties(ca_cluster_node_real_ec2_test PROPERTIES
    # Matches the single case's own boost::unit_test::timeout(1800), which
    # already includes fixture setup and teardown. Raised from 900 when the
    # case grew from "the cluster forms" to the full task-31 failover
    # (terminate, same-AZ replacement, rejoin, leader rotation).
    TIMEOUT 1800
    LABELS "integration;raft;quorum;aws;real-ec2;slow;ca;ca_cluster_node"
    SKIP_RETURN_CODE 77
)
endif()  # TARGET certificate_authority

# Real-EC2 coverage for leader-driven liveness (aws-quorum-manager task 8):
# a chaos_node process killed on a still-running instance is detected by the
# Raft leader (quorum_peer_dead_after), which replaces, removes and
# terminates it — see the file header. Needs an AMI with chaos_node built
# with the AWS SDK and numeric node ids, and KYTHIRA_TEST_IAM_INSTANCE_PROFILE
# naming a profile with EC2 rights.
add_executable(aws_chaos_node_crash_real_ec2_test aws_chaos_node_crash_real_ec2_test.cpp)
target_compile_definitions(aws_chaos_node_crash_real_ec2_test PRIVATE
    KYTHIRA_AWS_REAL_EC2_TESTS
    LIBSSH2_FOUND
)
target_link_libraries(aws_chaos_node_crash_real_ec2_test PRIVATE
    network_simulator
    Boost::unit_test_framework
    ${LIBSSH2_LIBRARIES}
)
if(TARGET Folly::folly)
    target_link_libraries(aws_chaos_node_crash_real_ec2_test PRIVATE Folly::folly)
endif()
target_include_directories(aws_chaos_node_crash_real_ec2_test PRIVATE
    ${LIBSSH2_INCLUDE_DIRS}
)
target_compile_features(aws_chaos_node_crash_real_ec2_test PRIVATE cxx_std_23)
add_test(NAME aws_chaos_node_crash_real_ec2_test COMMAND aws_chaos_node_crash_real_ec2_test)
set_tests_properties(aws_chaos_node_crash_real_ec2_test PROPERTIES
    # Matches the single case's own boost::unit_test::timeout(3900), which
    # already includes fixture setup and teardown: the sum of the case's
    # bounded waits (launches, election, the 25-minute heal deadline,
    # catch-up, and teardown's terminate sweep, VPC wait and deletes). A
    # healthy run takes roughly fifteen minutes.
    TIMEOUT 3900
    LABELS "integration;raft;quorum;aws;real-ec2;slow;chaos_node"
    # PreflightSkipFixture exits 77 before any case runs when
    # KYTHIRA_EC2_TEST_AMI or KYTHIRA_TEST_IAM_INSTANCE_PROFILE is unset, so
    # ctest reports "Not Run" rather than "Failed".
    SKIP_RETURN_CODE 77
)

# Real-EC2 coverage for the RPC-TLS-enabled 3-AZ ca_cluster_node deployment
# (ca-cluster-rpc-mtls-real-aws spec) — see file header for what this
# verifies beyond ca_cluster_node_real_ec2_test.cpp's plain-TCP coverage.
# Needs certificate_authority (bootstrap-credential generation, CSR
# generation) and boost_json (certificate-issuance request bodies) in
# addition to the other real-EC2 tests' usual dependencies.
if(TARGET certificate_authority)
add_executable(ca_cluster_node_rpc_tls_real_ec2_test ca_cluster_node_rpc_tls_real_ec2_test.cpp)
target_compile_definitions(ca_cluster_node_rpc_tls_real_ec2_test PRIVATE
    KYTHIRA_AWS_REAL_EC2_TESTS
    LIBSSH2_FOUND
)
target_link_libraries(ca_cluster_node_rpc_tls_real_ec2_test PRIVATE
    network_simulator
    certificate_authority
    boost_json
    Boost::unit_test_framework
    ${LIBSSH2_LIBRARIES}
)
if(TARGET Folly::folly)
    target_link_libraries(ca_cluster_node_rpc_tls_real_ec2_test PRIVATE Folly::folly)
endif()
target_include_directories(ca_cluster_node_rpc_tls_real_ec2_test PRIVATE
    ${LIBSSH2_INCLUDE_DIRS}
)
target_compile_features(ca_cluster_node_rpc_tls_real_ec2_test PRIVATE cxx_std_23)
add_test(NAME ca_cluster_node_rpc_tls_real_ec2_test COMMAND ca_cluster_node_rpc_tls_real_ec2_test)
set_tests_properties(ca_cluster_node_rpc_tls_real_ec2_test PROPERTIES
    # Same class of mismatch as aws_quorum_manager_real_ec2_test above:
    # this binary runs 4 Boost.Test cases sequentially, each already
    # carrying its own boost::unit_test::timeout(1700), so the previous
    # 1800s outer value could never let more than the first case finish.
    # 9000s (150 min) covers the sum of all four cases' worst-case
    # timeouts (6800s) plus per-case fixture setup/teardown overhead.
    TIMEOUT 9000
    LABELS "integration;raft;quorum;aws;real-ec2;slow;ca;ca_cluster_node;rpc_tls"
    SKIP_RETURN_CODE 77
)
endif()  # TARGET certificate_authority

endif()  # LIBSSH2_FOUND

# Real-EC2 coverage for aws_ec2_quorum_manager's launch options: placement
# groups, spot vs on-demand, and provision-timeout cleanup (aws-quorum-manager
# Requirement 16.19 e-i, 18.10). Its own binary, with a lean fixture (no NAT
# gateway, bastion or key pair) and its own CI job, because the aws job's
# worst-case budget is already its full 360 minutes. No libssh2: nothing here
# connects to an instance.
add_executable(aws_ec2_launch_options_real_test aws_ec2_launch_options_real_test.cpp)
target_compile_definitions(aws_ec2_launch_options_real_test PRIVATE
    KYTHIRA_AWS_REAL_EC2_TESTS
)
target_link_libraries(aws_ec2_launch_options_real_test PRIVATE
    network_simulator
    Boost::unit_test_framework
)
if(TARGET Folly::folly)
    target_link_libraries(aws_ec2_launch_options_real_test PRIVATE Folly::folly)
endif()
target_compile_features(aws_ec2_launch_options_real_test PRIVATE cxx_std_23)
add_test(NAME aws_ec2_launch_options_real_test COMMAND aws_ec2_launch_options_real_test)
set_tests_properties(aws_ec2_launch_options_real_test PROPERTIES
    # Six cases at a 1500s Boost.Test timeout each (setup, two launches and a
    # 735s worst-case teardown), plus 300s of slack.
    TIMEOUT 9300
    LABELS "integration;raft;quorum;aws;real-ec2;slow"
    # PreflightSkipFixture exits 77 before any case runs when no AWS region
    # is set, so ctest reports "Not Run" instead of "Failed".
    SKIP_RETURN_CODE 77
)

endif()  # AWSSDK_FOUND

# ── aws_s3_client unit test (cloud object persistence, task 7) ────────────────
#
# Needs the AWS SDK's s3 component (already in the component list
# CMakeLists.txt:1072 resolves) and httplib for the local server the test points
# `endpoint_override` at. It links network_simulator because the
# encrypted-bucket cases (object-store-encrypted-bucket-checksums task 3) drive
# the persistence engine over the real client, and the engine's futures need
# Folly on the default backend; the test carries the usual folly::Init global
# fixture for that. KYTHIRA_HAS_AWS_SDK is still defined here explicitly so the
# target does not depend on how network_simulator's INTERFACE gets it.
if(AWSSDK_FOUND AND TARGET httplib::httplib AND _KYTHIRA_GATE_AWS_S3_PERSISTENCE)
    add_executable(aws_s3_client_unit_test aws_s3_client_unit_test.cpp)
    target_compile_definitions(aws_s3_client_unit_test PRIVATE KYTHIRA_HAS_AWS_SDK)
    target_link_libraries(aws_s3_client_unit_test PRIVATE
        Boost::unit_test_framework
        network_simulator
        httplib::httplib
        boost_json  # the web-identity cases (cloud_credential_exchange.hpp)
        ${AWSSDK_LINK_LIBRARIES}
    )
    target_include_directories(aws_s3_client_unit_test PRIVATE ${CMAKE_SOURCE_DIR}/include)
    target_compile_features(aws_s3_client_unit_test PRIVATE cxx_std_23)
    add_test(NAME aws_s3_client_unit_test COMMAND aws_s3_client_unit_test)
    set_tests_properties(aws_s3_client_unit_test PROPERTIES
        TIMEOUT 120
        LABELS "unit;aws;cloud;object-persistence"
    )
elseif(NOT _KYTHIRA_GATE_AWS_S3_PERSISTENCE)
    message(STATUS "aws_s3_client_unit_test: skipped (CONFIG_AWS_S3_PERSISTENCE disabled)")
elseif(NOT AWSSDK_FOUND)
    message(STATUS "aws_s3_client_unit_test: skipped (AWS SDK not found)")
else()
    message(STATUS "aws_s3_client_unit_test: skipped (requires httplib for the local mock server)")
endif()

# ── aws_acm_pca_provider tests (independent of the core AWS SDK component set) ─
if(_KYTHIRA_AWS_ACM_PCA_FOUND)

add_executable(aws_acm_pca_provider_unit_test aws_acm_pca_provider_unit_test.cpp)
target_link_libraries(aws_acm_pca_provider_unit_test PRIVATE
    network_simulator
    Boost::unit_test_framework
    aws-cpp-sdk-acm-pca
)
if(TARGET Folly::folly)
    target_link_libraries(aws_acm_pca_provider_unit_test PRIVATE Folly::folly)
endif()
if(FIU_FOUND)
    target_compile_definitions(aws_acm_pca_provider_unit_test PRIVATE FIU_ENABLE)
    target_link_libraries(aws_acm_pca_provider_unit_test PRIVATE ${FIU_LDFLAGS})
    target_include_directories(aws_acm_pca_provider_unit_test PRIVATE ${FIU_INCLUDE_DIRS})
endif()
target_compile_features(aws_acm_pca_provider_unit_test PRIVATE cxx_std_23)
add_test(NAME aws_acm_pca_provider_unit_test COMMAND aws_acm_pca_provider_unit_test)
set_tests_properties(aws_acm_pca_provider_unit_test PROPERTIES
    TIMEOUT 60
    # Without a region the SDK probes EC2 instance metadata for one, about
    # 10 s per client, so a developer profile with no region set blew the
    # timeout. The unit test never talks to AWS.
    ENVIRONMENT "AWS_EC2_METADATA_DISABLED=true"
    LABELS "unit;certificate_authority;ca;aws;acm-pca"
)

# LocalStack and real-AWS coverage (task 11). Both need certificate_authority
# for generate_key_and_csr(), and both are labelled slow so the default CI run
# skips them; each exits 77 (SKIP_RETURN_CODE) when its backend is absent.
if(TARGET certificate_authority)
    foreach(_acm_pca_test aws_acm_pca_provider_localstack_test aws_acm_pca_provider_real_test)
        add_executable(${_acm_pca_test} ${_acm_pca_test}.cpp)
        target_link_libraries(${_acm_pca_test} PRIVATE
            network_simulator
            certificate_authority
            Boost::unit_test_framework
            aws-cpp-sdk-acm-pca
        )
        if(TARGET Folly::folly)
            target_link_libraries(${_acm_pca_test} PRIVATE Folly::folly)
        endif()
        target_compile_features(${_acm_pca_test} PRIVATE cxx_std_23)
        add_test(NAME ${_acm_pca_test} COMMAND ${_acm_pca_test})
    endforeach()
    set_tests_properties(aws_acm_pca_provider_localstack_test PROPERTIES
        TIMEOUT 300
        LABELS "integration;certificate_authority;ca;aws;acm-pca;localstack;slow"
        SKIP_RETURN_CODE 77
    )
    # Opt-in, because it creates billable CAs: KYTHIRA_ACM_PCA_REAL_TESTS=1
    # (the suite creates and deletes its own two CAs) or
    # $KYTHIRA_TEST_ACM_PCA_ARN naming an existing one. The `real-acm-pca`
    # label is what Real Cloud Tests' acm-pca bundle selects.
    set_tests_properties(aws_acm_pca_provider_real_test PROPERTIES
        TIMEOUT 600
        LABELS "integration;certificate_authority;ca;aws;acm-pca;real-acm-pca;slow"
        SKIP_RETURN_CODE 77
    )
endif()

else()
    message(STATUS "AWS ACM Private CA SDK component not found — aws_acm_pca_provider_unit_test will not be built")
endif()

# ── GCP quorum manager tests ──────────────────────────────────────────────────
# Built unconditionally: the is_valid_gcp_label / is_valid_gcp_resource_name
# tests exercise gcp_client_config.hpp, which compiles with no SDK dependency,
# so this target gives real coverage even on a build without google-cloud-cpp.
# The construction/fault/pure-function suites are gated behind KYTHIRA_HAS_GCP_SDK
# (carried by network_simulator's INTERFACE definition when the compute
# components are present) and become skip-only when the SDK is absent.
add_executable(gcp_quorum_manager_unit_test gcp_quorum_manager_unit_test.cpp)
target_link_libraries(gcp_quorum_manager_unit_test PRIVATE
    network_simulator
    Boost::unit_test_framework
)
if(TARGET Folly::folly)
    target_link_libraries(gcp_quorum_manager_unit_test PRIVATE Folly::folly)
endif()
if(FIU_FOUND)
    target_compile_definitions(gcp_quorum_manager_unit_test PRIVATE FIU_ENABLE)
    target_link_libraries(gcp_quorum_manager_unit_test PRIVATE ${FIU_LDFLAGS})
    target_include_directories(gcp_quorum_manager_unit_test PRIVATE ${FIU_INCLUDE_DIRS})
endif()
target_compile_features(gcp_quorum_manager_unit_test PRIVATE cxx_std_23)
add_test(NAME gcp_quorum_manager_unit_test COMMAND gcp_quorum_manager_unit_test)
set_tests_properties(gcp_quorum_manager_unit_test PROPERTIES
    TIMEOUT 60
    LABELS "unit;gcp;quorum_manager"
)

# ── GCP Certificate Authority Service provider tests ──────────────────────────
if(_KYTHIRA_GCP_PRIVATECA_FOUND AND TARGET certificate_authority)
    add_executable(gcp_privateca_provider_unit_test gcp_privateca_provider_unit_test.cpp)
    # certificate_authority: the serial cases sign test certificates.
    target_link_libraries(gcp_privateca_provider_unit_test PRIVATE
        network_simulator
        certificate_authority
        Boost::unit_test_framework
    )
    if(TARGET Folly::folly)
        target_link_libraries(gcp_privateca_provider_unit_test PRIVATE Folly::folly)
    endif()
    if(FIU_FOUND)
        target_compile_definitions(gcp_privateca_provider_unit_test PRIVATE FIU_ENABLE)
        target_link_libraries(gcp_privateca_provider_unit_test PRIVATE ${FIU_LDFLAGS})
        target_include_directories(gcp_privateca_provider_unit_test PRIVATE ${FIU_INCLUDE_DIRS})
    endif()
    target_compile_features(gcp_privateca_provider_unit_test PRIVATE cxx_std_23)
    add_test(NAME gcp_privateca_provider_unit_test COMMAND gcp_privateca_provider_unit_test)
    set_tests_properties(gcp_privateca_provider_unit_test PROPERTIES
        TIMEOUT 60
        LABELS "unit;gcp;certificate_authority"
    )
else()
    message(STATUS "google-cloud-cpp privateca component (or certificate_authority target) not found — gcp_privateca_provider_unit_test will not be built")
endif()

# ── GCP real-cloud integration tests (opt-in: -DKYTHIRA_GCP_REAL_TESTS=ON) ────
# Excluded from the default ctest run via the `real-gce`/`real-privateca` labels
# and SKIP_RETURN_CODE 77 (the fixtures exit 77 when KYTHIRA_GCP_REAL_TESTS!=1 or
# the required env vars/credentials are absent, so ctest reports "Not Run"
# rather than "Failed"). Built only when the option is set, so ordinary CI
# builds don't pay to compile them. See .github/workflows/real-cloud-tests.yml.
# Declared, not just read, so scripts/check-build-config.py can tell this
# option apart from a misspelled or renamed one.
option(KYTHIRA_GCP_REAL_TESTS "Build the GCP real-cloud integration tests" OFF)
if(KYTHIRA_GCP_REAL_TESTS)
    add_executable(gcp_quorum_manager_real_gce_test gcp_quorum_manager_real_gce_test.cpp)
    target_link_libraries(gcp_quorum_manager_real_gce_test PRIVATE
        network_simulator
        Boost::unit_test_framework
    )
    if(TARGET Folly::folly)
        target_link_libraries(gcp_quorum_manager_real_gce_test PRIVATE Folly::folly)
    endif()
    target_compile_features(gcp_quorum_manager_real_gce_test PRIVATE cxx_std_23)
    add_test(NAME gcp_quorum_manager_real_gce_test COMMAND gcp_quorum_manager_real_gce_test)
    set_tests_properties(gcp_quorum_manager_real_gce_test PROPERTIES
        TIMEOUT 3600
        LABELS "integration;gcp;real-gce;slow"
        SKIP_RETURN_CODE 77
    )

    if(TARGET certificate_authority AND _KYTHIRA_GCP_PRIVATECA_FOUND)
        add_executable(gcp_privateca_provider_real_test gcp_privateca_provider_real_test.cpp)
        target_link_libraries(gcp_privateca_provider_real_test PRIVATE
            network_simulator
            certificate_authority
            Boost::unit_test_framework
        )
        if(TARGET Folly::folly)
            target_link_libraries(gcp_privateca_provider_real_test PRIVATE Folly::folly)
        endif()
        target_compile_features(gcp_privateca_provider_real_test PRIVATE cxx_std_23)
        add_test(NAME gcp_privateca_provider_real_test COMMAND gcp_privateca_provider_real_test)
        set_tests_properties(gcp_privateca_provider_real_test PROPERTIES
            TIMEOUT 900
            LABELS "integration;gcp;real-privateca;slow"
            SKIP_RETURN_CODE 77
        )
    endif()
endif()
# ── Azure quorum manager tests (Azure SDK for C++ required) ───────────────────
if(azure-core-cpp_FOUND AND azure-identity-cpp_FOUND)

add_executable(azure_quorum_manager_unit_test azure_quorum_manager_unit_test.cpp)
target_link_libraries(azure_quorum_manager_unit_test PRIVATE
    network_simulator
    Boost::unit_test_framework
    Azure::azure-core
    Azure::azure-identity
)
if(TARGET Folly::folly)
    target_link_libraries(azure_quorum_manager_unit_test PRIVATE Folly::folly)
endif()
if(FIU_FOUND)
    target_compile_definitions(azure_quorum_manager_unit_test PRIVATE FIU_ENABLE)
    target_link_libraries(azure_quorum_manager_unit_test PRIVATE ${FIU_LDFLAGS})
    target_include_directories(azure_quorum_manager_unit_test PRIVATE ${FIU_INCLUDE_DIRS})
endif()
target_compile_features(azure_quorum_manager_unit_test PRIVATE cxx_std_23)
add_test(NAME azure_quorum_manager_unit_test COMMAND azure_quorum_manager_unit_test)
set_tests_properties(azure_quorum_manager_unit_test PROPERTIES
    TIMEOUT 60
    LABELS "unit;raft;quorum;azure"
)

# VMSS timeout rollback and scale-in protection against an in-process ARM
# transport double (.kiro/specs/group-scale-up-rollback/ task 7). No FIU: the
# constructor's scale-set checks must run against the double.
add_executable(azure_vmss_quorum_manager_mock_test azure_vmss_quorum_manager_mock_test.cpp)
target_link_libraries(azure_vmss_quorum_manager_mock_test PRIVATE
    network_simulator
    Boost::unit_test_framework
    Azure::azure-core
    Azure::azure-identity
)
if(TARGET Folly::folly)
    target_link_libraries(azure_vmss_quorum_manager_mock_test PRIVATE Folly::folly)
endif()
target_compile_features(azure_vmss_quorum_manager_mock_test PRIVATE cxx_std_23)
add_test(NAME azure_vmss_quorum_manager_mock_test COMMAND azure_vmss_quorum_manager_mock_test)
set_tests_properties(azure_vmss_quorum_manager_mock_test PROPERTIES
    TIMEOUT 120
    LABELS "unit;raft;quorum;azure"
)

# Regression test for azure_vm_quorum_manager::poll_lro's per-request deadline.
#
# Its own target rather than a case inside azure_quorum_manager_unit_test because
# it drives a local httplib::SSLServer as an ARM test double and needs the
# certificate_authority fixture to issue its certificate -- neither of which that
# target links. TLS rather than plain HTTP because the managers authenticate with
# the SDK's BearerTokenAuthenticationPolicy, which refuses a non-HTTPS endpoint.
if(TARGET httplib::httplib AND TARGET OpenSSL::SSL AND TARGET certificate_authority)
    add_executable(azure_vm_quorum_manager_lro_timeout_test
        azure_vm_quorum_manager_lro_timeout_test.cpp)
    target_link_libraries(azure_vm_quorum_manager_lro_timeout_test PRIVATE
        network_simulator
        Boost::unit_test_framework
        Azure::azure-core
        Azure::azure-identity
        httplib::httplib
        OpenSSL::SSL
        OpenSSL::Crypto
        certificate_authority
    )
    if(TARGET Folly::folly)
        target_link_libraries(azure_vm_quorum_manager_lro_timeout_test PRIVATE Folly::folly)
    endif()
    if(TARGET boost_json)
        target_link_libraries(azure_vm_quorum_manager_lro_timeout_test PRIVATE boost_json)
    endif()
    target_compile_features(azure_vm_quorum_manager_lro_timeout_test PRIVATE cxx_std_23)
    add_test(NAME azure_vm_quorum_manager_lro_timeout_test
        COMMAND azure_vm_quorum_manager_lro_timeout_test)
    # Above the case's own 120s boost timeout, which is what must end the run if
    # the bound regresses -- a ctest kill here would prove nothing and leave no
    # failure to read.
    set_tests_properties(azure_vm_quorum_manager_lro_timeout_test PROPERTIES
        TIMEOUT 180
        LABELS "unit;raft;quorum;azure;ssl"
    )
else()
    message(STATUS "azure_vm_quorum_manager_lro_timeout_test: skipped "
        "(requires cpp-httplib, OpenSSL and certificate_authority)")
endif()

else()
    message(STATUS "Azure SDK not found — azure_quorum_manager_unit_test will not be built")
endif()

# ── azure_blob_client unit test (cloud object persistence, task 8) ────────────
#
# Needs azure-core/azure-identity for the TokenCredential chain the client takes
# its bearer token from, httplib for both the transport and the local server the
# test points endpoint_override at, and OpenSSL for the Content-MD5 digest.
# Deliberately does NOT link network_simulator: this client uses no futures, so
# linking it would pull folly in and force a folly::init fixture for nothing —
# which means KYTHIRA_HAS_AZURE_SDK has to be defined here, since it normally
# arrives on that INTERFACE.
if(azure-core-cpp_FOUND AND azure-identity-cpp_FOUND AND TARGET httplib::httplib
   AND TARGET OpenSSL::SSL AND _KYTHIRA_GATE_AZURE_BLOB_PERSISTENCE)
    add_executable(azure_blob_client_unit_test azure_blob_client_unit_test.cpp)
    target_compile_definitions(azure_blob_client_unit_test PRIVATE KYTHIRA_HAS_AZURE_SDK)
    target_link_libraries(azure_blob_client_unit_test PRIVATE
        Boost::unit_test_framework
        httplib::httplib
        OpenSSL::SSL
        OpenSSL::Crypto
        Azure::azure-core
        Azure::azure-identity
        boost_json
    )
    target_include_directories(azure_blob_client_unit_test PRIVATE ${CMAKE_SOURCE_DIR}/include)
    target_compile_features(azure_blob_client_unit_test PRIVATE cxx_std_23)
    add_test(NAME azure_blob_client_unit_test COMMAND azure_blob_client_unit_test)
    set_tests_properties(azure_blob_client_unit_test PROPERTIES
        TIMEOUT 120
        LABELS "unit;azure;cloud;object-persistence"
    )
elseif(NOT _KYTHIRA_GATE_AZURE_BLOB_PERSISTENCE)
    message(STATUS "azure_blob_client_unit_test: skipped (CONFIG_AZURE_BLOB_PERSISTENCE disabled)")
else()
    message(STATUS "azure_blob_client_unit_test: skipped (needs the Azure SDK, httplib and OpenSSL)")
endif()

# ── gcp_gcs_client unit test (cloud object persistence, task 9) ───────────────
#
# Needs google-cloud-cpp's storage component and httplib for the local server
# the test points `endpoint_override` at. Deliberately does NOT link
# network_simulator: this client uses no futures, so linking it would pull folly
# in and force a folly::init fixture for nothing — which means
# KYTHIRA_HAS_GCP_STORAGE has to be defined here, since it normally arrives on
# that INTERFACE.
#
# OpenSSL is for the *test*, not the client: each case authenticates with a
# throwaway service account whose RSA key is generated at run time, because
# google-cloud-cpp turns a service account into a locally-signed JWT and so
# needs no network — and because a private key committed to the tree would be a
# secret-scanner finding however clearly it were labelled a fixture.
#
# Gated on the imported target rather than on _KYTHIRA_GCP_STORAGE_FOUND: that
# variable is not visible in this directory scope, and the target is, since
# imported targets from find_package are global.
if(TARGET google-cloud-cpp::storage AND TARGET httplib::httplib AND TARGET OpenSSL::Crypto
   AND _KYTHIRA_GATE_GCP_STORAGE_PERSISTENCE)
    add_executable(gcp_gcs_client_unit_test gcp_gcs_client_unit_test.cpp)
    target_compile_definitions(gcp_gcs_client_unit_test PRIVATE KYTHIRA_HAS_GCP_STORAGE)
    target_link_libraries(gcp_gcs_client_unit_test PRIVATE
        Boost::unit_test_framework
        httplib::httplib
        google-cloud-cpp::storage
        OpenSSL::Crypto
        boost_json  # the workload-identity case (cloud_credential_exchange.hpp)
    )
    target_include_directories(gcp_gcs_client_unit_test PRIVATE ${CMAKE_SOURCE_DIR}/include)
    target_compile_features(gcp_gcs_client_unit_test PRIVATE cxx_std_23)
    add_test(NAME gcp_gcs_client_unit_test COMMAND gcp_gcs_client_unit_test)
    set_tests_properties(gcp_gcs_client_unit_test PROPERTIES
        TIMEOUT 120
        LABELS "unit;gcp;cloud;object-persistence"
    )
elseif(NOT _KYTHIRA_GATE_GCP_STORAGE_PERSISTENCE)
    message(STATUS "gcp_gcs_client_unit_test: skipped (CONFIG_GCP_STORAGE_PERSISTENCE disabled)")
elseif(NOT TARGET google-cloud-cpp::storage)
    message(STATUS "gcp_gcs_client_unit_test: skipped "
        "(google-cloud-cpp storage not found — configure with --x-feature=gcp)")
else()
    message(STATUS "gcp_gcs_client_unit_test: skipped "
        "(requires httplib for the local mock server and OpenSSL for the test service account)")
endif()

# ── azure_key_vault_ca_provider tests (independent of the core Azure SDK) ────
if(azure-security-keyvault-keys-cpp_FOUND AND TARGET certificate_authority)

add_executable(azure_key_vault_ca_provider_unit_test azure_key_vault_ca_provider_unit_test.cpp)
target_link_libraries(azure_key_vault_ca_provider_unit_test PRIVATE
    network_simulator
    certificate_authority
    Boost::unit_test_framework
    Azure::azure-security-keyvault-keys
)
if(TARGET Folly::folly)
    target_link_libraries(azure_key_vault_ca_provider_unit_test PRIVATE Folly::folly)
endif()
if(FIU_FOUND)
    target_compile_definitions(azure_key_vault_ca_provider_unit_test PRIVATE FIU_ENABLE)
    target_link_libraries(azure_key_vault_ca_provider_unit_test PRIVATE ${FIU_LDFLAGS})
    target_include_directories(azure_key_vault_ca_provider_unit_test PRIVATE ${FIU_INCLUDE_DIRS})
endif()
target_compile_features(azure_key_vault_ca_provider_unit_test PRIVATE cxx_std_23)
add_test(NAME azure_key_vault_ca_provider_unit_test COMMAND azure_key_vault_ca_provider_unit_test)
set_tests_properties(azure_key_vault_ca_provider_unit_test PROPERTIES
    TIMEOUT 60
    LABELS "unit;certificate_authority;ca;azure;keyvault"
)

else()
    message(STATUS "Azure Key Vault Keys SDK (or certificate_authority target) not found — azure_key_vault_ca_provider_unit_test will not be built")
endif()

# ── Azure spot-first launch escalation (offline) ──────────────────────────────
# Exercises the pure half of tests/azure_real_test_support.hpp: Retail Prices /
# Microsoft.Compute/skus parsing, ladder ranking, the capacity-vs-fatal error
# classifier, and the escalation walk. Deliberately links neither the Azure SDK
# nor network_simulator, so KYTHIRA_HAS_AZURE_SDK stays undefined and the
# header's live-fetch half is not compiled — this runs on every build leg with
# no credentials, no subscription, and no VMs.
add_executable(azure_spot_escalation_test azure_spot_escalation_test.cpp)
target_link_libraries(azure_spot_escalation_test PRIVATE
    Boost::unit_test_framework
    Boost::json
)
target_include_directories(azure_spot_escalation_test PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_SOURCE_DIR}/include
)
target_compile_features(azure_spot_escalation_test PRIVATE cxx_std_23)
add_test(NAME azure_spot_escalation_test COMMAND azure_spot_escalation_test)
set_tests_properties(azure_spot_escalation_test PROPERTIES
    TIMEOUT 60
    LABELS "unit;azure;quorum"
)

# ── GCP spot-first launch escalation (offline) ────────────────────────────────
# Exercises the pure half of tests/gcp_real_gce_test_support.hpp: machine-type
# eligibility, (machine_type x zone) ladder ranking, the capacity-vs-fatal error
# classifier, and the escalation walk. Links neither google-cloud-cpp nor
# network_simulator, so it builds everywhere — which matters more here than for
# the other providers, since the compute component is absent from this repo's
# default vcpkg install and gcp_quorum_manager_real_gce_test therefore does not
# compile in most environments at all.
add_executable(gcp_spot_escalation_test gcp_spot_escalation_test.cpp)
target_link_libraries(gcp_spot_escalation_test PRIVATE Boost::unit_test_framework)
target_include_directories(gcp_spot_escalation_test PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_SOURCE_DIR}/include
)
target_compile_features(gcp_spot_escalation_test PRIVATE cxx_std_23)
add_test(NAME gcp_spot_escalation_test COMMAND gcp_spot_escalation_test)
set_tests_properties(gcp_spot_escalation_test PROPERTIES
    TIMEOUT 60
    LABELS "unit;gcp;quorum"
)

# ── Real-Azure integration tests ──────────────────────────────────────────────
# Both binaries below always compile (when their respective SDK component is
# found) regardless of KYTHIRA_AZURE_REAL_TESTS — each falls back to a
# trivial compile-only stub Boost.Test case when the option is OFF (the
# default), matching this spec's tasks.md verification requirement. Only
# add_test() is conditional on the option, so a default `ctest` run never
# depends on real Azure credentials.
if(azure-core-cpp_FOUND AND azure-identity-cpp_FOUND)

add_executable(azure_quorum_manager_real_test azure_quorum_manager_real_test.cpp)
target_link_libraries(azure_quorum_manager_real_test PRIVATE
    network_simulator
    Boost::unit_test_framework
    Azure::azure-core
    Azure::azure-identity
)
if(TARGET Folly::folly)
    target_link_libraries(azure_quorum_manager_real_test PRIVATE Folly::folly)
endif()
if(FIU_FOUND)
    target_compile_definitions(azure_quorum_manager_real_test PRIVATE FIU_ENABLE)
    target_link_libraries(azure_quorum_manager_real_test PRIVATE ${FIU_LDFLAGS})
    target_include_directories(azure_quorum_manager_real_test PRIVATE ${FIU_INCLUDE_DIRS})
endif()
target_compile_features(azure_quorum_manager_real_test PRIVATE cxx_std_23)
if(KYTHIRA_AZURE_REAL_TESTS)
    target_compile_definitions(azure_quorum_manager_real_test PRIVATE KYTHIRA_AZURE_REAL_TESTS)
    add_test(NAME azure_quorum_manager_real_test COMMAND azure_quorum_manager_real_test)
    set_tests_properties(azure_quorum_manager_real_test PROPERTIES
        # Derived, the way aws_quorum_manager_real_ec2_test's is: the sum of
        # every case's own boost::unit_test::timeout plus fixture overhead.
        # The 15 cases declare 12900s between them (215 min); 13800s adds 15
        # min for binary start, preflight and per-case fixture setup/teardown
        # (measured at 46s from process start to the first case's output on run
        # 36426191450). It sits inside the azure job's timeout-minutes: 360,
        # which the build and the key-vault and object-persistence bundles
        # share.
        #
        # This value only has to exceed that sum. It must never sit below it:
        # ctest kills on timeout with SIGKILL, which no handler can catch, so
        # the fixture destructor never runs and every VM the in-flight case
        # created is stranded and billing. That is exactly what happened under
        # the previous TIMEOUT 600 — which could not even cover the first few
        # of 15 cases, the same mistake aws_quorum_manager_real_ec2_test's
        # comment above records having made and fixed.
        #
        # Measured on run 36426191450: start 13:18:01Z, three completed cases
        # swept their own VMs correctly at 13:18:47/13:18:55/13:21:58 — the
        # teardown was never the defect — then ctest killed the binary at
        # 600.08s with a case mid-flight, and its three VMs billed 25.5h
        # on-demand ($10.70 via Cost Management) before anyone looked.
        #
        # The per-case timeouts are the real fix. Boost raises them via SIGALRM
        # inside the process, so the case ends through Boost's own path and the
        # fixture destructor still runs; the support header's signal handler
        # deliberately covers SIGTERM/SIGINT/SIGHUP/SIGQUIT for the same reason
        # but cannot cover SIGKILL. One slow case can now fail alone instead of
        # taking the whole binary, and the leak needs a case to outrun its own
        # bound rather than merely to be slow.
        #
        # 14400: 13800 plus the 600s bound of numeric_id_claim_skips_a_taken_name.
        TIMEOUT 14400
        LABELS "integration;azure;real-azure;slow"
    )
endif()

else()
    message(STATUS "Azure SDK not found — azure_quorum_manager_real_test will not be built")
endif()

if(azure-security-keyvault-keys-cpp_FOUND AND TARGET certificate_authority)

add_executable(azure_key_vault_ca_provider_real_test azure_key_vault_ca_provider_real_test.cpp)
target_link_libraries(azure_key_vault_ca_provider_real_test PRIVATE
    network_simulator
    certificate_authority
    Boost::unit_test_framework
    Azure::azure-security-keyvault-keys
)
if(TARGET Folly::folly)
    target_link_libraries(azure_key_vault_ca_provider_real_test PRIVATE Folly::folly)
endif()
if(FIU_FOUND)
    target_compile_definitions(azure_key_vault_ca_provider_real_test PRIVATE FIU_ENABLE)
    target_link_libraries(azure_key_vault_ca_provider_real_test PRIVATE ${FIU_LDFLAGS})
    target_include_directories(azure_key_vault_ca_provider_real_test PRIVATE ${FIU_INCLUDE_DIRS})
endif()
target_compile_features(azure_key_vault_ca_provider_real_test PRIVATE cxx_std_23)
if(KYTHIRA_AZURE_REAL_TESTS)
    target_compile_definitions(azure_key_vault_ca_provider_real_test PRIVATE KYTHIRA_AZURE_REAL_TESTS)
    add_test(NAME azure_key_vault_ca_provider_real_test COMMAND azure_key_vault_ca_provider_real_test)
    set_tests_properties(azure_key_vault_ca_provider_real_test PROPERTIES
        # Derived, like azure_quorum_manager_real_test's and for the same
        # reason: ctest kills on timeout with SIGKILL, which runs no destructor,
        # so a bound below the sum of the cases it has to cover turns a slow run
        # into a killed one. The flat 600 it replaces could not even cover the
        # single network case plus the binary's own start-up.
        #
        # Two cases compile in the real-Azure configuration:
        # sign_csr_against_real_vault (600s, the only one that reaches Key
        # Vault) and fault_points_short_circuit_before_network_call (60s, which
        # short-circuits before any network call and is FIU-gated). 660s
        # between them; 900 leaves 4 minutes for start-up and the provider's
        # credential chain. The two remaining cases are mutually exclusive
        # fallback guards for when the SDK or the real-test switch is absent —
        # neither compiles here and neither does any work.
        TIMEOUT 900
        LABELS "integration;azure;real-azure;slow"
    )
endif()

else()
    message(STATUS "Azure Key Vault Keys SDK not found — azure_key_vault_ca_provider_real_test will not be built")
endif()

# ── stdexec-future-backend tests (.kiro/specs/stdexec-future-backend/) ───────
# Property 2 (Concept-Layer Folly Independence, Task 5/5.1) is not gated
# behind stdexec_FOUND: it verifies include/concepts/future.hpp itself
# never depends on Folly, a property that holds (or doesn't) regardless of
# whether the optional stdexec backend is available. Deliberately a raw
# add_executable rather than add_network_test/add_stdexec_test — both of
# those link network_simulator, which adds Folly's include directories to
# every target that uses it, defeating the point of this check.
add_executable(concepts_future_folly_independence_test concepts_future_folly_independence_test.cpp)
target_compile_features(concepts_future_folly_independence_test PRIVATE cxx_std_23)
add_test(NAME concepts_future_folly_independence_test COMMAND concepts_future_folly_independence_test)
set_tests_properties(concepts_future_folly_independence_test PROPERTIES
    LABELS "unit;concepts;folly-independence;stdexec;future-backend"
)

# The backend suites below need only their own backend: every source
# includes raft/future_stdexec.hpp or raft/future_boost.hpp (never the
# Folly-backed raft/future.hpp), and kythira_test_pch links Folly only when
# it exists. So they are registered outside the Folly gate, and a
# CONFIG_FOLLY=n build (ci.yml's no-folly job) tests the stdexec and Boost
# backends instead of skipping them. backend_selection_isolation_property_test
# reaches Folly only through raft/future_default.hpp's Folly fallback, which
# a Folly-free build never selects. The few tests that compare a backend
# against the Folly one stay inside the gate further down.
if(stdexec_FOUND)
    add_stdexec_test(single_shot_channel_property_test single_shot_channel_property_test.cpp)
    add_stdexec_test(stdexec_try_concept_compliance_property_test stdexec_try_concept_compliance_property_test.cpp)
    add_stdexec_test(stdexec_future_blocking_get_property_test stdexec_future_blocking_get_property_test.cpp)
    add_stdexec_test(stdexec_future_factory_property_test stdexec_future_factory_property_test.cpp)
    add_stdexec_test(stdexec_future_transformation_property_test stdexec_future_transformation_property_test.cpp)
    add_stdexec_test(stdexec_future_scheduling_property_test stdexec_future_scheduling_property_test.cpp)
    add_stdexec_test(stdexec_future_collector_property_test stdexec_future_collector_property_test.cpp)
    add_stdexec_test(stdexec_future_concept_compliance_property_test stdexec_future_concept_compliance_property_test.cpp)
    add_stdexec_test(stdexec_promise_concept_compliance_property_test stdexec_promise_concept_compliance_property_test.cpp)
    add_stdexec_test(stdexec_semi_promise_concept_compliance_property_test stdexec_semi_promise_concept_compliance_property_test.cpp)
    add_stdexec_test(stdexec_executor_concept_compliance_property_test stdexec_executor_concept_compliance_property_test.cpp)
    add_stdexec_test(stdexec_concept_wrappers_unit_test stdexec_concept_wrappers_unit_test.cpp)
    add_stdexec_test(backend_selection_isolation_property_test backend_selection_isolation_property_test.cpp)
endif()

# ── boost-future-backend (.kiro/specs/boost-future-backend/) ─────────────────
# Only present when the boost future backend was actually enabled at
# configure time (KYTHIRA_BUILD_BOOST_FUTURE_BACKEND or
# KYTHIRA_DEFAULT_FUTURE_BACKEND=boost, root CMakeLists.txt) — otherwise
# include/raft/future_boost.hpp's `#ifdef KYTHIRA_HAS_BOOST_FUTURE` guard
# makes the whole header a no-op and these test files would fail to
# compile (Try/Promise/Future/etc. wouldn't be defined).
if(KYTHIRA_BUILD_BOOST_FUTURE_BACKEND OR KYTHIRA_DEFAULT_FUTURE_BACKEND STREQUAL "boost")
    add_boost_future_test(boost_future_concept_compliance_property_test boost_future_concept_compliance_property_test.cpp)
    add_boost_future_test(boost_future_continuation_and_collector_property_test boost_future_continuation_and_collector_property_test.cpp)
endif()

# backend_non_interference_compile_fail_test (Property 14 / Property 11 —
# see the file's own top comment) is not gated behind stdexec_FOUND or the
# boost backend flag: raft/future_stdexec.hpp and raft/future_boost.hpp are
# both safe no-op headers when their respective backend isn't enabled, and
# the file's own #ifdef KYTHIRA_HAS_STDEXEC / KYTHIRA_HAS_BOOST_FUTURE
# guards make each backend-pair's checks compile away to nothing in that
# case. It does need Folly: every pair it checks has kythira::Future (the
# Folly backend) on one side. Links kythira_test_pch (not a raw
# add_executable like concepts_future_folly_independence_test above) since,
# unlike that check, this one needs Folly's real include directories. The
# three stdexec tests beside it compare the stdexec backend with the Folly
# one (folly::exception_wrapper, folly::Unit, kythira::FutureFactory).
if(TARGET Folly::folly)
    add_executable(backend_non_interference_compile_fail_test backend_non_interference_compile_fail_test.cpp)
    target_link_libraries(backend_non_interference_compile_fail_test PRIVATE kythira_test_pch)
    target_precompile_headers(backend_non_interference_compile_fail_test REUSE_FROM kythira_test_pch)
    add_test(NAME backend_non_interference_compile_fail_test COMMAND backend_non_interference_compile_fail_test)
    set_tests_properties(backend_non_interference_compile_fail_test PROPERTIES
        LABELS "unit;concepts;stdexec;boost-future;future-backend"
    )

    if(stdexec_FOUND)
        add_stdexec_test(cross_backend_concept_compliance_property_test cross_backend_concept_compliance_property_test.cpp)
        add_stdexec_test(stdexec_concept_wrappers_interoperability_property_test stdexec_concept_wrappers_interoperability_property_test.cpp)
        add_stdexec_test(unit_type_equivalence_property_test unit_type_equivalence_property_test.cpp)
    endif()
else()
    message(STATUS "backend_non_interference_compile_fail_test and the Folly-comparison stdexec tests: skipped (require Folly)")
endif()

# ── future-backend-performance-benchmark (.kiro/specs/future-backend-performance-benchmark/) ─
# Single binary rather than a second add_stdexec_test()-gated executable:
# the Folly-only sanity floors must still run when stdexec is unavailable,
# and both sets share ci_bench_config()/BOOST_TEST_MODULE, so the internal
# #if defined(KYTHIRA_HAS_STDEXEC) guard (design.md) avoids duplicating
# that shared setup across two binaries for no benefit.
if(TARGET Folly::folly)
    add_network_test(future_backend_benchmark_test future_backend_benchmark_test.cpp)
    set_tests_properties(future_backend_benchmark_test PROPERTIES
        LABELS "performance;benchmark;future-backend"
        TIMEOUT 120
    )
else()
    message(STATUS "future_backend_benchmark_test: skipped (requires Folly)")
endif()

# ── Chaos tests (libfiu required) ─────────────────────────────────────────────
# Outside the Folly gate: the suites run on whichever future backend the build
# picks, and chaos_test_types.hpp only calls folly::Init under Folly's.
add_subdirectory(chaos)

# ── Docker chaos tests (Boost + httplib required) ─────────────────────────────
# The harness and scenario tests use neither network_simulator nor Folly; the
# image targets that need chaos_node keep their own folly_FOUND guards inside.
add_subdirectory(docker_chaos)

# ── gRPC plaintext gate: target classification (.kiro/specs/grpc-plaintext-opt-in/)
# Deliberately outside the raft_grpc_transport gate below: raft/grpc_target.hpp
# is string parsing over net_bind.hpp and needs nothing from gRPC, so the rule
# that decides whether a plaintext client may dial a target is checked on
# every build leg, including those without gRPC installed.
add_executable(grpc_target_classification_unit_test grpc_target_classification_unit_test.cpp)
target_link_libraries(grpc_target_classification_unit_test PRIVATE Boost::unit_test_framework)
target_compile_features(grpc_target_classification_unit_test PRIVATE cxx_std_23)
add_test(NAME grpc_target_classification_unit_test COMMAND grpc_target_classification_unit_test)
set_tests_properties(grpc_target_classification_unit_test PROPERTIES
    TIMEOUT 60
    LABELS "unit;grpc;transport")

# ── gRPC transport tests (.kiro/specs/grpc-transport/) ───────────────────────
# Gated on the raft_grpc_transport target existing (i.e. gRPC/Protobuf were
# found and a future backend is available). When gRPC is absent these simply
# aren't registered, mirroring every other optional-dependency test block.
if(TARGET raft_grpc_transport)
    # Conversion round-trip + concept + exception-type checks: no live server,
    # links only the transport library.
    add_executable(grpc_transport_conversion_property_test
        grpc_transport_conversion_property_test.cpp)
    target_link_libraries(grpc_transport_conversion_property_test PRIVATE
        kythira_test_pch raft_grpc_transport)
    if(TARGET Folly::folly)
        target_link_libraries(grpc_transport_conversion_property_test PRIVATE Folly::folly)
    endif()
    target_precompile_headers(grpc_transport_conversion_property_test REUSE_FROM kythira_test_pch)
    add_test(NAME grpc_transport_conversion_property_test
        COMMAND grpc_transport_conversion_property_test)
    set_tests_properties(grpc_transport_conversion_property_test PROPERTIES
        LABELS "grpc;transport;property")

    # Composite node ids over gRPC (cloud-composite-node-ids task 6.4): the
    # dual uint64/NodeIdValue fields against a legacy schema rebuilt at run
    # time (rolling upgrade), and std::string / aws_ec2_node_id clients and
    # servers over loopback for every RPC.
    add_executable(grpc_textual_node_id_test grpc_textual_node_id_test.cpp)
    target_link_libraries(grpc_textual_node_id_test PRIVATE
        kythira_test_pch raft_grpc_transport)
    if(TARGET Folly::folly)
        target_link_libraries(grpc_textual_node_id_test PRIVATE Folly::folly)
    endif()
    target_precompile_headers(grpc_textual_node_id_test REUSE_FROM kythira_test_pch)
    add_test(NAME grpc_textual_node_id_test COMMAND grpc_textual_node_id_test)
    set_tests_properties(grpc_textual_node_id_test PROPERTIES
        LABELS "grpc;transport;integration;composite_node_id"
        TIMEOUT 120)

    # End-to-end integration: real client/server over loopback, insecure + mTLS.
    # Needs certificate_authority to mint short-lived test certificates rather
    # than checked-in fixtures (Requirement 19.6).
    if(TARGET certificate_authority)
        add_executable(grpc_transport_integration_test grpc_transport_integration_test.cpp)
        target_link_libraries(grpc_transport_integration_test PRIVATE
            kythira_test_pch raft_grpc_transport certificate_authority)
        if(TARGET Folly::folly)
            target_link_libraries(grpc_transport_integration_test PRIVATE Folly::folly)
        endif()
        target_precompile_headers(grpc_transport_integration_test REUSE_FROM kythira_test_pch)
        add_test(NAME grpc_transport_integration_test COMMAND grpc_transport_integration_test)
        set_tests_properties(grpc_transport_integration_test PROPERTIES
            LABELS "grpc;transport;integration"
            TIMEOUT 120)
    else()
        message(STATUS "grpc_transport_integration_test: skipped (requires certificate_authority)")
    endif()

    # TLS reload (.kiro/specs/grpc-tls-reload/): the bridge against a bare
    # grpc::Server, and reload end to end through grpc_server/grpc_client.
    # Both mint certificates with certificate_authority and observe what the
    # server presents through a raw OpenSSL handshake.
    if(TARGET certificate_authority)
        foreach(reload_test grpc_tls_bridge_test grpc_tls_reload_integration_test)
            add_executable(${reload_test} ${reload_test}.cpp)
            target_link_libraries(${reload_test} PRIVATE
                kythira_test_pch raft_grpc_transport certificate_authority)
            if(TARGET Folly::folly)
                target_link_libraries(${reload_test} PRIVATE Folly::folly)
            endif()
            target_precompile_headers(${reload_test} REUSE_FROM kythira_test_pch)
            add_test(NAME ${reload_test} COMMAND ${reload_test})
            set_tests_properties(${reload_test} PROPERTIES
                LABELS "grpc;transport;integration;tls_reload"
                TIMEOUT 180)
        endforeach()
    endif()
else()
    message(STATUS "gRPC transport tests: skipped (raft_grpc_transport target not available)")
endif()

# ── TLS material sources (.kiro/specs/grpc-tls-reload/, Requirements 5, 6) ──
# Transport-neutral, so registered outside the gRPC gate: they need only
# certificate_authority (and, for the issuing source, its provider concept).
if(TARGET certificate_authority)
    foreach(source_test tls_material_source_unit_test issuing_tls_material_source_unit_test
                        pem_chain_unit_test)
        add_executable(${source_test} ${source_test}.cpp)
        target_link_libraries(${source_test} PRIVATE
            certificate_authority Boost::unit_test_framework OpenSSL::SSL OpenSSL::Crypto)
        target_compile_features(${source_test} PRIVATE cxx_std_23)
        add_test(NAME ${source_test} COMMAND ${source_test})
        set_tests_properties(${source_test} PROPERTIES
            LABELS "unit;tls_reload;certificate_authority"
            TIMEOUT 120)
    endforeach()
endif()

# ── coap-transport-libnyoci spec: the alternate libnyoci-backed CoAP backend ──
# Both targets link `network_simulator`, which carries LIBNYOCI_AVAILABLE and
# libnyoci's include/link flags when the root probe found it (root
# CMakeLists.txt). Neither target is conditional on LIBNYOCI_FOUND: the adapter
# header keeps its full concept surface with or without the C library, so the
# conformance test's static_asserts stay meaningful in a default build and the
# integration test compiles down to a single "skipped" case (Requirement 7.5).
#
# These two are the only targets in the tree that must NOT also pull in
# raft/coap_transport.hpp -- <coap3/coap.h> and <libnyoci/libnyoci.h> cannot
# share a translation unit. That is a source-level constraint, enforced by the
# includes in the two .cpp files rather than by anything here.
# CONFIG_COAP_TRANSPORT=n means no CoAP target exists, so these are gated on the
# feature symbol rather than on Folly. They were gated on `TARGET Folly::folly`
# alone until August 10, 2026, which is why setting that symbol n produced a
# byte-identical build. The Folly conditions inside are a separate requirement,
# kept only on the tests whose source needs Folly.
#
# libnyoci itself is linked here, first, rather than through
# network_simulator: libnyoci.a and libcoap-3.a both define
# coap_insert_option, and only an archive order with libnyoci ahead of
# libcoap makes every linker (mold included) bind libnyoci's references to
# libnyoci's own copy without pulling libcoap's (root CMakeLists.txt,
# LIBNYOCI_FOUND block).
set(_kythira_libnyoci)
if(TARGET PkgConfig::LIBNYOCI)
    set(_kythira_libnyoci PkgConfig::LIBNYOCI)
endif()
if(KYTHIRA_BUILD_COAP_TRANSPORT)
    add_executable(coap_libnyoci_concept_conformance_test coap_libnyoci_concept_conformance_test.cpp)
    target_link_libraries(coap_libnyoci_concept_conformance_test PRIVATE
        ${_kythira_libnyoci}
        network_simulator
        Boost::unit_test_framework
        boost_json
    )
    if(TARGET Folly::folly)
        target_link_libraries(coap_libnyoci_concept_conformance_test PRIVATE Folly::folly)
    endif()
    target_compile_features(coap_libnyoci_concept_conformance_test PRIVATE cxx_std_23)
    add_test(NAME coap_libnyoci_concept_conformance_test
             COMMAND coap_libnyoci_concept_conformance_test)
    set_tests_properties(coap_libnyoci_concept_conformance_test PROPERTIES
        TIMEOUT 60 LABELS "coap;libnyoci;unit")

    # The pure helpers in libnyoci_detail: URI assembly, Uri-Path splitting, CoAP
    # unsigned option encoding, inner-request construction. They compile with or
    # without the backend, so this runs in every build -- which matters most for
    # build_request_uri, where getting the scheme wrong sends a DTLS client's
    # request in the clear.
    add_executable(coap_libnyoci_helpers_test coap_libnyoci_helpers_test.cpp)
    target_link_libraries(coap_libnyoci_helpers_test PRIVATE
        ${_kythira_libnyoci}
        network_simulator
        Boost::unit_test_framework
        boost_json
    )
    if(TARGET Folly::folly)
        target_link_libraries(coap_libnyoci_helpers_test PRIVATE Folly::folly)
    endif()
    target_compile_features(coap_libnyoci_helpers_test PRIVATE cxx_std_23)
    add_test(NAME coap_libnyoci_helpers_test COMMAND coap_libnyoci_helpers_test)
    set_tests_properties(coap_libnyoci_helpers_test PROPERTIES
        TIMEOUT 60 LABELS "coap;libnyoci;unit")

    # Real loopback sockets, so this one needs a generous CTest budget: the
    # block-wise case walks a couple of hundred bytes of JSON sixteen bytes at a
    # time, and the cancellation cases deliberately wait on peers that never
    # answer. The per-case boost::unit_test::timeout values inside the file are
    # what actually bound each test; TIMEOUT here must stay above their sum.
    add_executable(coap_libnyoci_integration_test coap_libnyoci_integration_test.cpp)
    target_link_libraries(coap_libnyoci_integration_test PRIVATE
        ${_kythira_libnyoci}
        network_simulator
        Boost::unit_test_framework
        boost_json
    )
    if(TARGET Folly::folly)
        target_link_libraries(coap_libnyoci_integration_test PRIVATE Folly::folly)
    endif()
    # SHA-256 for the format-1 InstallSnapshot case (format1_snapshot_transfer.hpp).
    target_link_libraries(coap_libnyoci_integration_test PRIVATE OpenSSL::Crypto)
    target_compile_features(coap_libnyoci_integration_test PRIVATE cxx_std_23)
    add_test(NAME coap_libnyoci_integration_test COMMAND coap_libnyoci_integration_test)
    set_tests_properties(coap_libnyoci_integration_test PROPERTIES
        TIMEOUT 600 LABELS "coap;libnyoci;integration")

    # DTLS over libnyoci's OpenSSL plugin (spec Task 5). Split from the integration
    # test because it needs OpenSSL directly, to generate the self-signed material
    # the PKI case loads. Real handshakes on loopback, so the budget is generous;
    # the PSK-mismatch case deliberately waits out a failed handshake.
    add_executable(coap_libnyoci_dtls_test coap_libnyoci_dtls_test.cpp)
    target_link_libraries(coap_libnyoci_dtls_test PRIVATE
        ${_kythira_libnyoci}
        network_simulator
        Boost::unit_test_framework
        boost_json
    )
    if(TARGET Folly::folly)
        target_link_libraries(coap_libnyoci_dtls_test PRIVATE Folly::folly)
    endif()
    if(TARGET OpenSSL::SSL)
        target_link_libraries(coap_libnyoci_dtls_test PRIVATE OpenSSL::SSL OpenSSL::Crypto)
    endif()
    target_compile_features(coap_libnyoci_dtls_test PRIVATE cxx_std_23)
    add_test(NAME coap_libnyoci_dtls_test COMMAND coap_libnyoci_dtls_test)
    set_tests_properties(coap_libnyoci_dtls_test PROPERTIES
        TIMEOUT 600 LABELS "coap;libnyoci;dtls;integration")

    # Batched AppendEntries over libnyoci (multi-raft-message-batching task
    # 10): the wire cases shared with the other backends
    # (coap_append_entries_batch_cases.hpp). One skipped case without libnyoci.
    add_executable(coap_libnyoci_append_entries_batch_test
                   coap_libnyoci_append_entries_batch_test.cpp)
    target_link_libraries(coap_libnyoci_append_entries_batch_test PRIVATE
        ${_kythira_libnyoci}
        network_simulator
        Boost::unit_test_framework
        boost_json
    )
    if(TARGET Folly::folly)
        target_link_libraries(coap_libnyoci_append_entries_batch_test PRIVATE Folly::folly)
    endif()
    target_compile_features(coap_libnyoci_append_entries_batch_test PRIVATE cxx_std_23)
    add_test(NAME coap_libnyoci_append_entries_batch_test
             COMMAND coap_libnyoci_append_entries_batch_test)
    set_tests_properties(coap_libnyoci_append_entries_batch_test PROPERTIES
        TIMEOUT 120 LABELS "coap;libnyoci;integration")

    # OSCORE end to end over the libnyoci backend (spec Task 5.2). Separate from
    # the DTLS suite because it proves a different claim: that object security
    # works over a CoAP backend that is not libcoap, which is the whole reason
    # raft/oscore.hpp exists.
    add_executable(coap_libnyoci_oscore_test coap_libnyoci_oscore_test.cpp)
    target_link_libraries(coap_libnyoci_oscore_test PRIVATE
        ${_kythira_libnyoci}
        network_simulator
        Boost::unit_test_framework
        boost_json
    )
    if(TARGET Folly::folly)
        target_link_libraries(coap_libnyoci_oscore_test PRIVATE Folly::folly)
    endif()
    if(TARGET OpenSSL::SSL)
        target_link_libraries(coap_libnyoci_oscore_test PRIVATE OpenSSL::SSL OpenSSL::Crypto)
    endif()
    target_compile_features(coap_libnyoci_oscore_test PRIVATE cxx_std_23)
    add_test(NAME coap_libnyoci_oscore_test COMMAND coap_libnyoci_oscore_test)
    set_tests_properties(coap_libnyoci_oscore_test PROPERTIES
        TIMEOUT 600 LABELS "coap;libnyoci;oscore;security;integration")

    # Composite node ids over libnyoci (cloud-composite-node-ids task 6.2):
    # the cases shared with cantcoap (coap_alternate_textual_node_id_cases.hpp).
    # Unconditional like the targets above, collapsing to one skipped case
    # without libnyoci. The DTLS-PKI binding case also needs
    # CPPHTTPLIB_OPENSSL_SUPPORT (network_simulator carries it when
    # KYTHIRA_HTTP_TLS is on), for coap_peer_identity_validator.
    add_executable(coap_libnyoci_textual_node_id_test coap_libnyoci_textual_node_id_test.cpp)
    target_link_libraries(coap_libnyoci_textual_node_id_test PRIVATE
        ${_kythira_libnyoci}
        network_simulator
        Boost::unit_test_framework
        boost_json
    )
    if(TARGET Folly::folly)
        target_link_libraries(coap_libnyoci_textual_node_id_test PRIVATE Folly::folly)
    endif()
    if(TARGET OpenSSL::SSL)
        target_link_libraries(coap_libnyoci_textual_node_id_test PRIVATE
            OpenSSL::SSL OpenSSL::Crypto)
    endif()
    if(TARGET httplib::httplib)
        target_link_libraries(coap_libnyoci_textual_node_id_test PRIVATE httplib::httplib)
    endif()
    target_compile_features(coap_libnyoci_textual_node_id_test PRIVATE cxx_std_23)
    add_test(NAME coap_libnyoci_textual_node_id_test COMMAND coap_libnyoci_textual_node_id_test)
    set_tests_properties(coap_libnyoci_textual_node_id_test PROPERTIES
        TIMEOUT 300 LABELS "coap;libnyoci;integration;composite_node_id")

    # node<Types> over libnyoci: election, replication and TimeoutNow leadership
    # transfer on three loopback nodes (coap-transport-multi-raft task 7). The
    # cases are coap_alternate_raft_node_cases.hpp, shared with the other
    # alternate backend; coap_raft_node_integration_test runs the libcoap ones.
    # Folly is linked where found; the process_init fixture initialises it.
    add_executable(coap_libnyoci_raft_node_test coap_libnyoci_raft_node_test.cpp)
    target_link_libraries(coap_libnyoci_raft_node_test PRIVATE
        ${_kythira_libnyoci}
        network_simulator
        Boost::unit_test_framework
        boost_json
    )
    if(TARGET OpenSSL::SSL)
        target_link_libraries(coap_libnyoci_raft_node_test PRIVATE OpenSSL::SSL OpenSSL::Crypto)
    endif()
    if(TARGET Folly::folly)
        target_link_libraries(coap_libnyoci_raft_node_test PRIVATE Folly::folly)
    endif()
    target_compile_features(coap_libnyoci_raft_node_test PRIVATE cxx_std_23)
    add_test(NAME coap_libnyoci_raft_node_test COMMAND coap_libnyoci_raft_node_test)
    set_tests_properties(coap_libnyoci_raft_node_test PROPERTIES
        TIMEOUT 300 LABELS "coap;libnyoci;integration;raft")

    # ── coap-transport-cantcoap spec: the codec-only CoAP backend ────────────────
    # Unconditional, like the libnyoci targets and for the same reason: the adapter
    # keeps its full concept surface with or without cantcoap, so the conformance
    # static_asserts stay meaningful in a default build and the integration suite
    # collapses to a single "skipped" case.
    add_executable(coap_cantcoap_concept_conformance_test coap_cantcoap_concept_conformance_test.cpp)
    target_link_libraries(coap_cantcoap_concept_conformance_test PRIVATE
        network_simulator
        Boost::unit_test_framework
        boost_json
    )
    if(TARGET Folly::folly)
        target_link_libraries(coap_cantcoap_concept_conformance_test PRIVATE Folly::folly)
    endif()
    target_compile_features(coap_cantcoap_concept_conformance_test PRIVATE cxx_std_23)
    add_test(NAME coap_cantcoap_concept_conformance_test
             COMMAND coap_cantcoap_concept_conformance_test)
    set_tests_properties(coap_cantcoap_concept_conformance_test PROPERTIES
        TIMEOUT 60 LABELS "coap;cantcoap;unit")

    # Real loopback sockets, and this backend owns the socket and the retransmission
    # timer itself, so the budget covers a deliberately unanswered request waiting
    # out its full retransmission schedule.
    add_executable(coap_cantcoap_integration_test coap_cantcoap_integration_test.cpp)
    target_link_libraries(coap_cantcoap_integration_test PRIVATE
        network_simulator
        Boost::unit_test_framework
        boost_json
    )
    if(TARGET Folly::folly)
        target_link_libraries(coap_cantcoap_integration_test PRIVATE Folly::folly)
    endif()
    if(TARGET OpenSSL::SSL)
        target_link_libraries(coap_cantcoap_integration_test PRIVATE OpenSSL::SSL OpenSSL::Crypto)
    endif()
    # SHA-256 for the format-1 InstallSnapshot case (format1_snapshot_transfer.hpp).
    target_link_libraries(coap_cantcoap_integration_test PRIVATE OpenSSL::Crypto)
    target_compile_features(coap_cantcoap_integration_test PRIVATE cxx_std_23)
    add_test(NAME coap_cantcoap_integration_test COMMAND coap_cantcoap_integration_test)
    set_tests_properties(coap_cantcoap_integration_test PROPERTIES
        TIMEOUT 600 LABELS "coap;cantcoap;integration")

    # DTLS over the backend's own socket (coap_cantcoap_dtls.hpp). Unconditional
    # like the two above: the DTLS layer is plain OpenSSL and compiles whether or
    # not cantcoap is installed, so a default build still checks it, while the
    # handshakes themselves collapse to a single "skipped" case.
    add_executable(coap_cantcoap_dtls_test coap_cantcoap_dtls_test.cpp)
    target_link_libraries(coap_cantcoap_dtls_test PRIVATE
        network_simulator
        Boost::unit_test_framework
        boost_json
    )
    if(TARGET Folly::folly)
        target_link_libraries(coap_cantcoap_dtls_test PRIVATE Folly::folly)
    endif()
    if(TARGET OpenSSL::SSL)
        target_link_libraries(coap_cantcoap_dtls_test PRIVATE OpenSSL::SSL OpenSSL::Crypto)
    endif()
    target_compile_features(coap_cantcoap_dtls_test PRIVATE cxx_std_23)
    add_test(NAME coap_cantcoap_dtls_test COMMAND coap_cantcoap_dtls_test)
    set_tests_properties(coap_cantcoap_dtls_test PROPERTIES
        TIMEOUT 300 LABELS "coap;cantcoap;security;integration")

    # Batched AppendEntries over cantcoap (multi-raft-message-batching task
    # 10): the wire cases shared with the other backends
    # (coap_append_entries_batch_cases.hpp). One skipped case without cantcoap.
    add_executable(coap_cantcoap_append_entries_batch_test
                   coap_cantcoap_append_entries_batch_test.cpp)
    target_link_libraries(coap_cantcoap_append_entries_batch_test PRIVATE
        network_simulator
        Boost::unit_test_framework
        boost_json
    )
    if(TARGET Folly::folly)
        target_link_libraries(coap_cantcoap_append_entries_batch_test PRIVATE Folly::folly)
    endif()
    target_compile_features(coap_cantcoap_append_entries_batch_test PRIVATE cxx_std_23)
    add_test(NAME coap_cantcoap_append_entries_batch_test
             COMMAND coap_cantcoap_append_entries_batch_test)
    set_tests_properties(coap_cantcoap_append_entries_batch_test PROPERTIES
        TIMEOUT 120 LABELS "coap;cantcoap;integration")

    # Composite node ids over cantcoap (cloud-composite-node-ids task 6.2):
    # std::string and aws_ec2_node_id clients/servers for every RPC kind, from
    # the cases shared with libnyoci (coap_alternate_textual_node_id_cases.hpp).
    # Unconditional like the targets above, collapsing to one skipped case
    # without cantcoap. The DTLS-PKI binding case also needs
    # CPPHTTPLIB_OPENSSL_SUPPORT (network_simulator carries it when
    # KYTHIRA_HTTP_TLS is on), for coap_peer_identity_validator.
    add_executable(coap_cantcoap_textual_node_id_test coap_cantcoap_textual_node_id_test.cpp)
    target_link_libraries(coap_cantcoap_textual_node_id_test PRIVATE
        network_simulator
        Boost::unit_test_framework
        boost_json
    )
    if(TARGET Folly::folly)
        target_link_libraries(coap_cantcoap_textual_node_id_test PRIVATE Folly::folly)
    endif()
    if(TARGET OpenSSL::SSL)
        target_link_libraries(coap_cantcoap_textual_node_id_test PRIVATE
            OpenSSL::SSL OpenSSL::Crypto)
    endif()
    if(TARGET httplib::httplib)
        target_link_libraries(coap_cantcoap_textual_node_id_test PRIVATE httplib::httplib)
    endif()
    target_compile_features(coap_cantcoap_textual_node_id_test PRIVATE cxx_std_23)
    add_test(NAME coap_cantcoap_textual_node_id_test COMMAND coap_cantcoap_textual_node_id_test)
    set_tests_properties(coap_cantcoap_textual_node_id_test PROPERTIES
        TIMEOUT 300 LABELS "coap;cantcoap;integration;composite_node_id")

    # node<Types> over cantcoap: election, replication and TimeoutNow leadership
    # transfer on three loopback nodes (coap-transport-multi-raft task 7). The
    # cases are coap_alternate_raft_node_cases.hpp, shared with the other
    # alternate backend; coap_raft_node_integration_test runs the libcoap ones.
    # Folly is linked where found; the process_init fixture initialises it.
    add_executable(coap_cantcoap_raft_node_test coap_cantcoap_raft_node_test.cpp)
    target_link_libraries(coap_cantcoap_raft_node_test PRIVATE
        network_simulator
        Boost::unit_test_framework
        boost_json
    )
    if(TARGET OpenSSL::SSL)
        target_link_libraries(coap_cantcoap_raft_node_test PRIVATE OpenSSL::SSL OpenSSL::Crypto)
    endif()
    if(TARGET Folly::folly)
        target_link_libraries(coap_cantcoap_raft_node_test PRIVATE Folly::folly)
    endif()
    target_compile_features(coap_cantcoap_raft_node_test PRIVATE cxx_std_23)
    add_test(NAME coap_cantcoap_raft_node_test COMMAND coap_cantcoap_raft_node_test)
    set_tests_properties(coap_cantcoap_raft_node_test PROPERTIES
        TIMEOUT 300 LABELS "coap;cantcoap;integration;raft")

    # Cross-backend interop: a client on each backend against a server on every
    # backend that was built, libcoap, cantcoap and libnyoci alike. No two
    # backends can share a translation unit, so the server is a separate
    # process, coap_interop_peer, built once per backend found; each client
    # test gets one case per peer, located through
    # KYTHIRA_INTEROP_PEER_PATH_<BACKEND>. The client tests are unconditional
    # like the integration suites above and collapse to a skipped case without
    # their own backend; add_dependencies is what makes building a client test
    # (the alt-coap-backends job builds every coap_* ctest target) build its
    # peers too.
    set(_kythira_interop_peers)
    foreach(_kythira_interop_backend libcoap cantcoap libnyoci)
        if(_kythira_interop_backend STREQUAL "libcoap")
            set(_kythira_interop_found ${LIBCOAP_FOUND})
        elseif(_kythira_interop_backend STREQUAL "cantcoap")
            set(_kythira_interop_found ${cantcoap_FOUND})
        else()
            set(_kythira_interop_found ${LIBNYOCI_FOUND})
        endif()
        if(NOT _kythira_interop_found)
            continue()
        endif()
        string(TOUPPER ${_kythira_interop_backend} _kythira_interop_upper)
        set(_kythira_interop_peer coap_interop_peer_${_kythira_interop_backend})
        add_executable(${_kythira_interop_peer} coap_interop_peer.cpp)
        set(_kythira_interop_backend_lib)
        if(_kythira_interop_backend STREQUAL "libnyoci")
            set(_kythira_interop_backend_lib ${_kythira_libnyoci})
        endif()
        target_link_libraries(${_kythira_interop_peer} PRIVATE
            ${_kythira_interop_backend_lib}
            network_simulator
            boost_json
        )
        if(TARGET Folly::folly)
            target_link_libraries(${_kythira_interop_peer} PRIVATE Folly::folly)
        endif()
        if(TARGET OpenSSL::SSL)
            target_link_libraries(${_kythira_interop_peer} PRIVATE OpenSSL::SSL OpenSSL::Crypto)
        endif()
        target_compile_definitions(${_kythira_interop_peer} PRIVATE
            KYTHIRA_INTEROP_PEER_${_kythira_interop_upper})
        target_compile_features(${_kythira_interop_peer} PRIVATE cxx_std_23)
        list(APPEND _kythira_interop_peers ${_kythira_interop_backend})
    endforeach()

    foreach(_kythira_interop_backend libcoap cantcoap libnyoci)
        set(_kythira_interop_test coap_${_kythira_interop_backend}_interop_test)
        add_executable(${_kythira_interop_test} ${_kythira_interop_test}.cpp)
        set(_kythira_interop_backend_lib)
        if(_kythira_interop_backend STREQUAL "libnyoci")
            set(_kythira_interop_backend_lib ${_kythira_libnyoci})
        endif()
        target_link_libraries(${_kythira_interop_test} PRIVATE
            ${_kythira_interop_backend_lib}
            network_simulator
            Boost::unit_test_framework
            boost_json
        )
        if(TARGET Folly::folly)
            target_link_libraries(${_kythira_interop_test} PRIVATE Folly::folly)
        endif()
        if(TARGET OpenSSL::SSL)
            target_link_libraries(${_kythira_interop_test} PRIVATE OpenSSL::SSL OpenSSL::Crypto)
        endif()
        foreach(_kythira_interop_peer_backend IN LISTS _kythira_interop_peers)
            string(TOUPPER ${_kythira_interop_peer_backend} _kythira_interop_upper)
            set(_kythira_interop_peer coap_interop_peer_${_kythira_interop_peer_backend})
            target_compile_definitions(${_kythira_interop_test} PRIVATE
                "KYTHIRA_INTEROP_PEER_PATH_${_kythira_interop_upper}=\"$<TARGET_FILE:${_kythira_interop_peer}>\"")
            add_dependencies(${_kythira_interop_test} ${_kythira_interop_peer})
        endforeach()
        target_compile_features(${_kythira_interop_test} PRIVATE cxx_std_23)
        add_test(NAME ${_kythira_interop_test} COMMAND ${_kythira_interop_test})
        set_tests_properties(${_kythira_interop_test} PROPERTIES
            TIMEOUT 300 LABELS "coap;${_kythira_interop_backend};integration;interop")
    endforeach()
    unset(_kythira_interop_backend)
    unset(_kythira_interop_backend_lib)
    unset(_kythira_interop_found)
    unset(_kythira_interop_peer)
    unset(_kythira_interop_peer_backend)
    unset(_kythira_interop_peers)
    unset(_kythira_interop_test)
    unset(_kythira_interop_upper)

    # Revocation, cn_validator and ACE-OAuth on the two alternate backends,
    # held to the same cases (coap_alternate_security_parity_cases.hpp) so
    # they behave as libcoap does (coap-alternate-backend-security-parity).
    # Each collapses to one skipped case when its backend is not built.
    foreach(_kythira_parity_backend libnyoci cantcoap)
        set(_kythira_parity_test coap_${_kythira_parity_backend}_security_parity_test)
        add_executable(${_kythira_parity_test} ${_kythira_parity_test}.cpp)
        set(_kythira_parity_backend_lib)
        if(_kythira_parity_backend STREQUAL "libnyoci")
            set(_kythira_parity_backend_lib ${_kythira_libnyoci})
        endif()
        target_link_libraries(${_kythira_parity_test} PRIVATE
            ${_kythira_parity_backend_lib}
            network_simulator
            Boost::unit_test_framework
            boost_json
        )
        if(TARGET Folly::folly)
            target_link_libraries(${_kythira_parity_test} PRIVATE Folly::folly)
        endif()
        if(TARGET OpenSSL::SSL)
            target_link_libraries(${_kythira_parity_test} PRIVATE OpenSSL::SSL OpenSSL::Crypto)
        endif()
        if(TARGET httplib::httplib)
            target_link_libraries(${_kythira_parity_test} PRIVATE httplib::httplib)
        endif()
        target_compile_features(${_kythira_parity_test} PRIVATE cxx_std_23)
        add_test(NAME ${_kythira_parity_test} COMMAND ${_kythira_parity_test})
        set_tests_properties(${_kythira_parity_test} PROPERTIES
            TIMEOUT 600 LABELS "coap;${_kythira_parity_backend};dtls;integration")
    endforeach()
    unset(_kythira_parity_test)
    unset(_kythira_parity_backend)
    unset(_kythira_parity_backend_lib)

    # ── OSCORE (RFC 8613) ────────────────────────────────────────────────────────
    # The conformance suite for include/raft/oscore.hpp, checked against every test
    # vector in RFC 8613 Appendix C. Deliberately depends on nothing but OpenSSL and
    # Boost.Test: the whole point of this implementation is that it is neutral
    # between CoAP backends, so its tests must not need one either.
    add_executable(oscore_rfc8613_vectors_test oscore_rfc8613_vectors_test.cpp)
    target_link_libraries(oscore_rfc8613_vectors_test PRIVATE
        network_simulator
        Boost::unit_test_framework
    )
    if(TARGET OpenSSL::SSL)
        target_link_libraries(oscore_rfc8613_vectors_test PRIVATE OpenSSL::SSL OpenSSL::Crypto)
    endif()
    target_compile_features(oscore_rfc8613_vectors_test PRIVATE cxx_std_23)
    add_test(NAME oscore_rfc8613_vectors_test COMMAND oscore_rfc8613_vectors_test)
    set_tests_properties(oscore_rfc8613_vectors_test PROPERTIES
        TIMEOUT 60 LABELS "oscore;security;unit")

    # One OSCORE Security Context per (peer, Raft group): ID Context derivation,
    # bounded recipient-side derivation, zeroization, and the replay-window
    # property the per-group contexts exist for -- coap-transport-multi-raft
    # tasks 9-11. Transport-neutral like the vectors test; Folly only for the
    # placement driver's futures in the group-id reuse case.
    add_executable(oscore_group_contexts_test oscore_group_contexts_test.cpp)
    target_link_libraries(oscore_group_contexts_test PRIVATE
        network_simulator
        Boost::unit_test_framework
    )
    if(TARGET OpenSSL::SSL)
        target_link_libraries(oscore_group_contexts_test PRIVATE OpenSSL::SSL OpenSSL::Crypto)
    endif()
    if(TARGET Folly::folly)
        target_link_libraries(oscore_group_contexts_test PRIVATE Folly::folly)
    endif()
    target_compile_features(oscore_group_contexts_test PRIVATE cxx_std_23)
    add_test(NAME oscore_group_contexts_test COMMAND oscore_group_contexts_test)
    set_tests_properties(oscore_group_contexts_test PROPERTIES
        TIMEOUT 60 LABELS "oscore;security;unit")

    # Everything in oscore.hpp *around* the cryptography the vectors test pins: the
    # message codec, the Class E/U split, inner block options, and the request /
    # response binding. Links no CoAP backend on purpose -- the header is
    # transport-neutral, so this runs in every build rather than only where
    # libnyoci or cantcoap happens to be installed.
    add_executable(oscore_transport_neutral_test oscore_transport_neutral_test.cpp)
    target_link_libraries(oscore_transport_neutral_test PRIVATE
        network_simulator
        Boost::unit_test_framework
    )
    if(TARGET OpenSSL::SSL)
        target_link_libraries(oscore_transport_neutral_test PRIVATE OpenSSL::SSL OpenSSL::Crypto)
    endif()
    target_compile_features(oscore_transport_neutral_test PRIVATE cxx_std_23)
    add_test(NAME oscore_transport_neutral_test COMMAND oscore_transport_neutral_test)
    set_tests_properties(oscore_transport_neutral_test PROPERTIES
        TIMEOUT 60 LABELS "oscore;security;unit")

    # Server-side Block1 reassembly shared by the CoAP backends. Library
    # neutral, so it runs in every build.
    add_executable(coap_block1_assembly_test coap_block1_assembly_test.cpp)
    target_link_libraries(coap_block1_assembly_test PRIVATE Boost::unit_test_framework)
    target_compile_features(coap_block1_assembly_test PRIVATE cxx_std_23)
    add_test(NAME coap_block1_assembly_test COMMAND coap_block1_assembly_test)
    set_tests_properties(coap_block1_assembly_test PROPERTIES
        TIMEOUT 60 LABELS "coap;unit")

    # The OSCORE state that must outlive a Security Context: the Sender Sequence
    # Number (never reissued across contexts or restarts) and the replay window
    # (moved only by authenticated requests, and not forgotten on restart).
    add_executable(oscore_sequence_state_test oscore_sequence_state_test.cpp)
    target_link_libraries(oscore_sequence_state_test PRIVATE
        network_simulator
        Boost::unit_test_framework
    )
    if(TARGET OpenSSL::SSL)
        target_link_libraries(oscore_sequence_state_test PRIVATE OpenSSL::SSL OpenSSL::Crypto)
    endif()
    target_compile_features(oscore_sequence_state_test PRIVATE cxx_std_23)
    add_test(NAME oscore_sequence_state_test COMMAND oscore_sequence_state_test)
    set_tests_properties(oscore_sequence_state_test PROPERTIES
        TIMEOUT 60 LABELS "oscore;security;unit")
endif()  # KYTHIRA_BUILD_COAP_TRANSPORT

# ── libcoap client I/O wait modes: paced twins ───────────────────────────────
# .kiro/specs/coap-client-event-driven-io/ Requirement 6.5: the libcoap
# client's I/O thread has two wait modes, and CI must run the whole CoAP suite
# in both from one build. Every CoAP test above runs in the default mode
# (readiness wherever libcoap has epoll, which is every build the project
# uses); this registers a `<name>_paced` twin of each that runs the same
# binary with KYTHIRA_COAP_IO_WAIT_MODE=paced, which the client honours when
# its config leaves io_wait_mode at automatic.
#
# A twin keeps every label except the CoAP ones and gains `paced_io`, so the
# CI exclusions (slow, performance, ...) still apply to it, and `-L coap` --
# the coap-flake-measure workflow's default selection, which is a regex --
# selects exactly what it selected before. libnyoci and cantcoap tests are
# skipped: their backends have their own loops and ignore the variable.
# Placed before the timeout scaling below so twins are scaled too.
if(KYTHIRA_BUILD_COAP_TRANSPORT AND LIBCOAP_FOUND)
    get_property(_kythira_coap_tests DIRECTORY PROPERTY TESTS)
    foreach(_test IN LISTS _kythira_coap_tests)
        if(_test MATCHES "nyoci|cantcoap" OR NOT TARGET ${_test})
            continue()
        endif()
        get_test_property(${_test} LABELS _labels)
        if(NOT _labels)
            set(_labels "")
        endif()
        # Not every CoAP test is labelled (several predate the labels), so
        # the name counts as well.
        if(NOT _test MATCHES "coap" AND NOT _labels MATCHES "coap")
            continue()
        endif()
        set(_twin_labels paced_io)
        foreach(_label IN LISTS _labels)
            if(NOT _label MATCHES "coap")
                list(APPEND _twin_labels ${_label})
            endif()
        endforeach()
        add_test(NAME ${_test}_paced COMMAND ${_test})
        set_tests_properties(${_test}_paced PROPERTIES
            LABELS "${_twin_labels}"
            ENVIRONMENT "KYTHIRA_COAP_IO_WAIT_MODE=paced")
        get_test_property(${_test} TIMEOUT _timeout)
        if(_timeout)
            set_tests_properties(${_test}_paced PROPERTIES TIMEOUT ${_timeout})
        endif()
    endforeach()
endif()

# ── Test-timeout scaling for slow build configurations ───────────────────────
# A coverage build (-DENABLE_COVERAGE=ON -DCMAKE_BUILD_TYPE=Debug) runs the
# coap suite several times slower than Release, so per-case Boost timeouts
# sized for Release expire mid-test and fail with SIGALRM. Measured p90 was
# 3.0x (see doc/coap-flake-investigation.md); the Coverage CI job sets this to
# 4. Default 1 leaves every other build byte-identical in behaviour.
#
# The same knob must drive both mechanisms. Scaling only the Boost budget would
# let CTest's own TIMEOUT kill a test first -- e.g.
# coap_duplicate_detection_property_test has TIMEOUT 210 against a Boost budget
# of 180, so a 4x Boost budget without a 4x CTest budget just moves the failure.
set(KYTHIRA_TEST_TIMEOUT_SCALE 1 CACHE STRING
    "Multiplier for test timeouts; raise for instrumented/Debug builds")

# kythira_scale_test_timeouts() (cmake/kythira_test_helpers.cmake) applies it
# to this directory; the service modules call it for theirs.
kythira_scale_test_timeouts()

# Boost.Test case reports for CI; see cmake/TestReports.cmake.
kythira_attach_test_reports()
