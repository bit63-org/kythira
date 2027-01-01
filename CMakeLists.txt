# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20)
project(network_simulator VERSION 0.1.0 LANGUAGES CXX)

# Kconfig integration: resolves a .config into KCONFIG_<NAME> CMake variables
# (used below to gate optional find_package() calls) and a generated C++
# header. Must run before any find_package() call in this file. See
# cmake/Kconfig.cmake and .kiro/specs/kconfig-integration/ for the design.
include(cmake/Kconfig.cmake)

# Opt-in per-test Boost.Test reports for CI (KYTHIRA_TEST_REPORT_DIR).
include(cmake/TestReports.cmake)

# cmake/ on the module path, so tests/ and the service modules under
# services/ can include(kythira_test_helpers) without naming core's tree.
list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")

# KYTHIRA_TEST_OPTIMIZATION: the optimisation level of test targets only
# (.kiro/specs/test-optimization-level/). Included before any
# add_subdirectory() so every directory starts from these Release flags;
# kythira_finish_test_optimization() at the end of this file checks that
# nothing outside the test directories changed.
include(kythira_test_optimization)

# C++23 standard required
set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Export compile commands for IDE support
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# vcpkg triplet for this host, used everywhere a path under vcpkg_installed/
# needs to be resolved manually (i.e. anywhere find_package()/vcpkg's own
# CMAKE_PREFIX_PATH wiring isn't already doing it for us). Kythira only
# targets 64-bit x86 and 64-bit ARM Linux; every other CMAKE_SYSTEM_PROCESSOR
# value falls back to x64-linux rather than failing configure outright.
if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64)$")
    set(KYTHIRA_VCPKG_TRIPLET "arm64-linux")
else()
    set(KYTHIRA_VCPKG_TRIPLET "x64-linux")
endif()

# This project configures vcpkg's manifest-mode output via CMAKE_PREFIX_PATH
# rather than vcpkg's own scripts/buildsystems/vcpkg.cmake toolchain file
# (every dependency up through Beast resolved fine that way). The
# proxygen-http-transport spec's first-time-needed transitive dependency
# (unofficial-sodium, pulled in by fizz/mvfst) is the first vcpkg port in
# this project's tree whose generated *-config.cmake references
# _VCPKG_INSTALLED_DIR/VCPKG_TARGET_TRIPLET directly (most ports instead
# derive their own install prefix relative to the config file's own
# location, which needs neither variable) -- those two variables are only
# ever defined by vcpkg's toolchain file, so they're empty here, collapsing
# unofficial-sodium's INTERFACE_INCLUDE_DIRECTORIES to a literal "//include"
# and failing CMake's imported-target path-existence check at generate time.
# Defining both here (only if a caller hasn't already, e.g. via the real
# toolchain file) is a minimal, general fix for this whole class of vcpkg
# port -- not specific to proxygen or unofficial-sodium -- without adopting
# the toolchain file project-wide.
if(NOT DEFINED _VCPKG_INSTALLED_DIR)
    set(_VCPKG_INSTALLED_DIR "${CMAKE_SOURCE_DIR}/vcpkg_installed" CACHE PATH
        "vcpkg manifest-mode install root, for port *-config.cmake scripts that need it directly")
endif()
if(NOT DEFINED VCPKG_TARGET_TRIPLET)
    set(VCPKG_TARGET_TRIPLET "${KYTHIRA_VCPKG_TRIPLET}" CACHE STRING
        "vcpkg triplet, for port *-config.cmake scripts that need it directly")
endif()

# clang++/aarch64 + GCC's libstdc++ <ext/opt_random.h> incompatibility:
# folly/Random.h (pulled in transitively by proxygen_http_transport.hpp via
# proxygen -> wangle -> folly, none of which any pre-existing target in this
# project included before .kiro/specs/proxygen-http-transport/) includes
# <ext/random>, which on aarch64 conditionally includes libstdc++'s own
# <ext/opt_random.h> under `#if __ARM_NEON`. That header's NEON fast path
# uses GCC's `__builtin_shuffle`, which clang does not implement at all, so
# clang cannot compile it under that branch. Confirmed directly from a real
# CI failure (Build & Test (clang++-18, arm64)): g++-13/aarch64 (GCC
# compiling GCC's own header) and clang++-18/x64 (__ARM_NEON never defined,
# not an ARM target) both build the identical header chain cleanly --
# clang+aarch64 is the one combination where both conditions needed to
# trigger this hold simultaneously.
#
# A first fix (globally passing -U__ARM_NEON for this compiler+arch) made
# the build succeed but introduced a real, measured ABI mismatch: it also
# flips every other `#ifdef __ARM_NEON` branch in folly/proxygen's own
# headers for the *whole* translation unit, which changes the computed
# layout of unrelated types -- e.g. proxygen::HTTPMessage came out as 608
# bytes under that workaround vs. 576 bytes under both GCC and a plain
# clang build. Since the vcpkg-built proxygen/folly static libraries are
# always GCC-compiled (vcpkg does not key its build on the consuming
# project's compiler), that 32-byte mismatch meant clang-compiled code
# stack-allocating a proxygen::HTTPMessage disagreed with GCC-compiled
# proxygen internals about its own member offsets -- the actual root cause
# of a proxygen HTTPHeaders segfault that only reproduced on clang+aarch64,
# root-caused via a sizeof(HTTPMessage) probe compiled with both compilers
# on real ARM64 hardware.
#
# Fix: force-include arm64_clang_ext_random_compat.hpp first in every TU
# instead. It pre-processes <ext/random> with __ARM_NEON locally undefined
# only for that one system header; the header's own include guard then
# makes every later #include <ext/random> (transitively, via
# folly/Random.h) a no-op, so __ARM_NEON stays defined -- matching GCC --
# for every other header in the translation unit. Confirmed on real ARM64
# hardware to restore sizeof(HTTPMessage) to 576 while still compiling
# cleanly under clang.
if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64)$" AND CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    add_compile_options(-include "${CMAKE_SOURCE_DIR}/include/raft/arm64_clang_ext_random_compat.hpp")
endif()

# Compiler launcher: skips recompilation of translation units whose
# preprocessed content + compiler flags exactly match a prior compile. Purely
# opt-in acceleration — with no launcher the build is identical, which
# Requirement 9.1 of .kiro/specs/oci-build-cache/ checks by diffing the target
# lists with it on and off. See .kiro/specs/ccache-adoption/ for the measured
# impact (~59% reduction in a from-scratch "nothing changed" rebuild; real
# numbers from a throwaway CI experiment, not a guess).
#
# ccache and sccache are interchangeable here as far as CMake is concerned;
# they differ in where the cache lives. ccache is local-only, which is what a
# developer's machine wants; sccache can put the objects in object storage,
# which is what CI wants now that the Actions cache cannot hold them
# (.kiro/specs/oci-build-cache/). Hence `auto` preferring ccache: a machine
# that has always used ccache keeps using it, and CI asks for sccache by name.
set(KYTHIRA_COMPILER_LAUNCHER "auto" CACHE STRING
    "Compiler launcher: auto (ccache, then sccache, then none), ccache, sccache or none")
set_property(CACHE KYTHIRA_COMPILER_LAUNCHER PROPERTY STRINGS auto ccache sccache none)

# Deprecated alias, kept for one release. Declared with option() so that it
# still appears in ccmake and so an existing build tree carrying it does not
# start warning about an unused variable.
option(KYTHIRA_ENABLE_CCACHE "Deprecated: use KYTHIRA_COMPILER_LAUNCHER=none" ON)
if(DEFINED KYTHIRA_ENABLE_CCACHE AND NOT KYTHIRA_ENABLE_CCACHE)
    # DEPRECATION rather than WARNING: it prints by default (verified on
    # CMake 3.31.6, with and without CMAKE_WARN_DEPRECATED), and a project
    # that opts into -DCMAKE_ERROR_DEPRECATED=ON gets a hard error, which is
    # the right answer for a knob scheduled for removal.
    message(DEPRECATION
        "KYTHIRA_ENABLE_CCACHE=OFF is deprecated and will be removed; "
        "it is now KYTHIRA_COMPILER_LAUNCHER=none")
    set(KYTHIRA_COMPILER_LAUNCHER "none")
endif()

set(_kythira_launcher "")
if(KYTHIRA_COMPILER_LAUNCHER STREQUAL "auto")
    # Two separate cache entries rather than one find_program(NAMES ccache
    # sccache): find_program skips the search when its result variable is
    # already cached, so a single shared entry would pin whichever launcher
    # the tree was first configured with and quietly ignore a later change of
    # KYTHIRA_COMPILER_LAUNCHER — the silent-no-op failure mode this whole
    # block exists to avoid.
    find_program(KYTHIRA_CCACHE_PROGRAM ccache)
    find_program(KYTHIRA_SCCACHE_PROGRAM sccache)
    if(KYTHIRA_CCACHE_PROGRAM)
        set(_kythira_launcher "${KYTHIRA_CCACHE_PROGRAM}")
    elseif(KYTHIRA_SCCACHE_PROGRAM)
        set(_kythira_launcher "${KYTHIRA_SCCACHE_PROGRAM}")
    endif()
elseif(NOT KYTHIRA_COMPILER_LAUNCHER STREQUAL "none")
    string(TOUPPER "${KYTHIRA_COMPILER_LAUNCHER}" _kythira_launcher_upper)
    find_program(KYTHIRA_${_kythira_launcher_upper}_PROGRAM
                 NAMES "${KYTHIRA_COMPILER_LAUNCHER}")
    set(_kythira_launcher "${KYTHIRA_${_kythira_launcher_upper}_PROGRAM}")
    if(NOT _kythira_launcher)
        # Deliberately fatal rather than a fallback to no launcher. The
        # ccache spec's CCACHE_DIR incident is the reason: CI asked for a
        # compiler cache, silently got nothing, and nobody noticed for five
        # days because the build still worked.
        message(FATAL_ERROR
            "KYTHIRA_COMPILER_LAUNCHER=${KYTHIRA_COMPILER_LAUNCHER} but it is not on PATH")
    endif()
    unset(_kythira_launcher_upper)
endif()

if(_kythira_launcher)
    set(CMAKE_C_COMPILER_LAUNCHER "${_kythira_launcher}" CACHE STRING "" FORCE)
    set(CMAKE_CXX_COMPILER_LAUNCHER "${_kythira_launcher}" CACHE STRING "" FORCE)
    message(STATUS "compiler launcher: ${_kythira_launcher}")
else()
    # Clear rather than leave alone: reconfiguring an existing tree down to
    # `none` must actually stop launching, and both entries were written with
    # FORCE above, so they survive a reconfigure otherwise.
    set(CMAKE_C_COMPILER_LAUNCHER "" CACHE STRING "" FORCE)
    set(CMAKE_CXX_COMPILER_LAUNCHER "" CACHE STRING "" FORCE)
    message(STATUS "compiler launcher: none")
endif()
unset(_kythira_launcher)

# Clang writes the modification time of every input header into a
# precompiled header unless told not to. sccache computes a PCH compile's
# key by re-running the compile with -E, but -Xclang -emit-pch wins over -E,
# so the "preprocessor output" it hashes is the PCH itself. Every fresh
# configure rewrites cmake_pch.hxx, so its mtime, and with it the key,
# changed on every CI run: tests/'s kythira_test_pch was the one clang++-18
# miss per warm build (.kiro/specs/disk-backed-build-cache/ task 11, named
# by sccache_misses.py on PR #827). Dropping the timestamp makes the PCH a
# function of its inputs. Nothing relies on it: ninja's depfile already
# rebuilds the PCH when a header changes, and clang still checks each
# input's size. GCC's .gch has no such field and needs nothing.
if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    list(APPEND CMAKE_CXX_COMPILE_OPTIONS_CREATE_PCH -Xclang -fno-pch-timestamp)
endif()

# Linker. mold links in parallel; ld.bfd, which every Ubuntu toolchain uses
# by default, does not. Link steps are about half of all build edges and no
# compiler cache can skip them (.kiro/specs/mold-linker/ has the measured
# effect on this tree).
#
# add_link_options(), not CMAKE_*_LINKER_FLAGS: the latter propagate into
# every try_compile(), so switching linkers could change what find_package()
# and the check_* probes detect. vcpkg packages are built by a separate
# `vcpkg install` step and never see this.
#
# `auto` uses mold if the compiler accepts -fuse-ld=mold and otherwise
# changes nothing. It does not fall back to lld: a machine without mold gets
# the build it always had, not a third linker nobody tests. CI asks for mold
# by name so a missing package fails here instead of linking with ld.bfd.
#
# Revert with -DKYTHIRA_LINKER=default.
set(KYTHIRA_LINKER "auto" CACHE STRING
    "Linker: auto (mold if usable, else the compiler default), mold, lld or default")
set_property(CACHE KYTHIRA_LINKER PROPERTY STRINGS auto mold lld default)

include(CheckLinkerFlag)

# Probe -fuse-ld=<name>, re-probing when the linker binary on PATH changes.
# check_linker_flag() caches its result, so without the path check a tree
# first configured before mold was installed would stay on ld.bfd forever:
# the silent no-op the launcher block above also guards against.
function(kythira_probe_linker name out)
    string(TOUPPER "${name}" upper)
    # find_program() does not search again once it has a cached hit, so a
    # linker uninstalled since the last configure would otherwise be passed
    # to every link and fail the build rather than falling back.
    if(KYTHIRA_${upper}_PROGRAM AND NOT EXISTS "${KYTHIRA_${upper}_PROGRAM}")
        unset(KYTHIRA_${upper}_PROGRAM CACHE)
    endif()
    find_program(KYTHIRA_${upper}_PROGRAM NAMES "ld.${name}" "${name}")
    if(NOT KYTHIRA_${upper}_PROGRAM)
        set(${out} FALSE PARENT_SCOPE)
        return()
    endif()
    if(NOT "${KYTHIRA_${upper}_PROGRAM}" STREQUAL "${_KYTHIRA_${upper}_PROBED_PATH}")
        unset(KYTHIRA_LINKER_ACCEPTS_${upper} CACHE)
        set(_KYTHIRA_${upper}_PROBED_PATH "${KYTHIRA_${upper}_PROGRAM}"
            CACHE INTERNAL "")
    endif()
    check_linker_flag(CXX "-fuse-ld=${name}" KYTHIRA_LINKER_ACCEPTS_${upper})
    set(${out} "${KYTHIRA_LINKER_ACCEPTS_${upper}}" PARENT_SCOPE)
endfunction()

set(_kythira_linker "")
if(KYTHIRA_LINKER STREQUAL "auto")
    kythira_probe_linker(mold _kythira_linker_ok)
    if(_kythira_linker_ok)
        set(_kythira_linker mold)
    endif()
elseif(KYTHIRA_LINKER STREQUAL "mold" OR KYTHIRA_LINKER STREQUAL "lld")
    kythira_probe_linker(${KYTHIRA_LINKER} _kythira_linker_ok)
    if(NOT _kythira_linker_ok)
        # Fatal for the same reason as an explicit compiler launcher: CI asked
        # for mold, and quietly linking with ld.bfd would stay green.
        message(FATAL_ERROR
            "KYTHIRA_LINKER=${KYTHIRA_LINKER} but ${CMAKE_CXX_COMPILER} "
            "does not accept -fuse-ld=${KYTHIRA_LINKER}")
    endif()
    set(_kythira_linker ${KYTHIRA_LINKER})
elseif(NOT KYTHIRA_LINKER STREQUAL "default")
    message(FATAL_ERROR "KYTHIRA_LINKER must be auto, mold, lld or default, "
                        "got \"${KYTHIRA_LINKER}\"")
endif()

if(_kythira_linker)
    # Applies to every target defined after this point in this directory and
    # below, which is all of them: no target precedes this block. It does not
    # reach try_compile() or imported targets.
    add_link_options("-fuse-ld=${_kythira_linker}")
    string(TOUPPER "${_kythira_linker}" _kythira_linker_upper)
    execute_process(COMMAND "${KYTHIRA_${_kythira_linker_upper}_PROGRAM}" --version
                    OUTPUT_VARIABLE _kythira_linker_version
                    OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET)
    message(STATUS "linker: ${_kythira_linker_version} "
                   "(${KYTHIRA_${_kythira_linker_upper}_PROGRAM})")
    unset(_kythira_linker_upper)
    unset(_kythira_linker_version)
else()
    message(STATUS "linker: default")
endif()
unset(_kythira_linker)
unset(_kythira_linker_ok)

# Concurrent link steps (Ninja only). mold uses every core for each link, and
# a static link of a Folly/Boost/OpenSSL test binary is one of the larger
# memory consumers on a -j3 runner, so a memory-constrained job can cap how
# many run at once. Empty, the default, leaves links unpooled as before.
# CMAKE_JOB_POOL_LINK only applies to targets created after it is set, which
# is why this sits here and not beside the heavy_tu pool further down.
set(KYTHIRA_LINK_JOBS "" CACHE STRING
    "Maximum concurrent link steps (Ninja only); empty means unlimited")
if(NOT KYTHIRA_LINK_JOBS STREQUAL "")
    if(NOT KYTHIRA_LINK_JOBS MATCHES "^[1-9][0-9]*$")
        message(FATAL_ERROR "KYTHIRA_LINK_JOBS must be a positive integer, "
                            "got \"${KYTHIRA_LINK_JOBS}\"")
    endif()
    set_property(GLOBAL APPEND PROPERTY JOB_POOLS
                 kythira_link=${KYTHIRA_LINK_JOBS})
    set(CMAKE_JOB_POOL_LINK kythira_link)
endif()

# Code coverage support. CONFIG_COVERAGE (cmake/Kconfig.cmake) pre-seeds this
# cache entry when Kconfig is engaged; set(... CACHE ...) without FORCE only
# takes effect if the cache entry doesn't already exist, so an explicit
# -DENABLE_COVERAGE=ON on the command line (legacy, no Kconfig involved)
# always wins over KCONFIG_COVERAGE, and the option() call below is always a
# no-op once either has run.
if(DEFINED KCONFIG_COVERAGE)
    set(ENABLE_COVERAGE ${KCONFIG_COVERAGE} CACHE BOOL "Build with gcov coverage instrumentation")
endif()
option(ENABLE_COVERAGE "Build with gcov coverage instrumentation" OFF)

if(ENABLE_COVERAGE)
    if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        message(FATAL_ERROR
            "ENABLE_COVERAGE requires Clang for source-based coverage "
            "(current compiler: ${CMAKE_CXX_COMPILER_ID}). "
            "Reconfigure with -DCMAKE_CXX_COMPILER=clang++")
    endif()
    if(NOT CMAKE_BUILD_TYPE)
        set(CMAKE_BUILD_TYPE Debug CACHE STRING "Build type" FORCE)
        message(STATUS "ENABLE_COVERAGE: forcing CMAKE_BUILD_TYPE=Debug")
    endif()
    set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -fprofile-instr-generate -fcoverage-mapping")
    # Line tables, not full DWARF. Coverage reads only the
    # __llvm_covmap/__llvm_covfun/__llvm_prf_* sections, so the type and
    # variable DWARF that Debug's -g adds is dead weight here, and it is most
    # of the build: measured on beast_server_test (clang 18, mold), -g made a
    # 146 MB binary from a 75 MB object; line tables alone make 63 MB from
    # 43 MB, with an identical llvm-cov report. Line tables still give
    # backtraces file:line. This option comes after CMAKE_CXX_FLAGS_DEBUG on
    # the command line, and the last -g* flag wins. Set it to -g to get full
    # debug info back for a debugging session.
    set(KYTHIRA_COVERAGE_DEBUG_INFO "-gline-tables-only" CACHE STRING
        "Debug-info flag for ENABLE_COVERAGE builds (-gline-tables-only, -g, -g0)")
    if(KYTHIRA_COVERAGE_DEBUG_INFO)
        add_compile_options("$<$<COMPILE_LANGUAGE:C,CXX>:${KYTHIRA_COVERAGE_DEBUG_INFO}>")
    endif()
    # Strip executables at link time. After the debug-info change above, a
    # CI coverage run still held 117 GiB of executables (1,065 of them),
    # mostly .symtab/.strtab: every instrumented function also carries
    # __profc_/__profd_ symbols with its full mangled name. mold's
    # --strip-all drops the symbol tables and debug sections but keeps the
    # non-allocated __llvm_covfun/__llvm_covmap sections llvm-cov reads
    # (llvm-strip --strip-all does not, so a post-link strip would break
    # the report). Measured on beast_server_test: 63 MB -> 18 MB, and
    # llvm-cov report and show output byte for byte the same. The cost is
    # unsymbolized crash backtraces in this build only, so it is opt-in;
    # ci.yml's Coverage job turns it on.
    option(KYTHIRA_COVERAGE_STRIP
        "Link ENABLE_COVERAGE executables with --strip-all (keeps coverage sections under mold)" OFF)
    if(KYTHIRA_COVERAGE_STRIP)
        set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -Wl,--strip-all")
    endif()
    # -latomic: clang with GCC's libstdc++ doesn't provide __atomic_is_lock_free
    # as a compiler builtin the way GCC does; libatomic supplies it at link time.
    set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -fprofile-instr-generate -latomic")
    set(CMAKE_SHARED_LINKER_FLAGS "${CMAKE_SHARED_LINKER_FLAGS} -fprofile-instr-generate")
    message(STATUS "Source-based coverage enabled "
                   "(${CMAKE_CXX_COMPILER_ID} ${CMAKE_CXX_COMPILER_VERSION})")
endif()

# Sanitizer support. This project's own AddressSanitizer runs during the
# Boost.Beast and Proxygen transport specs' development
# (`.kiro/specs/boost-beast-http-transport/`/`.kiro/specs/proxygen-http-transport/`
# design.md/tasks.md, the July 28, 2026 entry in `doc/changelog/`) were all
# ad hoc (`g++-13 -std=c++23 -fsanitize=address`, run and discarded, never
# a registered build configuration) — both specs' tasks.md flagged a
# registered, repeatable sanitizer build as their own last open follow-up.
# This is the first sanitizer-support CMake option this project has,
# following `ENABLE_COVERAGE`'s own established shape immediately above
# (plain cache-variable-driven flags appended to
# `CMAKE_CXX_FLAGS`/`CMAKE_EXE_LINKER_FLAGS`) rather than introducing
# CMakePresets.json, which this project doesn't otherwise use anywhere.
set(KYTHIRA_SANITIZER "" CACHE STRING
    "Sanitizer to build with: empty (none, default), 'thread', or 'address'")
set_property(CACHE KYTHIRA_SANITIZER PROPERTY STRINGS "" thread address)

if(NOT KYTHIRA_SANITIZER STREQUAL "" AND ENABLE_COVERAGE)
    message(FATAL_ERROR "KYTHIRA_SANITIZER and ENABLE_COVERAGE are mutually exclusive "
                        "(both instrument every translation unit, and LLVM source-based "
                        "coverage's own instrumentation is not sanitizer-safe)")
endif()

if(KYTHIRA_SANITIZER STREQUAL "thread")
    if(NOT CMAKE_BUILD_TYPE)
        set(CMAKE_BUILD_TYPE Debug CACHE STRING "Build type" FORCE)
        message(STATUS "KYTHIRA_SANITIZER=thread: forcing CMAKE_BUILD_TYPE=Debug")
    endif()
    set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -fsanitize=thread")
    set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -fsanitize=thread")
    message(STATUS "ThreadSanitizer enabled (KYTHIRA_SANITIZER=thread)")
elseif(KYTHIRA_SANITIZER STREQUAL "address")
    if(NOT CMAKE_BUILD_TYPE)
        set(CMAKE_BUILD_TYPE Debug CACHE STRING "Build type" FORCE)
        message(STATUS "KYTHIRA_SANITIZER=address: forcing CMAKE_BUILD_TYPE=Debug")
    endif()
    set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -fsanitize=address -fno-omit-frame-pointer")
    set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -fsanitize=address")
    message(STATUS "AddressSanitizer enabled (KYTHIRA_SANITIZER=address)")
elseif(NOT KYTHIRA_SANITIZER STREQUAL "")
    message(FATAL_ERROR "KYTHIRA_SANITIZER must be empty, 'thread', or 'address', "
                        "got \"${KYTHIRA_SANITIZER}\"")
endif()

# vcpkg installs two copies of every static library -- a debug one built
# without NDEBUG and a release one built with it -- and CMake chooses between
# them per *imported configuration*. `RelWithDebInfo` and `MinSizeRel` have no
# imported configuration of their own, so with no mapping CMake falls back to
# whichever configuration an imported target happens to list first: DEBUG,
# because `<pkg>-targets-debug.cmake` sorts ahead of `-release.cmake` in the
# glob its `-config.cmake` uses. Our own translation units, meanwhile, get
# `-DNDEBUG` under both of those build types, from CMake's own
# `CMAKE_CXX_FLAGS_<CONFIG>` defaults.
#
# For folly and proxygen that is not a cosmetic difference. NDEBUG changes
# their class layouts: `sizeof(proxygen::HTTPSessionBase)` is 1624 with it and
# 1632 without, measured with this project's own include paths and defines. A
# RelWithDebInfo build therefore reads every field of a session the library
# itself constructed at an eight-byte-shifted offset, silently -- an ODR
# violation the linker cannot see, since both halves declare the same class.
#
# It is not hypothetical. `-DKYTHIRA_SANITIZER=address
# -DCMAKE_BUILD_TYPE=RelWithDebInfo` produced a build in which *every* Proxygen
# client transaction was refused: a freshly connected upstream session read back
# `getMaxConcurrentOutgoingStreams() == 0` and `getNumStreams() == 2839225156`
# where the same code in a Release build read 1 and 0. That cost three
# investigation sessions of `.kiro/specs/multi-raft-performance/` task 5, which
# attributed the resulting refusal storm to the transport.
#
# Same class of defect as the `__ARM_NEON` layout mismatch documented at the top
# of this file, different trigger. The trailing "" lets an imported target that
# publishes only a configuration-less location still resolve.
set(CMAKE_MAP_IMPORTED_CONFIG_RELWITHDEBINFO Release "")
set(CMAKE_MAP_IMPORTED_CONFIG_MINSIZEREL Release "")

# Find dependencies
# Boost is a hard-required core dependency, outside Kconfig's control
# entirely -- it is not modeled as a CONFIG symbol and always runs
# unconditionally. Folly, by contrast, is CONFIG_FOLLY-gated like any other
# optional dependency in the "Futures" menu (Kconfig): every other backend
# it coexists alongside (stdexec, boost) is gated the same way, and
# CONFIG_FOLLY/CONFIG_STDEXEC_BACKEND/CONFIG_BOOST_FUTURE_BACKEND together
# enforce that at least one backend stays selected (see the Kconfig
# "comment" beneath them, and the hard configure-time check below).
# Deselecting CONFIG_FOLLY with another default backend selected builds the
# Raft core, certificate_authority, most cmd/ binaries and most of tests/
# without Folly: ci.yml's no-folly job builds and tests exactly that against
# a vcpkg prefix with Folly deleted from it, and
# configs/no-folly-test-allowlist.txt names every test the configuration
# drops and why (examples/, the Folly concept-wrapper tests, the proxygen
# transport, and a list of over-wide gates tracked in doc/TODO.md).
kythira_find_optional(FOLLY folly)
find_package(Boost QUIET COMPONENTS system thread unit_test_framework json context beast)
kythira_find_optional(HTTP_TRANSPORT httplib)
kythira_find_optional(OPENSSL OpenSSL)

# Find libcoap using CMake config (vcpkg) or PkgConfig (system)
#
# Two symbols, not one. `COAP_TRANSPORT` decides whether the transport is built
# at all -- `KYTHIRA_BUILD_COAP_TRANSPORT` below carries that answer to every
# CoAP target, including the 45 test binaries in tests/CMakeLists.txt, which
# until August 10, 2026 were gated on `TARGET Folly::folly` and so were never
# connected to this symbol: setting it n produced a byte-identical build.
# `COAP_BACKEND_LIBCOAP` decides whether the libcoap wire implementation is one
# of the backends built into it, making libcoap symmetrical with
# COAP_TRANSPORT_LIBNYOCI and COAP_TRANSPORT_CANTCOAP below.
#
# The combination "transport on, every backend off" is deliberate and
# supported: it builds the backend-free surface. `LIBCOAP_FOUND` stays purely a
# statement about the library being present, which is what the
# `LIBCOAP_AVAILABLE` wiring further down keys on.
set(KYTHIRA_BUILD_COAP_TRANSPORT FALSE)
kythira_kconfig_gate(COAP_TRANSPORT)
if(_KYTHIRA_GATE_COAP_TRANSPORT)
    set(KYTHIRA_BUILD_COAP_TRANSPORT TRUE)
endif()

kythira_forget_pkg_found(LIBCOAP)
kythira_kconfig_gate(COAP_BACKEND_LIBCOAP)
if(_KYTHIRA_GATE_COAP_TRANSPORT AND _KYTHIRA_GATE_COAP_BACKEND_LIBCOAP)
    find_package(libcoap QUIET CONFIG)
    if(NOT libcoap_FOUND)
        # Fallback to PkgConfig for system installations
        find_package(PkgConfig QUIET)
        if(PkgConfig_FOUND)
            pkg_check_modules(LIBCOAP QUIET libcoap-3)
        endif()
    else()
        # Set LIBCOAP_FOUND for consistency with pkg-config path
        set(LIBCOAP_FOUND TRUE)
        # vcpkg's CONFIG-mode package exports a proper imported target
        # (libcoap::coap-3), not the pkg-config-style LIBCOAP_LIBRARIES/
        # LIBCOAP_INCLUDE_DIRS/LIBCOAP_CFLAGS_OTHER variables the
        # pkg_check_modules() fallback above populates. Setting
        # LIBCOAP_LIBRARIES to the target name lets the single shared
        # target_link_libraries() call below work for both paths --
        # linking an imported target also pulls in its own
        # INTERFACE_INCLUDE_DIRECTORIES for free, so
        # LIBCOAP_INCLUDE_DIRS/LIBCOAP_CFLAGS_OTHER don't need setting
        # here. Without this, every CONFIG-mode (i.e. every vcpkg) build
        # silently linked nothing at all despite libcoap_FOUND being
        # true, and every #ifdef LIBCOAP_AVAILABLE code path in
        # coap_transport_impl.hpp compiled out to its stub branch
        # instead -- confirmed directly: no coap_*_test.cpp in this
        # project ever actually exercised the real libcoap-backed
        # implementation before this fix.
        set(LIBCOAP_LIBRARIES libcoap::coap-3)
    endif()
endif()
# The requirement belongs to the backend symbol, not the feature: under the
# split above, "transport on, libcoap off" is a legal configuration, so
# requiring libcoap whenever COAP_TRANSPORT=y would contradict it. Keying on
# COAP_BACKEND_LIBCOAP preserves what this line was actually for -- strict mode
# still fails fast if libcoap stops being installable in an image that asked
# for it.
kythira_kconfig_require(COAP_BACKEND_LIBCOAP LIBCOAP_FOUND "libcoap")

# coap-transport-libnyoci spec: libnyoci backs a *second* implementation of the
# same network_client/network_server concepts the libcoap-backed
# coap_client/coap_server satisfy (include/raft/coap_transport_libnyoci_impl.hpp).
# Structurally identical to the LIBCOAP_FOUND -> LIBCOAP_AVAILABLE wiring above,
# with three deliberate differences:
#
#  * Discovery is pkg-config only. libnyoci is autotools and ships no CMake
#    config package at all, so there is no find_package(... CONFIG) first
#    attempt -- only the pkg_check_modules path libcoap uses as its *fallback*.
#  * It defaults to OFF (CONFIG_COAP_TRANSPORT_LIBNYOCI=n, and the vcpkg
#    "coap-libnyoci" feature is opt-in), so a normal build neither fetches nor
#    links it -- Requirement 2.1.
#  * It does not depend on COAP_TRANSPORT. The two backends are additive and
#    coexist at link time (Requirement 2.4), verified by linking a program that
#    calls into both archives. The two export exactly one name in common --
#    coap_insert_option -- and that is survivable only because these are static
#    archives: the linker pulls an object file solely to satisfy an undefined
#    symbol, and no translation unit references both libraries (it cannot; their
#    headers are mutually exclusive, see coap_transport_config.hpp). If either
#    is ever built shared, or a third name starts overlapping, revisit this.
kythira_forget_pkg_found(LIBNYOCI)
kythira_kconfig_gate(COAP_TRANSPORT_LIBNYOCI)
if(_KYTHIRA_GATE_COAP_TRANSPORT_LIBNYOCI)
    find_package(PkgConfig QUIET)
    if(PkgConfig_FOUND)
        # IMPORTED_TARGET, not the bare LIBNYOCI_* variables: vcpkg rewrites
        # .pc files to be relocatable (prefix=${pcfiledir}/../..), so the
        # variables hold paths under vcpkg_installed/ inside the source tree,
        # and putting those on network_simulator's INTERFACE properties fails
        # the install(EXPORT) at generate time ("prefixed in the source
        # directory"). An imported target keeps them off network_simulator.
        pkg_check_modules(LIBNYOCI QUIET IMPORTED_TARGET libnyoci)
    endif()
endif()
kythira_kconfig_require(COAP_TRANSPORT_LIBNYOCI LIBNYOCI_FOUND "libnyoci")

# coap-transport-cantcoap spec: a *third* implementation of the same
# network_client/network_server concepts, this one over cantcoap
# (include/raft/coap_transport_cantcoap_impl.hpp). Unlike libcoap and libnyoci,
# cantcoap is a message codec only -- no socket, no reliability, no block-wise,
# no DTLS -- so the adapter supplies all of that itself.
#
# Discovery is find_package(... CONFIG) against the config package the overlay
# port's vendored CMakeLists exports, not pkg-config: cantcoap ships no build
# system at all, so the port supplies both. Defaults OFF and does not depend on
# COAP_TRANSPORT; all three backends are additive.
kythira_kconfig_gate(COAP_TRANSPORT_CANTCOAP)
if(_KYTHIRA_GATE_COAP_TRANSPORT_CANTCOAP)
    find_package(cantcoap QUIET CONFIG)
endif()
kythira_kconfig_require(COAP_TRANSPORT_CANTCOAP cantcoap_FOUND "cantcoap")

# grpc-transport spec: gRPC + Protocol Buffers back a third full-concept-family
# transport (.kiro/specs/grpc-transport/). Optional and gracefully degrading,
# exactly like libcoap above: probed only when CONFIG_GRPC_TRANSPORT is wanted,
# skipped-with-a-warning when gRPC/Protobuf are absent, and a hard configure
# failure only under KYTHIRA_KCONFIG_STRICT. gRPC pulls Protobuf in
# transitively via the vcpkg `grpc` port, but we find_package(Protobuf)
# explicitly too so the protobuf::protoc / gRPC::grpc_cpp_plugin codegen
# targets are guaranteed to be imported.
#
# The `gRPC_FOUND AND Protobuf_FOUND` test lives *inside* the gate, and the
# variable is initialised to FALSE before it. Written that way on purpose: this
# block shares `Protobuf_FOUND` with the PROTOBUF_SERIALIZER block below, and
# with the test outside the gate the result depended on which block CMake had
# already executed. It happened to be correct only because this one runs first,
# so neither variable is populated yet when the test is reached. Moving these
# two blocks, or adding a third protobuf consumer above this line, would have
# silently made `CONFIG_GRPC_TRANSPORT=n` stop disabling the transport — the
# exact defect that `CONFIG_PROTOBUF_SERIALIZER` shipped with. Correctness here
# should not be a property of statement order.
set(GRPC_TRANSPORT_FOUND FALSE)
kythira_kconfig_gate(GRPC_TRANSPORT)
if(_KYTHIRA_GATE_GRPC_TRANSPORT)
    find_package(gRPC CONFIG QUIET)
    find_package(Protobuf CONFIG QUIET)
    if(gRPC_FOUND AND Protobuf_FOUND)
        set(GRPC_TRANSPORT_FOUND TRUE)
    endif()
endif()
kythira_kconfig_require(GRPC_TRANSPORT GRPC_TRANSPORT_FOUND "grpc")

# oci-cloud-provider spec: OCI Instance Pool quorum management and Certificates
# Management certificate issuance, both speaking the OCI REST API directly.
#
# No find_package and no kythira_kconfig_require, unlike every gate above. That
# is not an omission: there is no OCI SDK to probe. The providers hand-roll OCI
# Request Signing v1 over OpenSSL and send it with httplib
# (include/raft/oci_signing.hpp, include/raft/oci_http_client.hpp), and all
# three of OpenSSL, httplib and boost::json are unconditional dependencies. So
# these gates answer "is OCI support wanted?" rather than "was a dependency
# found?", and there is no configuration in which wanting it can fail — which
# is why adding a `require` here would assert something that cannot be false.
kythira_kconfig_gate(OCI_QUORUM_MANAGER)
kythira_kconfig_gate(OCI_CERTIFICATES_PROVIDER)
kythira_kconfig_gate(OCI_OBJECT_PERSISTENCE)
if(_KYTHIRA_GATE_OCI_QUORUM_MANAGER OR _KYTHIRA_GATE_OCI_CERTIFICATES_PROVIDER
        OR _KYTHIRA_GATE_OCI_OBJECT_PERSISTENCE)
    # The signing/HTTP layer is shared, so it is built when *any* of the three
    # components is wanted rather than being duplicated under each.
    #
    # OCI_OBJECT_PERSISTENCE belongs in this condition and not merely beside it:
    # oci_object_storage_client is built on oci_http_client and oci_signing, so a
    # configuration that wanted object persistence with both other components off
    # would otherwise ask for a client whose transport was never built.
    set(KYTHIRA_OCI_SHARED TRUE)
    message(STATUS "OCI support: enabled (quorum_manager=${_KYTHIRA_GATE_OCI_QUORUM_MANAGER}, "
                   "certificates_provider=${_KYTHIRA_GATE_OCI_CERTIFICATES_PROVIDER}, "
                   "object_persistence=${_KYTHIRA_GATE_OCI_OBJECT_PERSISTENCE})")
else()
    set(KYTHIRA_OCI_SHARED FALSE)
    message(STATUS "OCI support: disabled by Kconfig")
endif()
if(NOT _KYTHIRA_GATE_OCI_OBJECT_PERSISTENCE)
    message(STATUS "oci_object_storage_client disabled (CONFIG_OCI_OBJECT_PERSISTENCE=n)")
endif()

# alibaba-cloud-services spec: ESS quorum management and OSS-backed Raft
# persistence, both speaking the Alibaba REST APIs directly.
#
# No find_package and no kythira_kconfig_require, for exactly the reason the
# OCI block above documents: there is no Alibaba SDK to probe. The components
# hand-roll ACS3-HMAC-SHA256 (control plane) and OSS V4 (data plane) signing
# over OpenSSL and send with httplib, and OpenSSL/httplib/boost::json are all
# unconditional dependencies. These gates answer "is Alibaba support wanted?".
kythira_kconfig_gate(ALIBABA_QUORUM_MANAGER)
kythira_kconfig_gate(ALIBABA_OSS_PERSISTENCE)
if(_KYTHIRA_GATE_ALIBABA_QUORUM_MANAGER OR _KYTHIRA_GATE_ALIBABA_OSS_PERSISTENCE)
    # The signing/HTTP layer is shared, so it is built when *either*
    # component is wanted rather than being duplicated under each.
    set(KYTHIRA_ALIBABA_SHARED TRUE)
    message(STATUS "Alibaba support: enabled (quorum_manager=${_KYTHIRA_GATE_ALIBABA_QUORUM_MANAGER}, "
                   "oss_persistence=${_KYTHIRA_GATE_ALIBABA_OSS_PERSISTENCE})")
else()
    set(KYTHIRA_ALIBABA_SHARED FALSE)
    message(STATUS "Alibaba support: disabled by Kconfig")
endif()

# ion-rpc-serializer spec: Amazon Ion (via the ion-c C library) backs a second
# rpc_serializer implementation (ion_rpc_serializer, include/raft/ion_serializer.hpp)
# alongside json_rpc_serializer. Optional and gracefully degrading, exactly like
# libcoap/grpc above: probed only when CONFIG_ION_SERIALIZER is wanted, skipped
# with a warning when ion-c is absent, and a hard configure failure only under
# KYTHIRA_KCONFIG_STRICT. ion-c is provided by the opt-in vcpkg "ion" feature
# (vcpkg-overlays/ion-c overlay port) and is not part of a default install, so
# the common case here is "not found -> Ion serializer unavailable, rest of the
# project unaffected". See .kiro/specs/ion-rpc-serializer/ for the full design.
kythira_kconfig_gate(ION_SERIALIZER)
if(_KYTHIRA_GATE_ION_SERIALIZER)
    find_package(ionc CONFIG QUIET)
endif()
kythira_kconfig_require(ION_SERIALIZER ionc_FOUND "ion-c")

if(ionc_FOUND)
    # ion_serializer.hpp is header-only (like json_serializer.hpp); this
    # INTERFACE target exists purely to hand ion-c linkage + include dirs +
    # the KYTHIRA_ION_SERIALIZER_AVAILABLE define to consuming targets, so a
    # consumer only needs target_link_libraries(... raft_ion_serializer).
    add_library(raft_ion_serializer INTERFACE)
    # ion-c's config package namespaces its imported target as IonC::ionc
    # (project(IonC)); accept the plausible variants so a future upstream
    # rename doesn't silently drop the link.
    if(TARGET IonC::ionc)
        target_link_libraries(raft_ion_serializer INTERFACE IonC::ionc)
    elseif(TARGET ionc::ionc)
        target_link_libraries(raft_ion_serializer INTERFACE ionc::ionc)
    elseif(TARGET ionc)
        target_link_libraries(raft_ion_serializer INTERFACE ionc)
    endif()
    target_include_directories(raft_ion_serializer INTERFACE
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:include>
    )
    # ion-c's own ion_decimal.h #errors ("DECNUMDIGITS must be defined to be
    # >= DECQUAD_Pmax") unless every translation unit that includes it also
    # defines DECNUMDIGITS -- decNumber/decQuad values must be laid out
    # identically between ion-c's own compiled library and any consumer's
    # includes of its headers. ion-c's own CMakeLists.txt sets this via
    # add_definitions(-DDECNUMDIGITS=${IONC_DECIMAL_NUM_DIGITS}) with a
    # default of "34", which is directory-scoped and not exported on
    # IonC::ionc's usage requirements, so consumers never inherit it
    # transitively -- confirmed directly (a fresh consumer build failed with
    # exactly that #error until this was added). vcpkg-overlays/ion-c's
    # portfile.cmake does not override IONC_DECIMAL_NUM_DIGITS, so 34 (the
    # value ion-c itself was actually built with here) is correct; bump this
    # only in lockstep with that portfile if it ever passes a different
    # -DIONC_DECIMAL_NUM_DIGITS=... value.
    target_compile_definitions(raft_ion_serializer INTERFACE
        KYTHIRA_ION_SERIALIZER_AVAILABLE
        DECNUMDIGITS=34)
    target_compile_features(raft_ion_serializer INTERFACE cxx_std_23)
    message(STATUS "raft_ion_serializer target: enabled (.kiro/specs/ion-rpc-serializer/)")
else()
    # STATUS, not WARNING: ion-c ships behind the opt-in "ion" vcpkg feature and
    # is absent in a default install, so "not found" is the expected common case
    # here (unlike the default-present libcoap/grpc), and a per-configure warning
    # would just be noise. KYTHIRA_KCONFIG_STRICT still hard-fails via the
    # kythira_kconfig_require() call above when ION_SERIALIZER is explicitly on.
    message(STATUS "ion-c not found — Ion RPC serializer disabled (opt-in vcpkg feature: ion).")
endif()

# persistent-state-machine spec task 5: a kv_engine on RocksDB. Opt-in like
# Ion (vcpkg feature "rocksdb", Kconfig ENGINE_ROCKSDB default n). Only
# src/rocksdb_kv_engine.cpp includes RocksDB headers; consumers see the pimpl
# header and link raft_rocksdb_engine, so with the option off nothing in the
# tree touches RocksDB (Requirement 7.3).
kythira_kconfig_gate(ENGINE_ROCKSDB)
if(_KYTHIRA_GATE_ENGINE_ROCKSDB)
    find_package(RocksDB CONFIG QUIET)
endif()
kythira_kconfig_require(ENGINE_ROCKSDB RocksDB_FOUND "RocksDB")

if(RocksDB_FOUND AND _KYTHIRA_GATE_ENGINE_ROCKSDB)
    add_library(raft_rocksdb_engine STATIC src/rocksdb_kv_engine.cpp)
    if(TARGET RocksDB::rocksdb)
        target_link_libraries(raft_rocksdb_engine PRIVATE RocksDB::rocksdb)
    else()
        target_link_libraries(raft_rocksdb_engine PRIVATE RocksDB::rocksdb-shared)
    endif()
    # network_simulator (PUBLIC), as for certificate_authority: the pimpl
    # header reaches raft/types.hpp and so the future backend, which needs
    # the Folly/glog compile definitions and links that target carries.
    target_link_libraries(raft_rocksdb_engine PUBLIC kythira_core_headers network_simulator
                                                     OpenSSL::Crypto)
    target_compile_definitions(raft_rocksdb_engine PUBLIC KYTHIRA_ENGINE_ROCKSDB_AVAILABLE)
    target_compile_features(raft_rocksdb_engine PUBLIC cxx_std_23)
    message(STATUS "raft_rocksdb_engine target: enabled (.kiro/specs/persistent-state-machine/)")
else()
    message(STATUS "RocksDB not found or disabled — rocksdb_kv_engine unavailable (opt-in vcpkg feature: rocksdb).")
endif()

# Find libldns using PkgConfig (system installation; pc file is named "ldns")
kythira_forget_pkg_found(LIBLDNS)
kythira_kconfig_gate(DNS_DISCOVERY)
if(_KYTHIRA_GATE_DNS_DISCOVERY)
    find_package(PkgConfig QUIET)
    if(PkgConfig_FOUND)
        pkg_check_modules(LIBLDNS QUIET ldns)
    endif()
endif()
kythira_kconfig_require(DNS_DISCOVERY LIBLDNS_FOUND "libldns")

# protobuf-rpc-serializer spec: a Protocol Buffers implementation of the
# rpc_serializer concept (include/raft/protobuf_serializer.hpp), alongside the
# existing json_rpc_serializer/cbor_rpc_serializer. Protobuf is used purely as
# an encoding library for the existing transport-agnostic serializer slot --
# there is NO gRPC dependency here, and this is deliberately independent of the
# (separately specified) grpc-transport: distinct .proto packages
# (kythira.raft.serializer.v1 vs. kythira.raft.v1) let both coexist in one
# build. Gracefully optional, mirroring COAP_TRANSPORT: try the vcpkg CONFIG
# package first, then fall back to CMake's module-mode FindProtobuf for system
# installs. Both provide the protobuf::libprotobuf and protobuf::protoc targets
# this feature needs. See .kiro/specs/protobuf-rpc-serializer/ for the design.
#
# `PROTOBUF_SERIALIZER_FOUND` rather than bare `Protobuf_FOUND` at the use
# sites, and computed *inside* the gate. `Protobuf_FOUND` is not this feature's
# to read: the GRPC_TRANSPORT block above already calls
# find_package(Protobuf CONFIG QUIET) for its own codegen targets, so the
# variable is set whenever gRPC is enabled — which is the default. Gating the
# probe while testing `Protobuf_FOUND` downstream therefore did nothing at all:
# `CONFIG_PROTOBUF_SERIALIZER=n` still produced a build with the serializer,
# its target and its four test binaries, silently and with no warning. What
# actually controlled this feature was CONFIG_GRPC_TRANSPORT.
#
# The gRPC block above follows the same rule: its
# `if(gRPC_FOUND AND Protobuf_FOUND)` sits inside its own gate, so neither
# block's answer depends on which of them CMake runs first.
set(PROTOBUF_SERIALIZER_FOUND FALSE)
kythira_kconfig_gate(PROTOBUF_SERIALIZER)
if(_KYTHIRA_GATE_PROTOBUF_SERIALIZER)
    find_package(Protobuf CONFIG QUIET)
    if(NOT Protobuf_FOUND)
        find_package(Protobuf QUIET)
    endif()
    if(Protobuf_FOUND)
        set(PROTOBUF_SERIALIZER_FOUND TRUE)
    endif()
endif()
kythira_kconfig_require(PROTOBUF_SERIALIZER PROTOBUF_SERIALIZER_FOUND "protobuf")

# EDHOC support (coap-transport-security spec, Requirement 5) — optional;
# only present when vcpkg installed with the "edhoc" feature enabled (it
# requires a Rust toolchain to build from source; see
# vcpkg-overlays/lakers/README.md). Absent by default, in which case
# LAKERS_AVAILABLE stays undefined and oscore_bootstrap::edhoc fails
# construction with a descriptive error instead of silently degrading.
kythira_find_optional(EDHOC lakers CONFIG)

# stdexec-future-backend spec: a second, sender/receiver-based Future/
# Promise/Executor implementation alongside the default Folly one. A
# default (non-feature-gated) dependency, same as folly — see
# vcpkg-overlays/stdexec/README.md for why it's an overlay port.
find_package(stdexec CONFIG QUIET)

# boost-beast-http-transport spec: a second network_client/network_server
# implementation alongside the existing cpp-httplib-backed one
# (include/raft/http_transport.hpp). boost-beast is a default (unconditional,
# not Kconfig-gated) vcpkg dependency, same as stdexec above — it is
# header-only and low-cost, so there is no reason to make vcpkg itself skip
# installing it the way EDHOC's Rust-toolchain-requiring lakers dependency
# is skipped via a real vcpkg "feature" (COMPONENTS beast is always
# requested as part of the single unified Boost find_package() call,
# above, the same way COMPONENTS json already is). Requirement 17.2 calls
# for gating this feature's own targets/tests through
# kythira_kconfig_gate/kythira_kconfig_require -- the same machinery every
# other optional dependency in this project uses -- rather than a bespoke
# option()/CACHE BOOL check (unlike KYTHIRA_BUILD_BOOST_FUTURE_BACKEND
# below, which predates this convention).
kythira_kconfig_gate(BOOST_BEAST_TRANSPORT)
set(KYTHIRA_BUILD_BOOST_BEAST_TRANSPORT FALSE)
if(_KYTHIRA_GATE_BOOST_BEAST_TRANSPORT AND TARGET Boost::beast)
    set(KYTHIRA_BUILD_BOOST_BEAST_TRANSPORT TRUE)
    message(STATUS "boost-beast HTTP transport enabled (.kiro/specs/boost-beast-http-transport/)")
else()
    message(STATUS "boost-beast HTTP transport disabled (Boost::beast not found, or CONFIG_BOOST_BEAST_TRANSPORT=n)")
endif()
kythira_kconfig_require(BOOST_BEAST_TRANSPORT KYTHIRA_BUILD_BOOST_BEAST_TRANSPORT "Boost::beast")

# proxygen-http-transport spec: a third network_client/network_server
# implementation, backed by Meta's Proxygen (itself built directly on
# Folly's EventBase/AsyncSocket). Unlike boost-beast above, proxygen is a
# genuinely optional vcpkg dependency (Requirement 20.1) -- it unconditionally
# depends on folly, which is itself CONFIG_FOLLY-gated in this project
# (doc/TODO.md's Folly-decoupling entries), so enabling this feature
# requires both `TARGET proxygen::proxygen` *and* `TARGET Folly::folly` to
# be present, not either alone (Requirement 20.4). See
# .kiro/specs/proxygen-http-transport/ for the full design.
kythira_find_optional(PROXYGEN_TRANSPORT proxygen CONFIG)

kythira_kconfig_gate(PROXYGEN_TRANSPORT)
set(KYTHIRA_BUILD_PROXYGEN_TRANSPORT FALSE)
if(_KYTHIRA_GATE_PROXYGEN_TRANSPORT AND TARGET proxygen::proxygen AND TARGET Folly::folly)
    set(KYTHIRA_BUILD_PROXYGEN_TRANSPORT TRUE)
    message(STATUS "Proxygen HTTP transport enabled (.kiro/specs/proxygen-http-transport/)")
else()
    message(STATUS "Proxygen HTTP transport disabled "
                    "(proxygen and/or Folly not found, or CONFIG_PROXYGEN_TRANSPORT=n)")
endif()
kythira_kconfig_require(PROXYGEN_TRANSPORT KYTHIRA_BUILD_PROXYGEN_TRANSPORT "proxygen::proxygen")

# redis-compatible-kv spec: a RESP gateway over multi_raft for sccache's
# redis backend. No new third-party dependency (Requirement 16.2): Boost.Asio
# is part of the unconditional Boost dependency and OpenSSL backs both the
# PBKDF2 secret records and the TLS listener. The gate exists so that a build
# can leave the gateway's headers, daemon and tests out entirely, which
# Requirement 16.4 checks by diffing the target list with the symbol ON and OFF.
kythira_kconfig_gate(REDIS_GATEWAY)
set(KYTHIRA_BUILD_REDIS_GATEWAY FALSE)
if(_KYTHIRA_GATE_REDIS_GATEWAY AND OpenSSL_FOUND AND Boost_FOUND)
    set(KYTHIRA_BUILD_REDIS_GATEWAY TRUE)
    message(STATUS "redis-compatible KV gateway enabled (.kiro/specs/redis-compatible-kv/)")
else()
    message(STATUS "redis-compatible KV gateway disabled (OpenSSL/Boost not found, or CONFIG_REDIS_GATEWAY=n)")
endif()
kythira_kconfig_require(REDIS_GATEWAY KYTHIRA_BUILD_REDIS_GATEWAY "OpenSSL")

# iam-compatible-auth spec: the services/iam/ module (IAM, STS and the policy
# evaluator front ends embed). Off unless CONFIG_IAM=y, like every new module;
# entered with add_subdirectory(services/iam) below, after tests/.
kythira_kconfig_gate(IAM)
set(KYTHIRA_BUILD_IAM FALSE)
if(_KYTHIRA_GATE_IAM AND DEFINED KCONFIG_IAM AND OpenSSL_FOUND AND Boost_FOUND)
    set(KYTHIRA_BUILD_IAM TRUE)
    message(STATUS "IAM module enabled (services/iam/, .kiro/specs/iam-compatible-auth/)")
else()
    message(STATUS "IAM module disabled (CONFIG_IAM=n, or OpenSSL/Boost not found)")
endif()
kythira_kconfig_require(IAM KYTHIRA_BUILD_IAM "OpenSSL")

# verifiable-ledger spec: the services/ledger/ module (tamper-evident ledgers
# of Ion documents). Off unless CONFIG_LEDGER=y, like every new module; needs
# ion-c (found above for CONFIG_ION_SERIALIZER) for documents and the Ion
# hash, and OpenSSL for SHA-256. Entered with add_subdirectory(services/ledger)
# below, after tests/.
kythira_kconfig_gate(LEDGER)
set(KYTHIRA_BUILD_LEDGER FALSE)
if(_KYTHIRA_GATE_LEDGER AND DEFINED KCONFIG_LEDGER AND TARGET raft_ion_serializer AND OpenSSL_FOUND)
    set(KYTHIRA_BUILD_LEDGER TRUE)
    message(STATUS "ledger module enabled (services/ledger/, .kiro/specs/verifiable-ledger/)")
else()
    message(STATUS "ledger module disabled (CONFIG_LEDGER=n, or ion-c/OpenSSL not found)")
endif()
kythira_kconfig_require(LEDGER KYTHIRA_BUILD_LEDGER "ion-c and OpenSSL")

# kinesis-compatible-streams spec: the services/kinesis/ module (a Kinesis
# Data Streams-compatible service). Off unless CONFIG_KINESIS=y, like every
# new module; needs OpenSSL (SigV4, segment digests, iterator tokens) and
# Boost (the Beast front end). Entered with add_subdirectory(services/kinesis)
# below, after tests/.
kythira_kconfig_gate(KINESIS)
set(KYTHIRA_BUILD_KINESIS FALSE)
if(_KYTHIRA_GATE_KINESIS AND DEFINED KCONFIG_KINESIS AND OpenSSL_FOUND AND Boost_FOUND)
    set(KYTHIRA_BUILD_KINESIS TRUE)
    message(STATUS "Kinesis module enabled (services/kinesis/, .kiro/specs/kinesis-compatible-streams/)")
else()
    message(STATUS "Kinesis module disabled (CONFIG_KINESIS=n, or OpenSSL/Boost not found)")
endif()
kythira_kconfig_require(KINESIS KYTHIRA_BUILD_KINESIS "OpenSSL and Boost")

# dynamodb-compatible-api spec: the services/dynamodb/ module (a
# DynamoDB-compatible service). Off unless CONFIG_DYNAMODB=y, like every new
# module; needs OpenSSL (SigV4) and Boost.JSON (the core AWS JSON codec).
# Entered with add_subdirectory(services/dynamodb) below, after tests/.
kythira_kconfig_gate(DYNAMODB)
set(KYTHIRA_BUILD_DYNAMODB FALSE)
if(_KYTHIRA_GATE_DYNAMODB AND DEFINED KCONFIG_DYNAMODB AND OpenSSL_FOUND AND Boost_FOUND)
    set(KYTHIRA_BUILD_DYNAMODB TRUE)
    message(STATUS "DynamoDB module enabled (services/dynamodb/, .kiro/specs/dynamodb-compatible-api/)")
else()
    message(STATUS "DynamoDB module disabled (CONFIG_DYNAMODB=n, or OpenSSL/Boost not found)")
endif()
kythira_kconfig_require(DYNAMODB KYTHIRA_BUILD_DYNAMODB "OpenSSL")

# virtual-hsm spec: the services/hsm/ module (a PKCS#11 software HSM on Raft).
# Off unless CONFIG_HSM=y, like every new module; needs OpenSSL 3, whose EVP
# interface every mechanism uses. Entered with add_subdirectory(services/hsm)
# below, after tests/.
kythira_kconfig_gate(HSM)
set(KYTHIRA_BUILD_HSM FALSE)
if(_KYTHIRA_GATE_HSM AND DEFINED KCONFIG_HSM AND OpenSSL_FOUND
   AND OPENSSL_VERSION VERSION_GREATER_EQUAL 3.0)
    set(KYTHIRA_BUILD_HSM TRUE)
    message(STATUS "HSM module enabled (services/hsm/, .kiro/specs/virtual-hsm/)")
else()
    message(STATUS "HSM module disabled (CONFIG_HSM=n, or OpenSSL 3 not found)")
endif()
kythira_kconfig_require(HSM KYTHIRA_BUILD_HSM "OpenSSL 3")

# kms-compatible-api spec: the services/kms/ module (AWS KMS's JSON 1.1 API,
# keys held by the virtual HSM, authorized by IAM key policies). Off unless
# CONFIG_KMS=y; Kconfig makes it depend on HSM and IAM, and it builds only
# when both of those modules do. Entered with add_subdirectory(services/kms)
# below, after the HSM.
kythira_kconfig_gate(KMS)
set(KYTHIRA_BUILD_KMS FALSE)
if(_KYTHIRA_GATE_KMS AND DEFINED KCONFIG_KMS AND KYTHIRA_BUILD_HSM AND KYTHIRA_BUILD_IAM)
    set(KYTHIRA_BUILD_KMS TRUE)
    message(STATUS "KMS module enabled (services/kms/, .kiro/specs/kms-compatible-api/)")
else()
    message(STATUS "KMS module disabled (CONFIG_KMS=n, or the HSM or IAM module is off)")
endif()
kythira_kconfig_require(KMS KYTHIRA_BUILD_KMS "the HSM or IAM module")
# sns-compatible-notifications spec: the services/sns/ module (an Amazon
# SNS-compatible publish/subscribe service). Off unless CONFIG_SNS=y, like
# every new module; needs OpenSSL (SigV4, message signatures) and Boost (the
# Beast front end). Entered with add_subdirectory(services/sns)
# below, after tests/.
kythira_kconfig_gate(SNS)
set(KYTHIRA_BUILD_SNS FALSE)
if(_KYTHIRA_GATE_SNS AND DEFINED KCONFIG_SNS AND OpenSSL_FOUND AND Boost_FOUND)
    set(KYTHIRA_BUILD_SNS TRUE)
    message(STATUS "SNS module enabled (services/sns/, .kiro/specs/sns-compatible-notifications/)")
else()
    message(STATUS "SNS module disabled (CONFIG_SNS=n, or OpenSSL/Boost not found)")
endif()
kythira_kconfig_require(SNS KYTHIRA_BUILD_SNS "OpenSSL and Boost")
# ec2-compatible-api spec: the services/ec2/ module (an Amazon EC2-compatible
# compute API, antikythera's controller). Off unless CONFIG_EC2=y, like every
# new module; needs OpenSSL (SigV4, the link's TLS), Boost (the Beast front
# end) and antikythera's wire formats from the antikythera-proto overlay port
# (proto::ec2_id for every ID it renders). Unlike khold it builds on every
# toolchain: the parts that need std::expected (antikythera's link codecs, so
# the vectors test, signing and the fleet layer) are switched on inside
# services/ec2/ by KYTHIRA_EC2_FLEET, set here from the same probe khold
# uses. Entered with add_subdirectory(services/ec2) below, after tests/.
kythira_kconfig_gate(EC2)
set(KYTHIRA_BUILD_EC2 FALSE)
set(KYTHIRA_EC2_FLEET FALSE)
if(_KYTHIRA_GATE_EC2 AND DEFINED KCONFIG_EC2 AND OpenSSL_FOUND AND Boost_FOUND)
    find_package(antikythera-proto CONFIG QUIET)
endif()
if(_KYTHIRA_GATE_EC2 AND DEFINED KCONFIG_EC2 AND OpenSSL_FOUND AND Boost_FOUND
   AND antikythera-proto_FOUND)
    set(KYTHIRA_BUILD_EC2 TRUE)
    include(CheckCXXSourceCompiles)
    check_cxx_source_compiles(
        "#include <expected>\nint main() { std::expected<int, int> e{1}; return *e - 1; }"
        KYTHIRA_HAS_STD_EXPECTED)
    if(KYTHIRA_HAS_STD_EXPECTED)
        set(KYTHIRA_EC2_FLEET TRUE)
        message(STATUS "EC2 module enabled (services/ec2/, .kiro/specs/ec2-compatible-api/)")
    else()
        message(STATUS "EC2 module enabled without its fleet link: ${CMAKE_CXX_COMPILER_ID} "
                       "${CMAKE_CXX_COMPILER_VERSION} does not provide std::expected, which "
                       "antikythera's link codecs need")
    endif()
else()
    message(STATUS "EC2 module disabled (CONFIG_EC2=n, or OpenSSL/Boost/antikythera-proto not found)")
endif()
kythira_kconfig_require(EC2 KYTHIRA_BUILD_EC2 "OpenSSL, Boost and the antikythera-proto overlay port")

# metal-host-lifecycle spec: the services/metal/ module (the bare-metal host
# registry, enrollment and the LAN-side boot layer). Off unless
# CONFIG_METAL=y, like every new module; needs OpenSSL (SigV4, TPM
# attestation, the CA) and Boost (the Beast front end, Boost.JSON). Entered
# with add_subdirectory(services/metal) below, after tests/.
kythira_kconfig_gate(METAL)
set(KYTHIRA_BUILD_METAL FALSE)
if(_KYTHIRA_GATE_METAL AND DEFINED KCONFIG_METAL AND OpenSSL_FOUND AND Boost_FOUND)
    set(KYTHIRA_BUILD_METAL TRUE)
    message(STATUS "Metal module enabled (services/metal/, .kiro/specs/metal-host-lifecycle/)")
else()
    message(STATUS "Metal module disabled (CONFIG_METAL=n, or OpenSSL/Boost not found)")
endif()
kythira_kconfig_require(METAL KYTHIRA_BUILD_METAL "OpenSSL and Boost")

# antikythera's cardless-host-option spec (Requirement 3): support for
# antikythera hosts without a helm card, in the metal, EC2 and khold
# modules. Off unless CONFIG_ANTIKYTHERA_CARDLESS_HOSTS=y, which depends on
# METAL; without kconfiglib it is off, since nothing needs to be found for
# it. Each module puts it on its target as the compile definition
# KYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS=0|1, always defined, so a test of it
# never reads an undefined macro as 0.
if(KYTHIRA_BUILD_METAL AND KCONFIG_ANTIKYTHERA_CARDLESS_HOSTS)
    set(KYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS TRUE)
    message(STATUS "Cardless antikythera hosts: supported (CONFIG_ANTIKYTHERA_CARDLESS_HOSTS=y)")
else()
    set(KYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS FALSE)
    message(STATUS "Cardless antikythera hosts: not supported (CONFIG_ANTIKYTHERA_CARDLESS_HOSTS=n)")
endif()

# antikythera's cardless-host-option spec (Requirement 5.5): EC2 may place
# an antikythera BlueField-2 server's storage in a VM on its host. Off
# unless CONFIG_ANTIKYTHERA_HOST_STORAGE_VM=y, which depends on EC2 and not
# on ANTIKYTHERA_CARDLESS_HOSTS. EC2 puts it on its target as the compile
# definition KYTHIRA_ANTIKYTHERA_HOST_STORAGE_VM=0|1, always defined.
if(KYTHIRA_BUILD_EC2 AND KCONFIG_ANTIKYTHERA_HOST_STORAGE_VM)
    set(KYTHIRA_ANTIKYTHERA_HOST_STORAGE_VM TRUE)
    message(STATUS "Antikythera host storage VMs: supported (CONFIG_ANTIKYTHERA_HOST_STORAGE_VM=y)")
else()
    set(KYTHIRA_ANTIKYTHERA_HOST_STORAGE_VM FALSE)
    message(STATUS "Antikythera host storage VMs: not supported (CONFIG_ANTIKYTHERA_HOST_STORAGE_VM=n)")
endif()

# antikythera's cardless-host-option spec (Requirement 6.3): EC2 may use an
# antikythera host's direct-attached drives (instance store). Off unless
# CONFIG_ANTIKYTHERA_DIRECT_DRIVES=y, which depends on EC2 only. EC2 puts
# it on its target as KYTHIRA_ANTIKYTHERA_DIRECT_DRIVES=0|1, always defined.
if(KYTHIRA_BUILD_EC2 AND KCONFIG_ANTIKYTHERA_DIRECT_DRIVES)
    set(KYTHIRA_ANTIKYTHERA_DIRECT_DRIVES TRUE)
    message(STATUS "Antikythera direct drives: supported (CONFIG_ANTIKYTHERA_DIRECT_DRIVES=y)")
else()
    set(KYTHIRA_ANTIKYTHERA_DIRECT_DRIVES FALSE)
    message(STATUS "Antikythera direct drives: not supported (CONFIG_ANTIKYTHERA_DIRECT_DRIVES=n)")
endif()

# sqs-compatible-queues spec: the services/sqs/ module (an Amazon
# SQS-compatible message queue service). Off unless CONFIG_SQS=y, like every
# new module; needs OpenSSL (SigV4, MD5 digests, receipt-handle HMACs) and
# Boost (the Beast front end). Entered with add_subdirectory(services/sqs)
# below, after tests/.
kythira_kconfig_gate(SQS)
set(KYTHIRA_BUILD_SQS FALSE)
if(_KYTHIRA_GATE_SQS AND DEFINED KCONFIG_SQS AND OpenSSL_FOUND AND Boost_FOUND)
    set(KYTHIRA_BUILD_SQS TRUE)
    message(STATUS "SQS module enabled (services/sqs/, .kiro/specs/sqs-compatible-queues/)")
else()
    message(STATUS "SQS module disabled (CONFIG_SQS=n, or OpenSSL/Boost not found)")
endif()
kythira_kconfig_require(SQS KYTHIRA_BUILD_SQS "OpenSSL and Boost")
# s3-compatible-storage spec: the services/s3/ module (an Amazon
# S3-compatible object store). Off unless CONFIG_S3=y, like every new module;
# needs OpenSSL (SigV4, chunk digests, server-side encryption). Entered with
# add_subdirectory(services/s3) below, after tests/. Not to be confused with
# AWS_S3_PERSISTENCE, Kythira's own use of S3 for storage.
kythira_kconfig_gate(S3)
set(KYTHIRA_BUILD_S3 FALSE)
if(_KYTHIRA_GATE_S3 AND DEFINED KCONFIG_S3 AND OpenSSL_FOUND)
    set(KYTHIRA_BUILD_S3 TRUE)
    message(STATUS "S3 module enabled (services/s3/, .kiro/specs/s3-compatible-storage/)")
else()
    message(STATUS "S3 module disabled (CONFIG_S3=n, or OpenSSL not found)")
endif()
kythira_kconfig_require(S3 KYTHIRA_BUILD_S3 "OpenSSL")

# khold-block-service spec: the services/khold/ module (a Raft-replicated
# block service beside antikythera's hold). Off unless CONFIG_KHOLD=y, like
# every new module. Needs antikythera's wire formats from the
# antikythera-proto overlay port, and a C++ library with std::expected,
# which those headers use: GCC 13+ or Clang 19+ over libstdc++. Clang 18
# over libstdc++ 13 (the clang build legs and clang-tidy) reports
# __cpp_concepts 201907 and libstdc++ hides std::expected from it, so on
# that toolchain the module is skipped with a status line instead of failing
# a strict configure: the missing piece is the compiler, not a package
# vcpkg could supply. Entered with add_subdirectory(services/khold) below,
# after tests/.
kythira_kconfig_gate(KHOLD)
set(KYTHIRA_BUILD_KHOLD FALSE)
set(KYTHIRA_KHOLD_TOOLCHAIN_OK FALSE)
if(_KYTHIRA_GATE_KHOLD AND DEFINED KCONFIG_KHOLD)
    include(CheckCXXSourceCompiles)
    check_cxx_source_compiles(
        "#include <expected>\nint main() { std::expected<int, int> e{1}; return *e - 1; }"
        KYTHIRA_HAS_STD_EXPECTED)
    if(KYTHIRA_HAS_STD_EXPECTED)
        set(KYTHIRA_KHOLD_TOOLCHAIN_OK TRUE)
        find_package(antikythera-proto CONFIG QUIET)
    endif()
endif()
if(KYTHIRA_KHOLD_TOOLCHAIN_OK AND antikythera-proto_FOUND)
    set(KYTHIRA_BUILD_KHOLD TRUE)
    message(STATUS "khold module enabled (services/khold/, .kiro/specs/khold-block-service/)")
elseif(_KYTHIRA_GATE_KHOLD AND DEFINED KCONFIG_KHOLD AND NOT KYTHIRA_KHOLD_TOOLCHAIN_OK)
    message(STATUS "khold module skipped: ${CMAKE_CXX_COMPILER_ID} ${CMAKE_CXX_COMPILER_VERSION} "
                   "does not provide std::expected, which antikythera's headers need")
else()
    message(STATUS "khold module disabled (CONFIG_KHOLD=n, or antikythera-proto not found)")
endif()
if(KYTHIRA_KHOLD_TOOLCHAIN_OK)
    kythira_kconfig_require(KHOLD KYTHIRA_BUILD_KHOLD "the antikythera-proto overlay port")
endif()

# Core's generator of AWS JSON service models (include/raft/aws_json_protocol.hpp),
# exported for the modules that pin a botocore model (DynamoDB, Kinesis), so
# they reach it by variable rather than by core's source path.
set(KYTHIRA_AWS_JSON_SHAPES_GENERATOR "${CMAKE_SOURCE_DIR}/scripts/gen_aws_json_shapes.py")

if(NOT stdexec_FOUND)
    message(WARNING "stdexec not found. The stdexec-backed Future/Promise implementation will not be available.")
endif()

if(NOT Boost_FOUND)
    message(WARNING "Boost not found. Tests will not be built.")
endif()

if(NOT httplib_FOUND)
    message(WARNING "cpp-httplib not found. HTTP transport will not be available.")
endif()

if(NOT OpenSSL_FOUND)
    message(WARNING "OpenSSL not found. HTTPS/TLS support will not be available.")
endif()

# Three outcomes, three messages. The single old warning ("libcoap not found.
# CoAP transport will not be available.") was wrong in both new directions: it
# fired for a deliberate backend-free build, and it claimed the transport was
# unavailable in configurations that built all 45 of its targets.
if(NOT KYTHIRA_BUILD_COAP_TRANSPORT)
    message(STATUS "CoAP transport disabled (CONFIG_COAP_TRANSPORT=n) — no CoAP targets.")
elseif(LIBCOAP_FOUND)
    message(STATUS "CoAP transport enabled, libcoap backend available.")
elseif(NOT _KYTHIRA_GATE_COAP_BACKEND_LIBCOAP)
    message(STATUS "CoAP transport enabled without the libcoap backend "
                   "(CONFIG_COAP_BACKEND_LIBCOAP=n) — backend-free surface only.")
else()
    message(WARNING "libcoap not found. CoAP transport will build its "
                    "backend-free surface only.")
endif()

# ── protobuf_rpc_serializer: generated-code target ───────────────────────────
# Generate raft_messages.pb.{h,cc} from proto/raft_messages.proto via protoc at
# build time (the generated code is NOT checked in -- Requirement 2.6), then
# compile it into the raft_protobuf_serializer library. Tests/consumers that use
# include/raft/protobuf_serializer.hpp link this target (which links only the
# Protobuf runtime -- no gRPC). Only defined when Protobuf was found; otherwise
# the target is skipped and the rest of the project configures unaffected
# (Requirement 9.1), the same graceful-degradation pattern LIBCOAP_FOUND uses.
if(PROTOBUF_SERIALIZER_FOUND)
    set(RAFT_MESSAGES_PROTO "${CMAKE_CURRENT_SOURCE_DIR}/proto/raft_messages.proto")
    set(PROTOBUF_GENERATED_DIR "${CMAKE_CURRENT_BINARY_DIR}/generated/raft_messages")
    file(MAKE_DIRECTORY "${PROTOBUF_GENERATED_DIR}")

    add_custom_command(
        OUTPUT "${PROTOBUF_GENERATED_DIR}/raft_messages.pb.cc"
               "${PROTOBUF_GENERATED_DIR}/raft_messages.pb.h"
        COMMAND protobuf::protoc
        ARGS --cpp_out "${PROTOBUF_GENERATED_DIR}"
             -I "${CMAKE_CURRENT_SOURCE_DIR}/proto" "${RAFT_MESSAGES_PROTO}"
        DEPENDS "${RAFT_MESSAGES_PROTO}" protobuf::protoc
        COMMENT "Generating raft_messages.pb.{h,cc} from proto/raft_messages.proto"
        VERBATIM
    )

    add_library(raft_protobuf_serializer
        "${PROTOBUF_GENERATED_DIR}/raft_messages.pb.cc"
    )
    target_include_directories(raft_protobuf_serializer PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
        "${PROTOBUF_GENERATED_DIR}"
    )
    target_link_libraries(raft_protobuf_serializer PUBLIC protobuf::libprotobuf)
    target_compile_features(raft_protobuf_serializer PUBLIC cxx_std_23)
    message(STATUS "protobuf_rpc_serializer enabled (.kiro/specs/protobuf-rpc-serializer/)")
elseif(NOT _KYTHIRA_GATE_PROTOBUF_SERIALIZER)
    # Deliberate, so STATUS rather than WARNING — and worth distinguishing from
    # "not found", because until this gate was honoured the two were
    # indistinguishable from the log: turning the symbol off produced the
    # *enabled* message.
    message(STATUS
        "protobuf_rpc_serializer disabled (CONFIG_PROTOBUF_SERIALIZER=n).")
else()
    message(WARNING "Protobuf not found. protobuf_rpc_serializer will not be available.")
endif()

# Include directories
include_directories(${CMAKE_SOURCE_DIR}/include)
# The OASIS PKCS#11 v3.0 headers, vendored unchanged and included only
# through <raft/pkcs11.hpp> (the consumer wrapper, raft/pkcs11_module.hpp,
# and the virtual HSM). SYSTEM: third-party, kept out of the warning flags.
include_directories(SYSTEM ${CMAKE_SOURCE_DIR}/third_party/pkcs11)

# The public core headers as a target (.kiro/specs/redis-gateway-module/
# Requirement 4.3). Core itself still relies on the include_directories()
# call above; a service module under services/ links this instead, so it
# would build the same way against an installed Kythira.
add_library(kythira_core_headers INTERFACE)
target_include_directories(kythira_core_headers INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<BUILD_INTERFACE:${CMAKE_BINARY_DIR}/generated>
    $<INSTALL_INTERFACE:include>
)
target_include_directories(kythira_core_headers SYSTEM INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/third_party/pkcs11>
    $<INSTALL_INTERFACE:include/kythira/third_party/pkcs11>
)

# The build's own version, kythira::build_version() (include/raft/
# build_version.hpp): the project version plus `git describe`. The definition
# is generated into the build tree at configure time and refreshed before
# every build by a target that rewrites it only when the value changed (the
# BYPRODUCTS line lets Ninja skip the recompile when it did not), so a new
# commit costs one tiny compile and a relink of the programs that report it.
find_package(Git QUIET)
set(KYTHIRA_BUILD_VERSION_CPP "${CMAKE_BINARY_DIR}/generated/kythira_build_version.cpp")
set(_kythira_build_version_cmd
    "${CMAKE_COMMAND}"
    "-DSOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}"
    "-DOUTPUT=${KYTHIRA_BUILD_VERSION_CPP}"
    "-DPROJECT_VERSION=${PROJECT_VERSION}"
    "-DGIT_EXECUTABLE=${GIT_EXECUTABLE}"
    -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/kythira_build_version.cmake")
execute_process(COMMAND ${_kythira_build_version_cmd} COMMAND_ERROR_IS_FATAL ANY)
add_custom_target(kythira_build_version_gen
    COMMAND ${_kythira_build_version_cmd}
    BYPRODUCTS "${KYTHIRA_BUILD_VERSION_CPP}"
    COMMENT "Checking the build version"
    VERBATIM)
add_library(kythira_build_version STATIC "${KYTHIRA_BUILD_VERSION_CPP}")
add_dependencies(kythira_build_version kythira_build_version_gen)
target_link_libraries(kythira_build_version PUBLIC kythira_core_headers)
target_compile_features(kythira_build_version PUBLIC cxx_std_23)

# HTTP/2 for the core HTTPS server (beast_https_server.hpp,
# h2_server_session.hpp): Kinesis SubscribeToShard needs it, since AWS SDKs
# subscribe over HTTP/2. nghttp2 comes from vcpkg (already pinned for curl)
# or the system. kythira_https (below) links kythira_nghttp2, which defines
# KYTHIRA_HAS_NGHTTP2, so every server in the build can speak HTTP/2 when
# its configuration asks; without nghttp2 the server stays HTTP/1.1.
find_path(KYTHIRA_NGHTTP2_INCLUDE_DIR nghttp2/nghttp2.h)
find_library(KYTHIRA_NGHTTP2_LIBRARY NAMES nghttp2)
if(KYTHIRA_NGHTTP2_INCLUDE_DIR AND KYTHIRA_NGHTTP2_LIBRARY)
    add_library(kythira_nghttp2 INTERFACE)
    target_include_directories(kythira_nghttp2 SYSTEM INTERFACE "${KYTHIRA_NGHTTP2_INCLUDE_DIR}")
    target_link_libraries(kythira_nghttp2 INTERFACE "${KYTHIRA_NGHTTP2_LIBRARY}")
    target_compile_definitions(kythira_nghttp2 INTERFACE KYTHIRA_HAS_NGHTTP2)
    message(STATUS "nghttp2: ${KYTHIRA_NGHTTP2_LIBRARY} (HTTP/2 in the core HTTPS server)")
else()
    message(STATUS "nghttp2: not found; the core HTTPS server speaks HTTP/1.1 only")
endif()

# The core HTTPS server and mTLS client, compiled once
# (.kiro/specs/heavy-translation-unit-split/ task 8). Their headers stay
# public, but the functions that reach the per-stream Beast templates
# (https::server::start/serve, mtls::client::attempt_request/open) are
# defined in these two files, so the Asio and Beast operations for both
# stream types compile here instead of in each of the ~50 translation units
# that run a server or send a request (about 75 s and 35 s of each at
# clang -O3). With nghttp2 the server is built with HTTP/2, and the define
# goes PUBLIC so every includer sees the same class; HTTP/2 itself stays a
# per-server runtime choice (server_config::http2). network_simulator and
# kythira_core_headers carry the library, so every target that could
# include either header links it; a static archive adds nothing to a
# program that calls neither.
if(Boost_FOUND AND TARGET OpenSSL::SSL)
    add_library(kythira_https STATIC
        src/beast_https_server.cpp
        src/mtls_https_client.cpp
    )
    target_include_directories(kythira_https PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<BUILD_INTERFACE:${CMAKE_BINARY_DIR}/generated>
        $<INSTALL_INTERFACE:include>
    )
    target_link_libraries(kythira_https PUBLIC Boost::system OpenSSL::SSL OpenSSL::Crypto)
    if(TARGET Boost::beast)
        target_link_libraries(kythira_https PUBLIC Boost::beast)
    endif()
    if(TARGET kythira_nghttp2)
        target_link_libraries(kythira_https PUBLIC kythira_nghttp2)
    endif()
    target_compile_features(kythira_https PUBLIC cxx_std_23)
    target_link_libraries(kythira_core_headers INTERFACE kythira_https)
endif()

# The in-process test fabric's include path (multi_raft_test_fabric.hpp,
# multi_raft_transport_harness.hpp, docker_chaos/os_faults.hpp and friends),
# for a module's tests (Requirement 4.2). Module tests include those headers
# by name through this target, never by a relative path; the boundary check
# (scripts/check_module_boundaries.py) enforces that.
add_library(kythira_test_support INTERFACE)
target_include_directories(kythira_test_support INTERFACE
    "${CMAKE_CURRENT_SOURCE_DIR}/tests"
    "${CMAKE_CURRENT_SOURCE_DIR}/tests/docker_chaos"
)
target_link_libraries(kythira_test_support INTERFACE kythira_core_headers)

# Library target
add_library(network_simulator INTERFACE)
target_include_directories(network_simulator INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<BUILD_INTERFACE:${CMAKE_BINARY_DIR}/generated>
    $<INSTALL_INTERFACE:include>
)
# The compiled half of the HTTPS server and client (kythira_https above).
# BUILD_INTERFACE: the installed package exports network_simulator alone.
if(TARGET kythira_https)
    target_link_libraries(network_simulator INTERFACE $<BUILD_INTERFACE:kythira_https>)
endif()
if(folly_FOUND)
    target_link_libraries(network_simulator INTERFACE Folly::folly)
    # When linking Folly, we must also link Boost::context (required by Folly fibers)
    # Use vcpkg static library if available for compatibility
    if(EXISTS "${_VCPKG_INSTALLED_DIR}/${KYTHIRA_VCPKG_TRIPLET}/lib/libboost_context.a")
        target_link_libraries(network_simulator INTERFACE "${_VCPKG_INSTALLED_DIR}/${KYTHIRA_VCPKG_TRIPLET}/lib/libboost_context.a")
    elseif(TARGET Boost::context)
        target_link_libraries(network_simulator INTERFACE Boost::context)
    endif()
endif()

if(Boost_FOUND)
    target_link_libraries(network_simulator INTERFACE
        Boost::system
        Boost::thread
    )
    # Create boost_json imported library using vcpkg static library if available
    # This ensures compatibility with vcpkg-built Folly
    if(NOT TARGET boost_json)
        if(EXISTS "${_VCPKG_INSTALLED_DIR}/${KYTHIRA_VCPKG_TRIPLET}/lib/libboost_json.a")
            add_library(boost_json STATIC IMPORTED)
            set_target_properties(boost_json PROPERTIES
                IMPORTED_LOCATION "${_VCPKG_INSTALLED_DIR}/${KYTHIRA_VCPKG_TRIPLET}/lib/libboost_json.a"
            )
        elseif(TARGET Boost::json)
            add_library(boost_json ALIAS Boost::json)
        endif()
    endif()
endif()

if(httplib_FOUND)
    target_link_libraries(network_simulator INTERFACE httplib::httplib)

    # cpp-httplib's own vcpkg port unconditionally enables
    # CPPHTTPLIB_USE_NON_BLOCKING_GETADDRINFO (its INTERFACE_COMPILE_DEFINITIONS
    # bakes in `$<$<BOOL:ON>:CPPHTTPLIB_USE_NON_BLOCKING_GETADDRINFO>` with no
    # feature to turn it off), which makes cpp-httplib call glibc's
    # getaddrinfo_a() -- an asynchronous API that spins up its own internal
    # worker thread pool (nss/getaddrinfo.c's generate_addrinfo, invoked from
    # resolv/gai_misc.c's handle_requests on a thread glibc creates itself,
    # outside any pthread_create() call this codebase makes). Under TSan,
    # tests/beast_cross_transport_equivalence_test.cpp (the one test that
    # exercises cpp-httplib and Beast side by side, and so the one with by far
    # the most live threads at once) reliably segfaults inside TSan's own
    # runtime allocator (__tsan::user_alloc_internal) while servicing a
    # malloc() call from exactly that glibc-internal resolver thread -- a
    # TSan/glibc-internal-thread interaction bug, not a defect in this
    # codebase or in cpp-httplib's own request-handling logic (every other
    # symbol on the crashing stack is glibc/TSan runtime, nothing of ours).
    # (A separate, real use-after-scope in that same code path, where
    # cpp-httplib returned while the resolver thread still owned its
    # stack-local request, is patched in vcpkg-overlays/cpp-httplib for every
    # configuration.)
    # Stripping the define here forces cpp-httplib back onto plain, blocking
    # getaddrinfo() -- no extra thread, so nothing for TSan to lose track of --
    # for the TSan build specifically; every other configuration (including
    # ASan, which already ran clean) keeps cpp-httplib's own default.
    if(KYTHIRA_SANITIZER STREQUAL "thread")
        get_target_property(_kythira_httplib_defs httplib::httplib INTERFACE_COMPILE_DEFINITIONS)
        if(_kythira_httplib_defs)
            list(FILTER _kythira_httplib_defs EXCLUDE REGEX "CPPHTTPLIB_USE_NON_BLOCKING_GETADDRINFO")
            set_target_properties(httplib::httplib PROPERTIES
                INTERFACE_COMPILE_DEFINITIONS "${_kythira_httplib_defs}")
        endif()
        unset(_kythira_httplib_defs)
    endif()
endif()

if(OpenSSL_FOUND)
    target_link_libraries(network_simulator INTERFACE OpenSSL::SSL OpenSSL::Crypto)
endif()

if(lakers_FOUND)
    target_link_libraries(network_simulator INTERFACE lakers::lakers)
    target_compile_definitions(network_simulator INTERFACE LAKERS_AVAILABLE)
endif()

if(stdexec_FOUND)
    target_link_libraries(network_simulator INTERFACE STDEXEC::stdexec)
    target_compile_definitions(network_simulator INTERFACE KYTHIRA_HAS_STDEXEC)
    # exec/single_thread_context.hpp (and likely other exec/ scheduler
    # headers) reference TBB symbols unconditionally at link time —
    # confirmed during the Phase 0 spike (see spike-notes.md) — regardless
    # of whether stdexec itself was built with STDEXEC_ENABLE_TBB. The
    # "tbb" vcpkg feature (requested in vcpkg.json) provisions a hermetic
    # TBB build for exactly this.
    find_package(TBB CONFIG QUIET)
    if(TBB_FOUND)
        target_link_libraries(network_simulator INTERFACE TBB::tbb)
    else()
        message(WARNING "TBB not found even though stdexec was — code using exec:: scheduler types that need TBB may fail to link. Re-run vcpkg install to pick up the \"tbb\" feature.")
    endif()
    # Confirmed via an isolated repro during Phase 3 (see
    # .kiro/specs/stdexec-future-backend/spike-notes.md): GCC 13 at -O2/-O3
    # miscompiles exec::any_sender's small-buffer-optimized move
    # constructor — moving one any_sender holding a small payload (e.g.
    # stdexec::just(int), the common case) into another any_sender of the
    # same type corrupts the heap, crashing on a later, unrelated
    # allocation. -O1 is unaffected, as is clang++-18 at every level;
    # -fno-strict-aliasing at -O2/-O3 with GCC also resolves it, so that's
    # applied here rather than capping GCC builds at -O1 project-wide.
    # GCC-only: clang++-18 needs no workaround and -fno-strict-aliasing is
    # a spelling GCC understands but is unnecessary noise on other
    # compilers' command lines.
    if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
        target_compile_options(network_simulator INTERFACE -fno-strict-aliasing)
    endif()
endif()

# CONFIG_DEFAULT_FUTURE_BACKEND_{FOLLY,STDEXEC,BOOST} (Kconfig `choice`) pre-
# seeds KYTHIRA_DEFAULT_FUTURE_BACKEND's cache entry below the same way
# CONFIG_COVERAGE pre-seeds ENABLE_COVERAGE — before it's used (the boost
# branch below reads it), so it must run ahead of both this block and the
# set(... CACHE STRING ...) declaration further down. An explicit
# -DKYTHIRA_DEFAULT_FUTURE_BACKEND=... on the command line always wins,
# since that already populates the cache before this file starts executing.
if(DEFINED KCONFIG_DEFAULT_FUTURE_BACKEND_STDEXEC AND KCONFIG_DEFAULT_FUTURE_BACKEND_STDEXEC)
    set(KYTHIRA_DEFAULT_FUTURE_BACKEND "stdexec" CACHE STRING
        "Backend kythira::future_default<T> resolves to: folly (default), stdexec, or boost")
elseif(DEFINED KCONFIG_DEFAULT_FUTURE_BACKEND_BOOST AND KCONFIG_DEFAULT_FUTURE_BACKEND_BOOST)
    set(KYTHIRA_DEFAULT_FUTURE_BACKEND "boost" CACHE STRING
        "Backend kythira::future_default<T> resolves to: folly (default), stdexec, or boost")
elseif(DEFINED KCONFIG_DEFAULT_FUTURE_BACKEND_FOLLY)
    set(KYTHIRA_DEFAULT_FUTURE_BACKEND "folly" CACHE STRING
        "Backend kythira::future_default<T> resolves to: folly (default), stdexec, or boost")
endif()

# boost-future-backend spec: a third Future/Promise/Executor
# implementation, backed by boost::thread's extended future API (then()/
# when_all/when_any). boost-thread and boost-asio are already required
# (non-optional) dependencies of this project for unrelated reasons - this
# option only controls whether THIS backend's own targets/headers are
# built, not whether Boost itself is available. CONFIG_BOOST_FUTURE_BACKEND
# pre-seeds the cache entry the same way CONFIG_COVERAGE pre-seeds
# ENABLE_COVERAGE, above.
if(DEFINED KCONFIG_BOOST_FUTURE_BACKEND)
    set(KYTHIRA_BUILD_BOOST_FUTURE_BACKEND ${KCONFIG_BOOST_FUTURE_BACKEND} CACHE BOOL
        "Build the boost::thread-backed Future/Promise/Executor backend")
endif()
option(KYTHIRA_BUILD_BOOST_FUTURE_BACKEND "Build the boost::thread-backed Future/Promise/Executor backend" OFF)

# BOOST_THREAD_VERSION is a project-wide ABI setting, not a per-file flag:
# Boost.Thread's future/promise templates compile differently depending on
# this macro's value at each translation unit's compile time, and mixing
# TUs compiled with different values that pass the same boost::future/
# boost::promise object across a TU boundary is undefined behavior. Applied
# once here as an INTERFACE compile definition on network_simulator - the
# same mechanism KYTHIRA_HAS_STDEXEC already uses - so every consumer gets
# the identical value automatically. BOOST_THREAD_PROVIDES_EXECUTORS is
# defined explicitly rather than relied upon as an auto-definition: the
# Phase 0 spike (.kiro/specs/boost-future-backend/spike-notes.md) found it
# is only auto-defined at BOOST_THREAD_VERSION>=5, not >=4 as originally
# assumed from source inspection alone.
if(KYTHIRA_BUILD_BOOST_FUTURE_BACKEND OR KYTHIRA_DEFAULT_FUTURE_BACKEND STREQUAL "boost")
    if(NOT Boost_FOUND)
        message(FATAL_ERROR "KYTHIRA_BUILD_BOOST_FUTURE_BACKEND requires Boost, which was not found")
    endif()
    target_compile_definitions(network_simulator INTERFACE
        BOOST_THREAD_VERSION=4
        BOOST_THREAD_PROVIDES_EXECUTORS
        KYTHIRA_HAS_BOOST_FUTURE
    )
    target_link_libraries(network_simulator INTERFACE Boost::thread)
    message(STATUS "boost future backend enabled (BOOST_THREAD_VERSION=4)")
endif()

# Requirement 11: which backend kythira::future_default<T> (the non-generic
# call sites that just want "the project's chosen future implementation"
# without spelling out a backend) resolves to. Templated core code that is
# already generic over a future type never references future_default and
# is unaffected by this option either way (Requirement 11.2/11.5).
set(KYTHIRA_DEFAULT_FUTURE_BACKEND "folly" CACHE STRING
    "Backend kythira::future_default<T> resolves to: folly (default), stdexec, or boost")
set_property(CACHE KYTHIRA_DEFAULT_FUTURE_BACKEND PROPERTY STRINGS folly stdexec boost)
if(NOT KYTHIRA_DEFAULT_FUTURE_BACKEND STREQUAL "folly"
   AND NOT KYTHIRA_DEFAULT_FUTURE_BACKEND STREQUAL "stdexec"
   AND NOT KYTHIRA_DEFAULT_FUTURE_BACKEND STREQUAL "boost")
    message(FATAL_ERROR "KYTHIRA_DEFAULT_FUTURE_BACKEND must be \"folly\", \"stdexec\", or \"boost\", got \"${KYTHIRA_DEFAULT_FUTURE_BACKEND}\"")
endif()
if(KYTHIRA_DEFAULT_FUTURE_BACKEND STREQUAL "stdexec")
    if(NOT stdexec_FOUND)
        message(FATAL_ERROR "KYTHIRA_DEFAULT_FUTURE_BACKEND=stdexec requires the stdexec dependency, which was not found")
    endif()
    target_compile_definitions(network_simulator INTERFACE KYTHIRA_FUTURE_BACKEND_STDEXEC)
elseif(KYTHIRA_DEFAULT_FUTURE_BACKEND STREQUAL "boost")
    target_compile_definitions(network_simulator INTERFACE KYTHIRA_FUTURE_BACKEND_BOOST)
endif()

# Whether the actually-selected future backend's dependency is satisfied --
# not "is folly found", which is the wrong question once a non-folly
# backend is selected. stdexec/boost already fail configure above (via
# FATAL_ERROR) if their own dependency is missing while selected, so by
# the time this is evaluated, the only remaining gap is folly selected
# without being found. Gates below use this instead of folly_FOUND
# directly so certificate_authority/tests/examples/the discovery-node
# executables aren't skipped just because CONFIG_FOLLY=n, as long as
# whichever backend *is* selected actually works (see doc/TODO.md's
# Folly-decoupling gap 2 note).
if(folly_FOUND OR NOT KYTHIRA_DEFAULT_FUTURE_BACKEND STREQUAL "folly")
    set(KYTHIRA_FUTURE_BACKEND_AVAILABLE TRUE)
else()
    set(KYTHIRA_FUTURE_BACKEND_AVAILABLE FALSE)
endif()

# Folly missing is only worth a warning when it is the selected default
# backend: then the Raft core, tests/, certificate_authority and every cmd/
# binary drop out. With another backend selected (CONFIG_FOLLY=n, or Folly
# simply not installed) only the Folly-specific targets go, which
# configs/no-folly-test-allowlist.txt lists test by test.
if(NOT folly_FOUND)
    if(KYTHIRA_FUTURE_BACKEND_AVAILABLE)
        message(STATUS "folly not used — Folly-specific targets (examples/, "
            "the Folly concept-wrapper tests, the proxygen transport) are "
            "skipped; see configs/no-folly-test-allowlist.txt")
    else()
        message(WARNING
            "folly not found, and it is the selected default future backend "
            "— the Raft core, tests/, certificate_authority and every cmd/ "
            "binary will be unavailable. Install folly, or select another "
            "backend (CONFIG_DEFAULT_FUTURE_BACKEND_BOOST or _STDEXEC). See "
            "vcpkg.json / DEPENDENCIES.md."
        )
    endif()
endif()

# Property 5: Optional Dependency Isolation (Task 1.1, Requirements 4.2,
# 4.3) — configures a throwaway build directory with stdexec hidden from
# find_package() and confirms the rest of the project still configures
# and builds. `cmake --build build --target verify-optional-dependency-isolation`.
add_custom_target(verify-optional-dependency-isolation
    COMMAND ${CMAKE_SOURCE_DIR}/scripts/verify-optional-dependency-isolation.sh
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
    COMMENT "Verifying the project builds correctly with stdexec hidden from find_package()"
    VERBATIM
)

# cpp-httplib is a single header; its own vcpkg port treats "openssl" as a
# consumer-opt-in feature rather than a default one (no extra vcpkg feature is
# needed on our side — we already depend on openssl directly). Without this
# definition, httplib::SSLServer/SSLClient simply don't exist, which is what
# left cpp_httplib_server's SSL support unimplemented (see certificate-authority
# spec Requirement 14) and would otherwise block ca_service --serve's own
# optional --tls-cert/--tls-key mode (Requirement 11.5).
#
# KYTHIRA_HTTP_TLS records the outcome for the targets that cannot work
# without it: ca_bootstrap_client.hpp, tls_tcp_rpc.hpp and ca_cluster_node
# call httplib's TLS API and ca_http_helpers.hpp's TLS-only helpers
# unconditionally, so under CONFIG_HTTP_TRANSPORT_TLS=n (minimal_defconfig)
# they are not built rather than failing to compile.
kythira_kconfig_gate(HTTP_TRANSPORT_TLS)
set(KYTHIRA_HTTP_TLS OFF)
if(httplib_FOUND AND OpenSSL_FOUND AND _KYTHIRA_GATE_HTTP_TRANSPORT_TLS)
    target_compile_definitions(network_simulator INTERFACE CPPHTTPLIB_OPENSSL_SUPPORT)
    set(KYTHIRA_HTTP_TLS ON)
endif()

if(LIBCOAP_FOUND)
    target_include_directories(network_simulator INTERFACE ${LIBCOAP_INCLUDE_DIRS})
    target_link_libraries(network_simulator INTERFACE ${LIBCOAP_LIBRARIES})
    target_compile_definitions(network_simulator INTERFACE ${LIBCOAP_CFLAGS_OTHER})
    # Backs LIBCOAP_AVAILABLE project-wide -- COAP_TRANSPORT's own Kconfig
    # help text already says "Backs LIBCOAP_AVAILABLE", but nothing
    # actually defined it here; only three individually-flagged test
    # targets (tests/CMakeLists.txt) turned it on for themselves. Every
    # other coap_*_test.cpp, and every production call site through
    # network_simulator, compiled coap_transport_impl.hpp's #ifdef
    # LIBCOAP_AVAILABLE branches out entirely and ran the stub
    # implementation instead, regardless of whether libcoap was actually
    # available.
    target_compile_definitions(network_simulator INTERFACE LIBCOAP_AVAILABLE)
endif()

if(LIBNYOCI_FOUND)
    # libnyoci is deliberately NOT linked through network_simulator. Its
    # coap.o and libcoap's coap_pdu.c.o both define coap_insert_option, so
    # any binary carrying both archives links only by archive-order luck:
    # ld.bfd scans libcoap-3.a before anything needs it and then takes
    # libnyoci's copy, while mold (like lld) resolves lazily across all
    # archives, pulls libcoap's member for libnyoci's reference and stops
    # on the duplicate -- or, without the duplicate, would have bound
    # libnyoci's call to libcoap's function. Only the coap_libnyoci_*
    # tests use this backend, and tests/CMakeLists.txt links
    # PkgConfig::LIBNYOCI into each of them ahead of network_simulator.
    # Backs LIBNYOCI_AVAILABLE project-wide, exactly as the LIBCOAP_AVAILABLE
    # line above does -- without it coap_transport_libnyoci_impl.hpp compiles
    # to its stub and every coap_libnyoci_* test silently skips, which is the
    # failure mode that hid the libcoap backend from its own test suite for as
    # long as it did.
    target_compile_definitions(network_simulator INTERFACE LIBNYOCI_AVAILABLE)
    message(STATUS "libnyoci found: ${LIBNYOCI_VERSION} — alternate CoAP backend enabled "
                   "(.kiro/specs/coap-transport-libnyoci/)")
else()
    message(STATUS "libnyoci not found — alternate CoAP backend disabled "
                   "(opt in with --x-feature=coap-libnyoci)")
endif()

if(cantcoap_FOUND)
    target_link_libraries(network_simulator INTERFACE cantcoap::cantcoap)
    # Backs CANTCOAP_AVAILABLE project-wide, as the two blocks above do for
    # their libraries. Without it coap_transport_cantcoap_impl.hpp compiles to
    # its stub and every cantcoap test silently skips.
    target_compile_definitions(network_simulator INTERFACE CANTCOAP_AVAILABLE)
    message(STATUS "cantcoap found — codec-only CoAP backend enabled "
                   "(.kiro/specs/coap-transport-cantcoap/)")
else()
    message(STATUS "cantcoap not found — codec-only CoAP backend disabled "
                   "(opt in with --x-feature=coap-cantcoap)")
endif()

if(LIBLDNS_FOUND)
    target_compile_definitions(network_simulator INTERFACE KYTHIRA_HAS_LDNS)
    target_include_directories(network_simulator INTERFACE ${LIBLDNS_INCLUDE_DIRS})
    target_link_libraries(network_simulator INTERFACE ${LIBLDNS_LIBRARIES})
    message(STATUS "libldns found: ${LIBLDNS_VERSION}")
else()
    message(STATUS "libldns not found — rfc1035/rfc2136 peer discovery disabled")
endif()

# ── Poco DNSSD (poco_peer_discovery) ──────────────────────────────────────────
# DNSSD is not part of vcpkg's poco port, so vcpkg-overlays/poco-dnssd builds
# it (PocoDNSSD plus the Avahi backend) behind the opt-in `poco-dnssd` manifest
# feature. That port needs the host's Avahi client headers
# (libavahi-client-dev); its config file reports not-found without them, so a
# host lacking either the feature or Avahi degrades to POCO_DNSSD_FOUND=FALSE.
# The installed headers land in vcpkg_installed/ with every other port's, so
# consumers need no extra include path.
set(POCO_DNSSD_FOUND FALSE)
kythira_find_optional(POCO_DISCOVERY poco-dnssd CONFIG)
if(poco-dnssd_FOUND)
    set(POCO_DNSSD_FOUND TRUE)
    set(POCO_DNSSD_LIBRARIES poco-dnssd::PocoDNSSDAvahi)
    message(STATUS "Poco DNSSD found: ${poco-dnssd_VERSION} (vcpkg poco-dnssd port)")
endif()

if(POCO_DNSSD_FOUND)
    target_compile_definitions(network_simulator INTERFACE KYTHIRA_HAS_POCO_DNSSD)
    target_link_libraries(network_simulator INTERFACE ${POCO_DNSSD_LIBRARIES})
else()
    message(STATUS "Poco DNSSD not found — poco_peer_discovery disabled")
endif()

# ── AWS SDK (aws_ec2_quorum_manager, aws_asg_quorum_manager) ──────────────────
kythira_find_optional(AWS_SDK AWSSDK COMPONENTS core ec2 autoscaling iam s3 sts)
if(AWSSDK_FOUND)
    message(STATUS "AWS SDK found: ${AWSSDK_VERSION}")
    target_compile_definitions(network_simulator INTERFACE KYTHIRA_HAS_AWS_SDK)
    target_link_libraries(network_simulator INTERFACE ${AWSSDK_LINK_LIBRARIES})
else()
    message(STATUS "AWS SDK not found — aws_ec2_quorum_manager and aws_asg_quorum_manager disabled")
endif()

# ── ACM Private CA (aws_acm_pca_provider) ─────────────────────────────────────
# Independent of KYTHIRA_HAS_AWS_SDK: environments with the core AWS SDK but
# without the acm-pca component still build everything except aws_acm_pca_provider.
# AWSSDKConfig.cmake short-circuits (skips its own body, including defining any
# new component's imported target) once AWSSDK_FOUND is already TRUE from the
# earlier find_package(AWSSDK COMPONENTS core ec2 ...) call above — unset it so
# this second call actually re-runs and picks up the acm-pca component. Checking
# for the component's own imported target afterward (rather than trusting
# AWSSDK_FOUND) additionally guards against the component genuinely being
# absent, matching the project's find_package(AWSSDK...) result caching model.
# The `if(TARGET ...)` test is inside the gate deliberately. An imported target
# is global and outlives the find_package() that created it, so testing for one
# outside the gate asks "does this target exist anywhere in this configure",
# not "did this feature's own probe succeed" -- and any other AWSSDK
# find_package that happens to define it would then defeat CONFIG_AWS_ACM_PCA=n
# silently. That is precisely how CONFIG_PROTOBUF_SERIALIZER came to be inert.
# The use sites read `_KYTHIRA_AWS_ACM_PCA_FOUND` for the same reason, here and
# in tests/ and cmd/ca_service/.
#
# The `unset(AWSSDK_FOUND)` makes this second probe overwrite the AWS_SDK
# block's results: AWSSDKConfig.cmake runs in this scope and resets
# AWSSDK_FOUND and AWSSDK_LINK_LIBRARIES to describe the acm-pca request.
# Those two are what tests/, cmd/multi_raft_node and cmd/raft_object_backup
# read to mean "the core AWS SDK", and aws_s3_client_unit_test links
# ${AWSSDK_LINK_LIBRARIES} alone, without network_simulator. That still named
# s3 only because the upstream config file also leaks its working list of
# services from the first call into the second, so the two leaks cancelled.
# Save the AWS_SDK answer before the probe and put it back after, so the
# downstream meaning holds whatever AWSSDKConfig.cmake does internally.
set(_KYTHIRA_AWSSDK_SAVED_FOUND "${AWSSDK_FOUND}")
set(_KYTHIRA_AWSSDK_SAVED_LINK_LIBRARIES "${AWSSDK_LINK_LIBRARIES}")
set(_KYTHIRA_AWS_ACM_PCA_FOUND FALSE)
kythira_kconfig_gate(AWS_ACM_PCA)
if(_KYTHIRA_GATE_AWS_ACM_PCA)
    unset(AWSSDK_FOUND)
    find_package(AWSSDK QUIET COMPONENTS acm-pca)
    if(TARGET aws-cpp-sdk-acm-pca)
        set(_KYTHIRA_AWS_ACM_PCA_FOUND TRUE)
    endif()
endif()
set(AWSSDK_FOUND "${_KYTHIRA_AWSSDK_SAVED_FOUND}")
set(AWSSDK_LINK_LIBRARIES "${_KYTHIRA_AWSSDK_SAVED_LINK_LIBRARIES}")
kythira_kconfig_require(AWS_ACM_PCA _KYTHIRA_AWS_ACM_PCA_FOUND "AWS ACM Private CA SDK component")
if(_KYTHIRA_AWS_ACM_PCA_FOUND)
    message(STATUS "AWS ACM Private CA SDK component found")
    target_compile_definitions(network_simulator INTERFACE KYTHIRA_HAS_AWS_ACM_PCA)
    target_link_libraries(network_simulator INTERFACE aws-cpp-sdk-acm-pca)
else()
    message(STATUS "AWS ACM Private CA SDK component not found — aws_acm_pca_provider disabled")
endif()

# ── AWS S3 object persistence (aws_s3_client) ─────────────────────────────────
# No find_package and no kythira_kconfig_require: the `s3` component this needs
# is already in the unconditional AWSSDK component list the AWS_SDK block above
# resolves, so this gate answers "is S3 object persistence wanted?" rather than
# "was a dependency found?" — the shape the OCI and Alibaba blocks below use.
kythira_kconfig_gate(AWS_S3_PERSISTENCE)
if(_KYTHIRA_GATE_AWS_S3_PERSISTENCE)
    message(STATUS "AWS S3 object persistence: enabled (aws_s3_client)")
else()
    message(STATUS "aws_s3_client disabled (CONFIG_AWS_S3_PERSISTENCE=n)")
endif()

# ── GCP Compute Engine SDK (gcp_compute_quorum_manager, gcp_mig_quorum_manager) ─
# google-cloud-cpp ships one CMake package per API surface; the two quorum
# managers need the compute_instances, compute_instance_group_managers, and
# compute_zone_operations components, all provided by google_cloud_cpp_compute.
# KYTHIRA_HAS_GCP_SDK is set only when all three imported targets are present,
# mirroring how KYTHIRA_HAS_AWS_SDK gates aws_ec2/aws_asg_quorum_manager.
#
# compute_machine_types is requested alongside them but deliberately excluded
# from that three-target condition: it is used only by the real-GCE test's
# launch-ladder discovery, never by the production managers, so a build lacking
# it should still get working GCP quorum managers rather than none.
set(_KYTHIRA_GCP_SDK_FOUND FALSE)
kythira_kconfig_gate(GCP_SDK)
if(_KYTHIRA_GATE_GCP_SDK)
    find_package(google_cloud_cpp_compute QUIET COMPONENTS
        compute_instances compute_instance_group_managers compute_zone_operations
        compute_machine_types)
    # Inside the gate: imported targets are global, so this test outside it
    # would ask whether the target exists anywhere rather than whether this
    # feature's probe found it. See the AWS_ACM_PCA block above.
    if(TARGET google-cloud-cpp::compute_instances
            AND TARGET google-cloud-cpp::compute_instance_group_managers
            AND TARGET google-cloud-cpp::compute_zone_operations)
        set(_KYTHIRA_GCP_SDK_FOUND TRUE)
    endif()
endif()
kythira_kconfig_require(GCP_SDK _KYTHIRA_GCP_SDK_FOUND "google-cloud-cpp compute components")
if(_KYTHIRA_GCP_SDK_FOUND)
    message(STATUS "google-cloud-cpp compute components found — GCP quorum managers enabled")
    target_compile_definitions(network_simulator INTERFACE KYTHIRA_HAS_GCP_SDK)
    target_link_libraries(network_simulator INTERFACE
        google-cloud-cpp::compute_instances
        google-cloud-cpp::compute_instance_group_managers
        google-cloud-cpp::compute_zone_operations)
    # Test-only (see the note above). KYTHIRA_HAS_GCP_MACHINE_TYPES lets
    # gcp_quorum_manager_real_gce_test compile its machine-type discovery out
    # and fall back to the configured machine type, so the absence of this one
    # component degrades the launch ladder instead of breaking the build.
    if(TARGET google-cloud-cpp::compute_machine_types)
        target_compile_definitions(network_simulator INTERFACE KYTHIRA_HAS_GCP_MACHINE_TYPES)
        target_link_libraries(network_simulator INTERFACE
            google-cloud-cpp::compute_machine_types)
    else()
        message(STATUS "google-cloud-cpp compute_machine_types not found — "
            "real-GCE launch ladder will fall back to the configured machine type")
    endif()
else()
    message(STATUS "google-cloud-cpp compute components not found — "
        "gcp_compute_quorum_manager and gcp_mig_quorum_manager disabled")
endif()

# ── GCP Certificate Authority Service (gcp_privateca_certificate_provider) ─────
# Independent of KYTHIRA_HAS_GCP_SDK (mirrors KYTHIRA_HAS_AWS_ACM_PCA's
# independence from KYTHIRA_HAS_AWS_SDK): an environment with the compute
# components but without privateca still builds everything except the
# certificate provider, and vice versa.
set(_KYTHIRA_GCP_PRIVATECA_FOUND FALSE)
kythira_kconfig_gate(GCP_PRIVATECA)
if(_KYTHIRA_GATE_GCP_PRIVATECA)
    find_package(google_cloud_cpp_privateca QUIET)
    # Inside the gate, for the same reason as the two blocks above.
    if(TARGET google-cloud-cpp::privateca)
        set(_KYTHIRA_GCP_PRIVATECA_FOUND TRUE)
    endif()
endif()
kythira_kconfig_require(GCP_PRIVATECA _KYTHIRA_GCP_PRIVATECA_FOUND "google-cloud-cpp privateca component")
if(_KYTHIRA_GCP_PRIVATECA_FOUND)
    message(STATUS "google-cloud-cpp privateca component found — gcp_privateca_certificate_provider enabled")
    target_compile_definitions(network_simulator INTERFACE KYTHIRA_HAS_GCP_PRIVATECA)
    target_link_libraries(network_simulator INTERFACE google-cloud-cpp::privateca)
else()
    message(STATUS "google-cloud-cpp privateca component not found — gcp_privateca_certificate_provider disabled")
endif()

# ── GCP Cloud Storage (gcp_gcs_client) ────────────────────────────────────────
# Independent of both blocks above, and for a stronger reason than privateca's:
# the storage component shares no code with the Compute API surface, so a node
# that persists Raft state in GCS need not carry the quorum managers at all.
# Note that `storage` is in google-cloud-cpp's *own* default feature set, so on a
# tree built with --x-feature=gcp this find_package already succeeds today; the
# explicit vcpkg.json entry makes the dependency intentional rather than
# inherited (see that file's `gcp` feature description).
set(_KYTHIRA_GCP_STORAGE_FOUND FALSE)
kythira_kconfig_gate(GCP_STORAGE)
if(_KYTHIRA_GATE_GCP_STORAGE)
    find_package(google_cloud_cpp_storage QUIET)
    # Inside the gate, for the same reason as the three blocks above: imported
    # targets are global, so testing outside it would ask whether the target
    # exists anywhere rather than whether this feature's probe found it.
    if(TARGET google-cloud-cpp::storage)
        set(_KYTHIRA_GCP_STORAGE_FOUND TRUE)
    endif()
endif()
kythira_kconfig_require(GCP_STORAGE _KYTHIRA_GCP_STORAGE_FOUND "google-cloud-cpp storage component")
if(_KYTHIRA_GCP_STORAGE_FOUND)
    message(STATUS "google-cloud-cpp storage component found — gcp_gcs_client enabled")
    target_compile_definitions(network_simulator INTERFACE KYTHIRA_HAS_GCP_STORAGE)
    target_link_libraries(network_simulator INTERFACE google-cloud-cpp::storage)
else()
    message(STATUS "google-cloud-cpp storage component not found — gcp_gcs_client disabled "
        "(configure with --x-feature=gcp to enable the GCS persistence backend)")
endif()

# Separate from the find_package above on purpose: that one answers "was the
# storage component found?", this one answers "do we want the GCS persistence
# backend built?". Kconfig's `depends on GCP_STORAGE` keeps the second from
# being selectable without the first.
kythira_kconfig_gate(GCP_STORAGE_PERSISTENCE)
if(_KYTHIRA_GCP_STORAGE_FOUND AND _KYTHIRA_GATE_GCP_STORAGE_PERSISTENCE)
    message(STATUS "GCP Cloud Storage object persistence: enabled (gcp_gcs_client)")
elseif(NOT _KYTHIRA_GATE_GCP_STORAGE_PERSISTENCE)
    message(STATUS "gcp_gcs_client disabled (CONFIG_GCP_STORAGE_PERSISTENCE=n)")
endif()

# ── Azure SDK (azure_vm_quorum_manager, azure_vmss_quorum_manager) ───────────
# AZURE_IDENTITY is not a Kconfig symbol, so kythira_find_optional() would
# always search for it, and azure-identity-cpp's own config find_dependency()s
# azure-core-cpp, setting azure-core-cpp_FOUND behind CONFIG_AZURE_SDK=n's
# back. The gate below is what makes =n actually turn the SDK off.
kythira_kconfig_gate(AZURE_SDK)
kythira_find_optional(AZURE_SDK azure-core-cpp CONFIG)
if(_KYTHIRA_GATE_AZURE_SDK)
    kythira_find_optional(AZURE_IDENTITY azure-identity-cpp CONFIG)
endif()
if(_KYTHIRA_GATE_AZURE_SDK AND azure-core-cpp_FOUND AND azure-identity-cpp_FOUND)
    message(STATUS "Azure SDK found: azure-core-cpp ${azure-core-cpp_VERSION}, "
                    "azure-identity-cpp ${azure-identity-cpp_VERSION}")
    target_compile_definitions(network_simulator INTERFACE KYTHIRA_HAS_AZURE_SDK)
    target_link_libraries(network_simulator INTERFACE Azure::azure-core Azure::azure-identity)
    # BearerTokenAuthenticationPolicy (azure-core-cpp's policy.hpp) holds a
    # `std::atomic<bool>` member; Clang linked against GCC's libstdc++ doesn't
    # provide `__atomic_is_lock_free` as a compiler builtin the way GCC does
    # (the same root cause CMakeLists.txt's ENABLE_COVERAGE block already
    # works around further down) — libatomic supplies it at link time. Not
    # needed for the AWS SDK, which doesn't hit this code path.
    if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        target_link_libraries(network_simulator INTERFACE atomic)
    endif()
    # azure_vm_quorum_manager.hpp/azure_vmss_quorum_manager.hpp build ARM REST
    # request/response bodies with boost::json directly (there is no generated
    # ARM Compute/Network client in the Azure SDK for C++ — see those headers'
    # own file comments). boost_json is defined above (~line 322) but not an
    # INTERFACE dependency of network_simulator by default, so any consumer
    # of these two headers needs it linked explicitly.
    if(TARGET boost_json)
        target_link_libraries(network_simulator INTERFACE boost_json)
    endif()
else()
    message(STATUS "Azure SDK not found — azure_vm_quorum_manager and azure_vmss_quorum_manager disabled")
endif()

# ── Azure Key Vault Keys (azure_key_vault_ca_provider) ───────────────────────
# Independent of KYTHIRA_HAS_AZURE_SDK, mirroring AWS_ACM_PCA's independence
# from AWS_SDK above: an environment with the quorum-manager SDK components
# but not Key Vault Keys (or vice versa) still builds everything except the
# component it lacks.
kythira_find_optional(AZURE_KEY_VAULT azure-security-keyvault-keys-cpp CONFIG)
if(azure-security-keyvault-keys-cpp_FOUND)
    message(STATUS "Azure Key Vault Keys SDK found: ${azure-security-keyvault-keys-cpp_VERSION}")
    target_compile_definitions(network_simulator INTERFACE KYTHIRA_HAS_AZURE_KEY_VAULT)
    target_link_libraries(network_simulator INTERFACE Azure::azure-security-keyvault-keys)
else()
    message(STATUS "Azure Key Vault Keys SDK not found — azure_key_vault_ca_provider disabled")
endif()

# ── Azure Blob object persistence (azure_blob_client) ─────────────────────────
# No find_package and no kythira_kconfig_require, and this one is worth being
# explicit about: task 0.6 decided to take **no** azure-storage-blobs-cpp
# dependency, so the client speaks the Blob REST API over httplib directly. What
# it uses azure-core/azure-identity for is the credential chain its bearer token
# comes from — which the AZURE_SDK block above already found. So this gate
# answers "is Blob object persistence wanted?", not "was a storage SDK found?".
kythira_kconfig_gate(AZURE_BLOB_PERSISTENCE)
if(_KYTHIRA_GATE_AZURE_BLOB_PERSISTENCE)
    message(STATUS "Azure Blob object persistence: enabled (azure_blob_client)")
else()
    message(STATUS "azure_blob_client disabled (CONFIG_AZURE_BLOB_PERSISTENCE=n)")
endif()

# When ON, azure_quorum_manager_real_test/azure_key_vault_ca_provider_real_test
# are registered with CTest (tests/CMakeLists.txt) and compiled with their real
# test bodies active; when OFF (the default), both binaries still compile —
# each falls back to a trivial compile-only stub case — but are never
# add_test()'d, so a default `ctest` run neither builds real-Azure-dependent
# assumptions into its test count nor needs real Azure credentials at all.
# Deliberately a stronger gate than the AWS real-EC2 tests' own
# KYTHIRA_AWS_REAL_EC2_TESTS compile definition (those always register and
# skip at runtime via SKIP_RETURN_CODE 77) — this spec's tasks.md calls for
# not registering at all when unset.
option(KYTHIRA_AZURE_REAL_TESTS "Register real-Azure integration tests with CTest" OFF)

# ── certificate_authority (CA testing/provisioning framework) ────────────────
# KYTHIRA_FUTURE_BACKEND_AVAILABLE, not just TARGET OpenSSL::SSL:
# certificate_provider.hpp's kythira::future_default usage still needs
# *some* future backend's dependency satisfied, same as everything else
# that transitively includes future_default.hpp. This used to be
# folly_FOUND specifically, back when future_default.hpp unconditionally
# pulled in Folly regardless of KYTHIRA_DEFAULT_FUTURE_BACKEND (see
# doc/TODO.md's Folly-decoupling entries) — that's fixed now, so this
# only needs *a* backend, not folly by name.
if(TARGET OpenSSL::SSL AND KYTHIRA_FUTURE_BACKEND_AVAILABLE)
    add_library(certificate_authority STATIC src/certificate_authority.cpp)
    target_include_directories(certificate_authority PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:include>
    )
    # network_simulator (PUBLIC): certificate_provider.hpp's kythira::Future usage
    # pulls in Folly, which needs the same include-order/link setup
    # network_simulator's INTERFACE target already carries — certificate_authority
    # consumers get it transitively rather than duplicating the Folly/glog wiring.
    target_link_libraries(certificate_authority PUBLIC OpenSSL::SSL OpenSSL::Crypto network_simulator)
    target_compile_definitions(certificate_authority PUBLIC KYTHIRA_HAS_OPENSSL)
    target_compile_features(certificate_authority PUBLIC cxx_std_23)
    message(STATUS "certificate_authority target: enabled")
elseif(NOT TARGET OpenSSL::SSL)
    message(STATUS "OpenSSL not found — certificate_authority target disabled")
else()
    message(STATUS "folly not found — certificate_authority target disabled (requires Folly via raft/future.hpp)")
endif()

# ── raft_grpc_transport (gRPC + Protocol Buffers transport) ──────────────────
# .kiro/specs/grpc-transport/. Unlike the header-only HTTP/CoAP transports
# (folded into network_simulator's INTERFACE target), the gRPC transport needs
# a compiled library: protoc + grpc_cpp_plugin generate raft.pb.{h,cc} /
# raft.grpc.pb.{h,cc} into the build tree (never checked in, Requirement 2.7),
# and those .cc files plus src/grpc_transport_impl.cpp make up the target.
# Gated on GRPC_TRANSPORT_FOUND (probed above) AND Folly: like the HTTP/CoAP
# transports, grpc_transport.hpp hardcodes kythira::Future/Promise (Folly's
# default backend) rather than the backend-selected future_default, so the
# target is Folly-oriented and requires TARGET Folly::folly, not merely *some*
# future backend. Absent gRPC → skipped with a warning, rest of the project
# unaffected (Requirement 18.1).
if(GRPC_TRANSPORT_FOUND AND TARGET Folly::folly)
    set(RAFT_PROTO "${CMAKE_CURRENT_SOURCE_DIR}/proto/raft.proto")
    set(GRPC_GENERATED_DIR "${CMAKE_CURRENT_BINARY_DIR}/generated/raft")
    file(MAKE_DIRECTORY "${GRPC_GENERATED_DIR}")

    add_custom_command(
        OUTPUT "${GRPC_GENERATED_DIR}/raft.pb.cc" "${GRPC_GENERATED_DIR}/raft.pb.h"
               "${GRPC_GENERATED_DIR}/raft.grpc.pb.cc" "${GRPC_GENERATED_DIR}/raft.grpc.pb.h"
        COMMAND protobuf::protoc
        # No quotes around the plugin path: under VERBATIM each ARGS token is
        # passed literally, so quotes *inside* the --plugin= token would reach
        # protoc as part of the path ("…/grpc_cpp_plugin": program not found).
        # VERBATIM already handles any escaping the path itself needs.
        ARGS --grpc_out "${GRPC_GENERATED_DIR}" --cpp_out "${GRPC_GENERATED_DIR}"
             --plugin=protoc-gen-grpc=$<TARGET_FILE:gRPC::grpc_cpp_plugin>
             -I "${CMAKE_CURRENT_SOURCE_DIR}/proto" "${RAFT_PROTO}"
        DEPENDS "${RAFT_PROTO}" protobuf::protoc gRPC::grpc_cpp_plugin
        COMMENT "Generating gRPC/Protobuf sources from proto/raft.proto"
        VERBATIM
    )

    add_library(raft_grpc_transport STATIC
        src/grpc_transport_impl.cpp
        "${GRPC_GENERATED_DIR}/raft.pb.cc"
        "${GRPC_GENERATED_DIR}/raft.grpc.pb.cc"
    )
    target_include_directories(raft_grpc_transport PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:include>
        "${GRPC_GENERATED_DIR}"
    )
    # network_simulator (PUBLIC): grpc_transport_impl.hpp's kythira::Future/
    # Promise usage pulls in Folly, which needs the same include-order/link
    # setup network_simulator's INTERFACE target already carries — mirrors how
    # certificate_authority links network_simulator rather than re-wiring Folly.
    target_link_libraries(raft_grpc_transport PUBLIC
        gRPC::grpc++ protobuf::libprotobuf OpenSSL::SSL OpenSSL::Crypto network_simulator
    )
    target_compile_features(raft_grpc_transport PUBLIC cxx_std_23)
    message(STATUS "raft_grpc_transport target: enabled (.kiro/specs/grpc-transport/)")
elseif(NOT GRPC_TRANSPORT_FOUND)
    message(WARNING "gRPC/Protobuf not found. gRPC transport will not be available.")
else()
    message(STATUS "Folly not found — raft_grpc_transport target disabled (transport hardcodes kythira::Future via raft/future.hpp)")
endif()

# ── libssh2 (real-EC2 integration tests, in-memory SSH key material) ─────────
# Prefer the CMake config package (vcpkg, conan) over pkg-config so that we get
# a proper imported target rather than a bare -lssh2 that the linker can't resolve.
kythira_forget_pkg_found(LIBSSH2)
kythira_kconfig_gate(LIBSSH2_TESTS)
if(_KYTHIRA_GATE_LIBSSH2_TESTS)
    find_package(libssh2 QUIET)
    if(libssh2_FOUND)
        set(LIBSSH2_FOUND TRUE)
        set(LIBSSH2_LIBRARIES libssh2::libssh2)
        set(LIBSSH2_INCLUDE_DIRS "")
    else()
        find_package(PkgConfig QUIET)
        if(PkgConfig_FOUND)
            pkg_check_modules(LIBSSH2 QUIET libssh2)
        endif()
    endif()
endif()
kythira_kconfig_require(LIBSSH2_TESTS LIBSSH2_FOUND "libssh2")
if(LIBSSH2_FOUND)
    message(STATUS "libssh2 found — real-EC2 SSH tests enabled")
else()
    message(STATUS "libssh2 not found — real-EC2 SSH tests disabled")
endif()

target_compile_features(network_simulator INTERFACE cxx_std_23)

# Debug executable - commented out due to missing source files
# add_executable(debug_connect_test debug_connect_test.cpp)
# target_link_libraries(debug_connect_test PRIVATE network_simulator)
# if(folly_FOUND)
#     target_link_libraries(debug_connect_test PRIVATE Folly::folly)
# endif()
# target_compile_features(debug_connect_test PRIVATE cxx_std_23)

# Register debug test with CTest
# add_test(NAME debug_connect_test COMMAND debug_connect_test)
# set_tests_properties(debug_connect_test PROPERTIES
#     TIMEOUT 30
#     LABELS "debug;connection"
# )

# Debug accept test - commented out due to missing source files
# add_executable(debug_accept_test debug_accept_test.cpp)
# target_link_libraries(debug_accept_test PRIVATE network_simulator)
# if(folly_FOUND)
#     target_link_libraries(debug_accept_test PRIVATE Folly::folly)
# endif()
# target_compile_features(debug_accept_test PRIVATE cxx_std_23)

# Single test case - commented out due to missing source files
# add_executable(test_single_case test_single_case.cpp)
# target_link_libraries(test_single_case PRIVATE network_simulator Boost::unit_test_framework)
# if(folly_FOUND)
#     target_link_libraries(test_single_case PRIVATE Folly::folly)
# endif()
# target_compile_features(test_single_case PRIVATE cxx_std_23)

# Find libfiu for fault injection / chaos tests
kythira_forget_pkg_found(FIU)
kythira_kconfig_gate(CHAOS_TESTS)
if(_KYTHIRA_GATE_CHAOS_TESTS)
    find_package(PkgConfig QUIET)
    if(PkgConfig_FOUND)
        pkg_check_modules(FIU QUIET libfiu)
    endif()
endif()
kythira_kconfig_require(CHAOS_TESTS FIU_FOUND "libfiu")

if(FIU_FOUND)
    set(CHAOS_TESTS_ENABLED TRUE)
    message(STATUS "libfiu found (${FIU_VERSION}) — chaos tests and fault injection enabled")
else()
    set(CHAOS_TESTS_ENABLED FALSE)
    message(STATUS "libfiu not found — chaos tests disabled (sudo apt install libfiu-dev)")
endif()

# ── Cairn M1 seeded bug (.kiro/specs/cairn-chaos-testing/ task 9) ────────────
#
# Plants a known Raft bug in chaos_node, and only there, so the cairn M1 runs
# can show the agent loop finds something before a clean result means
# anything. Empty (the default) plants nothing. `vote_term` grants a vote
# without checking whether the term already has one (raft.hpp, Rule 3). It is
# a build option rather than a failpoint because the agents can toggle
# failpoints, and no defconfig or CI job sets it.
set(KYTHIRA_CHAOS_SEEDED_BUG "" CACHE STRING
    "Plant a known Raft bug in chaos_node for the cairn M1 runs: empty (none) or vote_term")
set_property(CACHE KYTHIRA_CHAOS_SEEDED_BUG PROPERTY STRINGS "" vote_term)
if(KYTHIRA_CHAOS_SEEDED_BUG STREQUAL "vote_term")
    message(WARNING
        "\n"
        "  ****************************************************************\n"
        "  *  KYTHIRA_CHAOS_SEEDED_BUG=vote_term                          *\n"
        "  *  chaos_node is built with a PLANTED RAFT BUG (double votes). *\n"
        "  *  docker-chaos-image tags it kythira-chaos-node:seeded-vote-  *\n"
        "  *  term. Never ship or test anything else with this build.     *\n"
        "  ****************************************************************")
elseif(NOT KYTHIRA_CHAOS_SEEDED_BUG STREQUAL "")
    message(FATAL_ERROR
        "KYTHIRA_CHAOS_SEEDED_BUG='${KYTHIRA_CHAOS_SEEDED_BUG}' is not a known seeded bug; "
        "use vote_term, or leave it empty")
endif()

# ── The heavy-translation-unit job pool ──────────────────────────────────────
#
# A Ninja job pool that lets at most ONE memory-heavy translation unit compile
# at a time, across every directory. Declared here rather than in
# `tests/CMakeLists.txt`, where it started, because `cmd/multi_raft_node` is
# now a member and `tests/` is added conditionally -- a target naming a pool
# that was never declared makes Ninja fail at build time with "unknown pool".
#
# MEASURED, not guessed, with this project's CI compiler (g++-13, Release,
# `-DKYTHIRA_DEFAULT_FUTURE_BACKEND=stdexec`), one translation unit at a time:
#
#     POOLED
#       tests/bench_rows/beast_json.cpp                    3,807 MiB       ++
#       tests/bench_rows/beast_cbor.cpp                    3,807 MiB       ++
#       tests/bench_rows/beast_protobuf.cpp                3,795 MiB       ++
#       tests/bench_rows/httplib_protobuf.cpp              3,642 MiB       ++
#       tests/bench_rows/httplib_cbor.cpp                  3,535 MiB       ++
#       tests/bench_rows/proxygen_json.cpp                 3,527 MiB       ++
#       tests/bench_rows/httplib_json.cpp                  3,511 MiB       ++
#       tests/bench_rows/fabric.cpp                        3,478 MiB       ++
#       tests/bench_rows/beast_ion.cpp                     2,555 MiB       ++
#       tests/multi_raft_driver_agreement_test.cpp         7,254 MiB   359 s **
#
#       ++ folly, September 10, 2026, on the box the ** rows were taken on.
#          These nine files REPLACED the two rows that used to head this table:
#          multi_raft_http_benchmark_test.cpp at 21,114 MiB and
#          multi_raft_performance_report.cpp at 16,640 (stdexec; 6,285 and
#          6,032 re-measured under folly). Each of those named every
#          (transport x wire serializer) pair it measured in one translation
#          unit; each pair now has a file of its own, and the two binaries fell
#          to 2,570 and 2,557 MiB -- the floor, and out of this pool. See
#          tests/CMakeLists.txt's multi_raft_bench_rows for the full before and
#          after, and note the two columns are NOT the same backend: only the
#          ++ rows and the folly figures are comparable to each other.
#       cmd/multi_raft_node/run_beast_cbor.cpp             5,967 MiB   280 s
#       cmd/multi_raft_node/run_beast_json.cpp             5,965 MiB   305 s
#       three_way_http_transport_equivalence_test          5,649 MiB          *
#       cmd/multi_raft_node/run_httplib_cbor.cpp           5,407 MiB   234 s
#       cmd/multi_raft_node/run_httplib_json.cpp           5,407 MiB   204 s
#       tests/http_implementation_interop_test.cpp         4,422 MiB   174 s
#       tests/beast_cross_transport_equivalence_test.cpp   4,420 MiB   176 s
#       tests/multi_raft_scale_test.cpp                    4,044 MiB   136 s **
#       tests/proxygen_negotiation_integration_test.cpp    3,280 MiB    84 s
#       tests/beast_negotiation_retry_test.cpp             4,373 MiB   180 s
#       tests/beast_server_test.cpp                        3,843 MiB   141 s
#       tests/beast_client_test.cpp                        3,519 MiB   153 s
#       tests/beast_integration_test.cpp                   3,514 MiB   155 s
#       tests/beast_ssl_test.cpp                           3,501 MiB   131 s
#       tests/proxygen_transport_test.cpp                  2,458 MiB    53 s
#       cmd/multi_raft_node/main.cpp, after the split      1,509 MiB    25 s
#       cmd/multi_raft_node/config.cpp                       208 MiB     3 s
#     NOT POOLED
#       examples/raft/proxygen_transport_example.cpp       2,287 MiB    52 s
#       cmd/multi_raft_bench/main.cpp                      1,611 MiB    45 s
#     AND, THE REASON THIS POOL MOVED HERE AND GREW
#       cmd/multi_raft_node/main.cpp, before the split    10,974 MiB   535 s
#
#     * carried from this pool's original comment, not re-measured here. Every
#       other figure was taken this way in this configuration.
#
#     ** measured September 9 2026 on reliant (g++-14 14.2.0, not CI's g++-13,
#       same Release + stdexec configuration, no compiler launcher) as peak
#       max(VmRSS + VmSwap) sampled from /proc rather than `time -v`'s
#       ru_maxrss -- see "The four that were never in the table" below for
#       why the distinction matters and for the cross-compiler calibration.
#
# A GitHub runner has 16 GiB, and the `Full suite` job builds with `-j3`. Three
# of the 5-plus-GiB class at once does not fit. That is the whole design: this
# pool bounds the worst single allocation, `-j3` bounds the aggregate, and both
# are needed. See `.github/workflows/ci.yml`'s Build step for the wall-clock
# measurements that rejected `-j$(nproc)`.
#
# beast_cross_transport_equivalence_test joined the pool on this evidence, and
# only this evidence: at 4,420 MiB it is within 2 MiB of
# http_implementation_interop_test, which was already pooled, and the two are
# gated by the SAME `if()` and built by the same helper. They compile Beast and
# cpp-httplib into one translation unit apiece; there was never a reason for
# one to be bounded and the other not, and nothing but a measurement would have
# shown that.
#
# The rest of the beast family (the five 3,501-4,373 MiB tests above) was at
# first deliberately left out, on the arithmetic that the worst unpooled pair
# (4,373 + 3,843) beside the worst pooled TU (5,967) is about 14 GiB and fits.
# It fits on paper and did not in practice: with that configuration on `main`,
# the leg went 2 h 59 m into its Build step and was cancelled by the 180-minute
# job timeout (run 33800647048, at d31640a, nothing changed under it), and on
# a PR that touched one Markdown file it died at 1 h 48 m with the post-steps
# never reached and no log retrievable -- the VM-reclaimed `exit 143` shape --
# then passed on re-run in 2 h 08 m. Three compilers at 14 GiB leave under one
# GiB for the kernel, ccache, Ninja and whichever static link of a
# Folly/Boost/OpenSSL/AWS-SDK test binary happens to be in the third slot,
# and link steps are in no pool and were never in this table. So the whole
# family is pooled now, from add_beast_test() itself. The worst case becomes
# one pooled TU beside the two largest unpooled compiles,
# 5,967 + 2,287 + 1,611, under 10 GiB.
#
# MEASURED, with the family pooled (run 33884029194, stdexec leg): green,
# Build 2 h 21 m, 191 MiB of swap in use after the build against 198 MiB on
# the same day's 2 h 08 m green run without it -- so the pool did what it was
# for. But the wall clock showed where the serialised chain sits. In BOTH
# runs the pool's chain (ten compiles, ~31 minutes end to end) started only at
# step ~509 of 1115, because Ninja 1.11 pops ready edges in build.ninja order
# and every pooled target was declared in the last tenth of the tree; with
# the family pooled the chain finished 9 minutes after every other step, the
# other two `-j3` workers idle for that tail, against 3 minutes before. The
# remedy is positional: cmd/multi_raft_node is added before tests/, and the
# pooled tests are the first section of tests/CMakeLists.txt, so the chain
# starts at step 1 and overlaps the thousand steps that do not need it. A
# Ninja that schedules by critical path ignores the position, and the worst
# case is then the measured tail, not a failure.
#
# If this leg fails again, look at the link steps next: they are the one
# class of memory consumer no figure here bounds.
#
# The members are expensive for a legible reason: each instantiates a whole
# transport stack -- or, in the tests' case, Beast, Proxygen and cpp-httplib
# together -- and stdexec's sender types multiply what that costs.
#
# ── Module stacks compiled once (December 12, 2026) ─────────────────────────
#
# The table above is the stdexec diagnosis of September and is not
# re-measured. The cold inventory of December 11
# (.kiro/specs/heavy-translation-unit-split/inventory-2026-12-11.md) found
# that a daemon serving the CBOR wire and its kythira_node registrar
# instantiated the SAME module type, so each pair compiled the stack twice
# in this pool. Each such stack is now one pooled OBJECT library linked by
# both, and the daemon's main.cpp and the registrar left the pool:
#
#     clang++-18, cold (run 48925589768)        shared   was (daemon + registrar)
#       kythira_iam_module_stack                 290 s    375 + 371 s
#       kythira_kinesis_module_stack             238 s    279 + 277 s
#       kythira_sns_module_stack                 200 s    234 + 237 s
#       kythira_metal_module_stack               149 s    187 + 177 s
#       redis_gateway_shared_stacks' largest, run_cbor_file.cpp (run
#       48923125921): 532 s / 5.6 GiB, 744 s / 14.5 GiB on g++-13 stdexec
#
# The daemons' main.cpp now take 24-128 s, the registrars 35-41 s, and
# Redis's config.cpp and main.cpp 1.95 and 1.85 GiB on g++-13 stdexec, all
# under the 3 GiB budget that keeps a TU out of this pool. SQS's shared
# stack is RocksDB-only and not in ci_full. DynamoDB's in-process cluster
# tests share run_cluster<memory_storage> the same way
# (kythira_dynamodb_run_cluster_memory, 402 s / 4.2 GiB clang), but each test
# still peaks near 3 GiB and stays pooled.
#
# ── HTTP transports compiled once for their tests (December 14, 2026) ───────
#
# The pooled Beast and Proxygen tests each instantiated the same transport
# client and server types. kythira_test_beast_instantiations and
# kythira_test_proxygen_instantiations (tests/support/) now compile them once,
# pooled, and ten tests link them; kythira_test_httplib_instantiations does
# the same for cpp-httplib unpooled. Locally on clang++-18 (-O2, Boost
# backend) beast_integration_test, beast_cross_transport_equivalence_test and
# http_implementation_interop_test went from 97 + 135 + 129 s to
# 36 + 46 + 42 s, against 120 s once for the Beast instantiation and 38 s for
# the httplib one. The tests stay pooled until the after measurement
# (heavy-translation-unit-split task 8) gives their new RSS.
#
# ── Two IAM replicas outside the pool (December 29, 2026) ────────────────────
#
# The stdexec leg's pod (32 GiB limit) was killed twice on PR #1392. A
# sampler on the pod caught the three compiles running at the kill, g++-13
# Release stdexec:
#
#       redis run_cbor_file.cpp (pooled)                  14,560 MiB
#       kinesis_gateway_node/iam_auth.cpp (NOT pooled)     9,209 MiB
#       dynamodb_gateway_node/iam_auth.cpp (NOT pooled)    8,305 MiB
#
# Each iam_auth.cpp instantiates the IAM replica's Raft stack. Redis pooled
# its own; the Kinesis and DynamoDB node_common libraries, which add theirs
# with target_sources, did not, so a cold build could put both beside the
# pool's largest member. Both libraries are pooled now. The PR made it
# show because it edits a core header every module includes, so every one
# of these compiled cold. The same PR compiles ec2_module<kythira_node_host>
# once (measured locally one at a time: kythira_ec2_module_stack 9,420 MiB;
# ec2_node's main.cpp 5,540 and ec2_module_test 5,920 MiB; all pooled).
#
# ── The four that were never in the table (September 9, 2026) ────────────────
#
# multi_raft_http_benchmark_test, multi_raft_performance_report and
# multi_raft_driver_agreement_test joined the pool here, together with
# multi_raft_scale_test. The first three are the callers of
# tests/CMakeLists.txt's kythira_wire_multi_raft_bench(), which is where their
# pool membership is now set, and which is what makes them the heaviest
# translation units in this tree by a wide margin -- it links Beast, Proxygen,
# cpp-httplib, Folly and protobuf into a TU that already instantiates the whole
# multi-Raft stack. Under stdexec they peak at 21,114 and 16,640 MiB, against
# 5,967 MiB for the previous worst case in the table above.
#
# TWO OF THOSE THREE HAVE SINCE LEFT THE POOL (September 10, 2026), and this
# section is kept because it is the diagnosis rather than the current state.
# multi_raft_http_benchmark_test and multi_raft_performance_report no longer
# instantiate anything: their pairs moved to tests/bench_rows/, one file each,
# and the nine files that resulted are the pool members now.
# multi_raft_driver_agreement_test still calls the wiring function and is still
# a member -- it instantiates its own stack, it was never one of the two that
# killed the leg, and splitting it is a separate question nobody has needed to
# ask.
#
# That pair is the whole failure, in one line of arithmetic: 21,114 + 16,640 is
# 36.9 GiB, and a runner has 16 GiB plus the 24 GiB swapfile this leg's Build
# step adds -- 40 GiB. They are declared consecutively, so `-j3` starts them
# together, and they fit only if nothing else needs memory. On the last green
# cold run they did fit, and each took over an hour of thrashing to do it; on
# the runs that died, the third `-j3` slot is what pushed them over.
#
# THE RECORDED DIAGNOSIS OF WHY THE STDEXEC LEG DIED WAS WRONG, AND THE WAY IT
# WAS WRONG IS WORTH KEEPING. It was recorded as
# `multi_raft_scale_test`/`multi_raft_driver_agreement_test`, because those are
# the targets ninja named at the objects the leg died at -- 226, 236, 226, 226
# (`-j3`) and 227 (`-j2`) of 1115 -- and because a death point that holds
# steady across a changed parallelism setting looks like one translation unit
# rather than aggregate pressure. NINJA'S `[N/M]` COUNTER ON A
# NON-SMART-TERMINAL IS A COMPLETION INDEX, NOT A START INDEX: it buffers an
# edge's output and prints the status line when the edge finishes. So those
# were the last TUs to FINISH before the machine stopped making progress -- not
# the ones that killed it. The stability across `-j2` and `-j3` is exactly what
# a completion index does, since what finishes last is fixed by declaration
# order rather than by parallelism, and it was read as evidence for the
# opposite conclusion.
#
# What the logs say once read that way (job 102095938462, run 34236640491):
# `[226] multi_raft_scale_test` completed at 14:56:54 and the runner took a
# shutdown signal at 16:03:21 -- 66 minutes later, with not one further edge
# completing. Differencing every `tests/` object in a configured tree against
# the ones that job actually completed leaves EXACTLY TWO:
# multi_raft_http_benchmark_test.cpp.o and multi_raft_performance_report.cpp.o.
# Job 102104469816 (run 34239130419) has the same signature: 523 edges done,
# the same two missing, then 94 minutes of nothing. And on the last green cold
# run (job 101157909873) they did finish -- 61 and 70 minutes after
# multi_raft_driver_agreement_test, while 56 and 99 other edges came and went
# around them.
#
# Three consequences for whoever changes this next:
#
#   - `time -v`'s ru_maxrss cannot measure these on a machine smaller than they
#     are. reliant has 7.6 GiB, and the three TUs above it -- 21,114, 16,640
#     and 7,254 MiB -- report 6,599, 6,757 and 6,594 through it, the box's
#     resident ceiling rather than their demand, and indistinguishable from an
#     ordinary heavy TU. The figures marked **
#     are peak max(VmRSS + VmSwap) sampled from /proc, which counts the pages
#     the kernel pushed to swap instead of pretending they were never asked
#     for.
#   - The compiler difference does not explain the gap. Re-measuring three
#     existing members on the same box and compiler gives 5,955 / 4,649 / 3,473
#     MiB against the table's g++-13 figures of 5,649 / 4,422 / 3,501 -- within
#     6% in both directions. g++-14 is not what makes these TUs large. Those
#     three all sit under the ceiling, and three_way reads 5,955 sampled
#     against 5,979 by ru_maxrss -- the two methods agree to 0.4% whenever
#     nothing is being evicted, which is what makes the gap above real rather
#     than an artefact of measuring two ways.
#   - "A cold build OOMs" is the wrong framing, and the evidence against it is
#     already on file: on run 34350454484 the `Coverage (clang++-18)` leg ran
#     with its sccache credentials deliberately withheld and compiled all 542
#     TUs cold, with no compiler cache, on a 16 GiB runner whose swapfile that
#     job deletes -- and went green, with all four of these targets compiling
#     within 90 seconds of each other. The backend is the variable, not the
#     cache: that leg is folly, where the same TUs measure 6,247 / 6,057 /
#     3,857 / 1,593 MiB. Stdexec multiplies them by 1.9 to 3.4x. Note the
#     first two are above 5,967 even there, so pool membership is earned on
#     every backend and is not conditional on one -- see
#     tests/CMakeLists.txt's kythira_wire_multi_raft_bench().
#
# Pooling them was the bounded fix, not the whole fix: serialising them means
# each gets the runner to itself rather than sharing it with the other, which
# is what they were doing on the green run -- overlapping for most of an hour
# apiece. THE UNBOUNDED PART IS NOW FIXED TOO, on September 10, 2026: the two
# translation units that each instantiated the multi-Raft stack against every
# transport were split one pair per file into tests/bench_rows/, and fell from
# 6,285 and 6,032 MiB to 2,570 and 2,557 under folly. The pool's worst member
# is 3,807 MiB again -- below three_way_http_transport_equivalence_test, where
# it was before these two were ever added.
#
# `JOB_POOL_COMPILE` is a Ninja feature and is ignored by other generators,
# which is harmless: CI configures every affected job with `-G Ninja`, and a
# Makefiles build keeps today's behaviour.
set_property(GLOBAL APPEND PROPERTY JOB_POOLS heavy_tu=1)

# Enable testing
enable_testing()

# The node id kind the host binaries are built with (KYTHIRA_NODE_ID_KIND,
# include/raft/host_node_id.hpp). A compile definition on an INTERFACE target
# rather than an `#include` of generated/kythira/autoconf.hpp: that header
# carries every Kconfig symbol, and defining all of them in a translation unit
# would switch on feature macros (CPPHTTPLIB_OPENSSL_SUPPORT among them) for
# code that is not linked against what they need. Every other Kconfig symbol
# reaches C++ the same way, through target_compile_definitions.
add_library(kythira_host_node_id INTERFACE)
# host_node_id.hpp reaches self_node_id.hpp (`metadata:<provider>`), which
# speaks HTTP with cpp-httplib and parses Azure's answer with Boost.JSON.
foreach(_kythira_host_node_id_dep httplib::httplib boost_json)
    if(TARGET ${_kythira_host_node_id_dep})
        target_link_libraries(kythira_host_node_id INTERFACE ${_kythira_host_node_id_dep})
    endif()
endforeach()
#
# Which kind is chosen, in order:
#
#   1. Kconfig, when kconfiglib applied a .config or defconfig that sets
#      CONFIG_KYTHIRA_NODE_ID_NUMERIC=y or CONFIG_KYTHIRA_NODE_ID_TEXT=y
#      (configs/ci_numeric_node_id_defconfig is one).
#   2. The explicit override -DKYTHIRA_NODE_ID_KIND=numeric|text. It needs no
#      kconfiglib, which is the point: the zero-config builds (the
#      ca_cluster_node Dockerfile, the container-test workflows) have none.
#      Given together with a config that sets the choice the other way, it is
#      a configure error rather than a silent winner; the same way round it
#      is accepted.
#   3. The default, text. That is the Kconfig default, and a configure
#      without kconfiglib follows it too, so "default" means one thing on
#      every machine. It must not depend on whether a Python package happens
#      to be installed: adding kconfiglib to an image would otherwise change
#      its node ids without any file saying so.
#
# Every build that must stay numeric therefore says so where it is built,
# with step 1 or step 2, next to a comment naming the consumer that needs it.
# KYTHIRA_HOST_NODE_ID_KIND carries the result to tests/docker_chaos, whose
# numeric-only suites refuse to build against text binaries.
set(KYTHIRA_NODE_ID_KIND "" CACHE STRING
    "Node id kind for the host binaries: numeric or text. Empty = Kconfig if a config sets it, else text.")
set_property(CACHE KYTHIRA_NODE_ID_KIND PROPERTY STRINGS "" numeric text)
if(NOT KYTHIRA_NODE_ID_KIND STREQUAL "" AND NOT KYTHIRA_NODE_ID_KIND MATCHES "^(numeric|text)$")
    message(FATAL_ERROR "KYTHIRA_NODE_ID_KIND=${KYTHIRA_NODE_ID_KIND}: expected numeric or text")
endif()
set(_kythira_cfg_node_id_kind "")
if(_KYTHIRA_KCONFIG_OK AND _KYTHIRA_KCONFIG_CFG AND EXISTS "${_KYTHIRA_KCONFIG_CFG}")
    file(STRINGS "${_KYTHIRA_KCONFIG_CFG}" _kythira_cfg_node_id_lines
         REGEX "^CONFIG_KYTHIRA_NODE_ID_(NUMERIC|TEXT)=y")
    if(_kythira_cfg_node_id_lines MATCHES "CONFIG_KYTHIRA_NODE_ID_TEXT=y")
        set(_kythira_cfg_node_id_kind text)
    elseif(_kythira_cfg_node_id_lines MATCHES "CONFIG_KYTHIRA_NODE_ID_NUMERIC=y")
        set(_kythira_cfg_node_id_kind numeric)
    endif()
endif()
if(_kythira_cfg_node_id_kind AND KYTHIRA_NODE_ID_KIND
   AND NOT _kythira_cfg_node_id_kind STREQUAL KYTHIRA_NODE_ID_KIND)
    message(FATAL_ERROR
        "-DKYTHIRA_NODE_ID_KIND=${KYTHIRA_NODE_ID_KIND} contradicts "
        "${_KYTHIRA_KCONFIG_CFG}, which sets KYTHIRA_NODE_ID_KIND=${_kythira_cfg_node_id_kind}. "
        "Drop the override or change the config.")
endif()
if(_kythira_cfg_node_id_kind)
    set(KYTHIRA_HOST_NODE_ID_KIND ${_kythira_cfg_node_id_kind})
    set(_kythira_node_id_kind_source "Kconfig, from ${_KYTHIRA_KCONFIG_CFG}")
elseif(KYTHIRA_NODE_ID_KIND)
    set(KYTHIRA_HOST_NODE_ID_KIND ${KYTHIRA_NODE_ID_KIND})
    set(_kythira_node_id_kind_source "explicit override, -DKYTHIRA_NODE_ID_KIND=${KYTHIRA_NODE_ID_KIND}")
else()
    set(KYTHIRA_HOST_NODE_ID_KIND text)
    set(_kythira_node_id_kind_source "default")
endif()
# Keep the KCONFIG_* pair in step with the decision, so nothing that reads
# them sees a different kind from the one the binaries are built with.
if(KYTHIRA_HOST_NODE_ID_KIND STREQUAL "text")
    set(KCONFIG_KYTHIRA_NODE_ID_TEXT ON)
    set(KCONFIG_KYTHIRA_NODE_ID_NUMERIC OFF)
    target_compile_definitions(kythira_host_node_id INTERFACE KYTHIRA_NODE_ID_TEXT=1)
    message(STATUS "Host binaries: node ids are canonical composite text "
                   "(KYTHIRA_NODE_ID_KIND=text; ${_kythira_node_id_kind_source})")
else()
    set(KCONFIG_KYTHIRA_NODE_ID_TEXT OFF)
    set(KCONFIG_KYTHIRA_NODE_ID_NUMERIC ON)
    message(STATUS "Host binaries: node ids are numeric "
                   "(KYTHIRA_NODE_ID_KIND=numeric; ${_kythira_node_id_kind_source})")
endif()

# Add subdirectories
# cmd/ca_service and cmd/ca_cluster_node are added before tests/
# (tests/CMakeLists.txt gates its dependent targets on `if(TARGET ca_service)`
# / `if(TARGET ca_cluster_node)`, which only sees targets already defined
# earlier in configure-time processing order).
if(NOT ENABLE_COVERAGE)
    if(TARGET certificate_authority)
        add_subdirectory(cmd/ca_service)
        if(KYTHIRA_FUTURE_BACKEND_AVAILABLE AND Boost_FOUND AND httplib_FOUND
           AND KYTHIRA_HTTP_TLS)
            add_subdirectory(cmd/ca_cluster_node)
        elseif(NOT KYTHIRA_HTTP_TLS)
            message(STATUS "ca_cluster_node: skipped (requires CONFIG_HTTP_TRANSPORT_TLS)")
        endif()
    endif()
endif()
# KYTHIRA_FUTURE_BACKEND_AVAILABLE, not folly_FOUND: with a non-folly
# backend selected and its own dependency present, the overwhelming
# majority of this project's registered tests build and pass fine --
# every kythira::future_default use now resolves to whichever backend
# was actually selected (see doc/TODO.md's Folly-decoupling entries).
# A real, still-substantial minority remain genuinely Folly-only by
# design (HTTP/CoAP transport tests -- http_transport.hpp/
# coap_transport.hpp hardcode folly::Future<T> themselves, unlike the
# RPC transports -- Folly concept-wrapper tests, and the cross-backend
# benchmark comparisons); those are individually gated on
# `if(TARGET Folly::folly)` within tests/CMakeLists.txt itself rather
# than blocking the whole subdirectory the way this guard used to.
# cmd/multi_raft_node is added BEFORE tests/ so that its four ~5.4-6.0 GiB
# `heavy_tu` translation units are the first edges Ninja sees: Ninja 1.11 pops
# ready edges in build.ninja order, which is declaration order, and a pooled
# chain that starts at step 1 overlaps the build instead of trailing it (see
# the pool's comment above, and tests/CMakeLists.txt's first section). It
# depends on nothing in tests/, and tests/ reaches its headers by path, not by
# target. Its sibling multi_raft_bench stays below with the other cmd/ tools.
# cmd/chaos_node follows it for the same reason: its six run_node_*.cpp files
# are `heavy_tu` members too (cmd/chaos_node/CMakeLists.txt), and declared
# after tests/ they would be the last six links of the pooled chain.
if(NOT ENABLE_COVERAGE AND KYTHIRA_FUTURE_BACKEND_AVAILABLE AND Boost_FOUND AND httplib_FOUND)
    add_subdirectory(cmd/multi_raft_node)
    add_subdirectory(cmd/chaos_node)
    # The S3 mock as a container for the cairn M3 stack (chaos_node's image).
    add_subdirectory(cmd/chaos_s3_mock)
endif()
if(Boost_FOUND AND KYTHIRA_FUTURE_BACKEND_AVAILABLE)
    add_subdirectory(tests)
elseif(Boost_FOUND)
    message(STATUS "folly not found and no alternate future backend selected — tests/ disabled")
endif()
if(NOT ENABLE_COVERAGE)
    if(KYTHIRA_FUTURE_BACKEND_AVAILABLE AND Boost_FOUND AND httplib_FOUND)
        # cmd/chaos_node is added above, before tests/ (see there).
        # Ships in chaos_node's image (docker-chaos-image), so it shares its gate.
        add_subdirectory(cmd/chaos_workload)
        # The cairn tool server's logic; drives chaos_node's image from the host.
        add_subdirectory(cmd/chaos_ctl)
        add_subdirectory(cmd/poco_discovery_node)
        # The Tier C/E measurement host and its driver
        # (.kiro/specs/multi-raft-host-binary/). Neither is in any install
        # target: they are measurement tools, not supported servers, and the
        # surest way to keep one from being deployed is for `cmake --install`
        # never to place it anywhere. Both are excluded from coverage builds by
        # the enclosing guard, like every other `cmd/` binary.
        add_subdirectory(cmd/multi_raft_bench)
    endif()
    if(LIBLDNS_FOUND AND KYTHIRA_FUTURE_BACKEND_AVAILABLE AND httplib_FOUND)
        add_subdirectory(cmd/dns_discovery_node)
        add_subdirectory(cmd/dns_sd_discovery_node)
    endif()
    # The Requirement 4.4 on-instance heartbeat process. Same gate as the
    # OCI quorum-manager tests, because the writer header includes the
    # manager's (tag constants, parsing helpers) — one feature, one gate.
    if(_KYTHIRA_GATE_OCI_QUORUM_MANAGER AND TARGET OpenSSL::SSL AND TARGET httplib::httplib
       AND KYTHIRA_FUTURE_BACKEND_AVAILABLE)
        add_subdirectory(cmd/oci_heartbeat_writer)
    endif()
    # The backup/restore CLI (Requirement 10.6). Gated on no cloud provider at
    # all: Requirement 16.4 says it builds with *whichever* providers are enabled
    # and names the absent ones, so a zero-provider build must still produce a
    # working binary rather than no binary — "command not found" is the wrong
    # thing to hand an operator in a recovery window.
    #
    # It is gated on a future backend, and only because the header chain reaches
    # one: object_store_backup.hpp → object_store_persistence.hpp →
    # persistence.hpp → future.hpp. The tool itself uses no futures.
    if(Boost_FOUND AND KYTHIRA_FUTURE_BACKEND_AVAILABLE)
        add_subdirectory(cmd/raft_object_backup)
    endif()
endif()
# The service modules (services/README.md). Each is entered only with its
# switch on, after the core targets, tests/ and tests/docker_chaos/, so the
# targets and helpers it uses exist. services/redis/ is the Redis-compatible
# gateway, the build cache it serves and redis_gateway_node
# (.kiro/specs/redis-gateway-module/); like multi_raft_node, the daemon is in
# no install target.
if(KYTHIRA_BUILD_REDIS_GATEWAY)
    add_subdirectory(services/redis)
endif()

# Every cmd/ binary this configuration defines, as one target: CI's numeric
# node id build (configs/ci_numeric_node_id_defconfig) builds exactly this, so the
# binaries are compiled in both id kinds without also building the test suite
# a second time. Each is added only when its own gate above admitted it.
add_custom_target(host_binaries)
foreach(_kythira_host_binary
        ca_service ca_cluster_node chaos_node chaos_workload chaos_ctl chaos_s3_mock
        poco_discovery_node
        multi_raft_node multi_raft_bench dns_discovery_node
        redis_gateway_node  # module-hook: services/redis/'s daemon, built by CI's numeric-id leg
        dns_sd_discovery_node oci_heartbeat_writer_node raft_object_backup)
    if(TARGET ${_kythira_host_binary})
        add_dependencies(host_binaries ${_kythira_host_binary})
    endif()
endforeach()
# folly_FOUND, not KYTHIRA_FUTURE_BACKEND_AVAILABLE: unlike tests/ and
# certificate_authority, every example program calls folly::init()/
# constructs folly::Init directly in its own main() to demonstrate real
# Folly usage -- that's the point of an "example". Deliberately left
# Folly-only rather than extended the gap-1-style backend-conditional
# treatment used for tests/ (see doc/TODO.md's Folly-decoupling gap 2
# note); examples/ isn't part of the test suite CONFIG_FOLLY=n needs to
# keep working.
if(folly_FOUND)
    add_subdirectory(examples)
else()
    message(STATUS "folly not found — examples/ targets disabled (all transitively require Folly)")
endif()

# The IAM module (services/README.md, .kiro/specs/iam-compatible-auth/),
# entered after the core targets and tests/ so the targets and helpers it
# uses exist.
if(KYTHIRA_BUILD_IAM)
    add_subdirectory(services/iam)
endif()

# The verifiable ledger module (services/README.md,
# .kiro/specs/verifiable-ledger/), entered likewise.
if(KYTHIRA_BUILD_LEDGER)
    add_subdirectory(services/ledger)
endif()

# The Kinesis module (services/README.md,
# .kiro/specs/kinesis-compatible-streams/), entered likewise.
if(KYTHIRA_BUILD_KINESIS)
    add_subdirectory(services/kinesis)
endif()

# The DynamoDB-compatible service module (services/README.md,
# .kiro/specs/dynamodb-compatible-api/), entered likewise.
if(KYTHIRA_BUILD_DYNAMODB)
    add_subdirectory(services/dynamodb)
endif()

# The virtual HSM module (services/README.md, .kiro/specs/virtual-hsm/),
# entered likewise.
if(KYTHIRA_BUILD_HSM)
    add_subdirectory(services/hsm)
endif()

# The KMS module (.kiro/specs/kms-compatible-api/), after the HSM it keeps
# its keys in.
if(KYTHIRA_BUILD_KMS)
    add_subdirectory(services/kms)
endif()

# The SQS module (services/README.md, .kiro/specs/sqs-compatible-queues/),
# entered likewise.
if(KYTHIRA_BUILD_SQS)
    add_subdirectory(services/sqs)
endif()

# The SNS module (services/README.md, .kiro/specs/sns-compatible-notifications/),
# entered likewise.
if(KYTHIRA_BUILD_SNS)
    add_subdirectory(services/sns)
endif()

# The EC2 module (services/README.md, .kiro/specs/ec2-compatible-api/),
# entered likewise.
if(KYTHIRA_BUILD_EC2)
    add_subdirectory(services/ec2)
endif()

# The metal module (services/README.md, .kiro/specs/metal-host-lifecycle/),
# entered likewise.
if(KYTHIRA_BUILD_METAL)
    add_subdirectory(services/metal)
endif()

# The S3 module (services/README.md, .kiro/specs/s3-compatible-storage/),
# entered likewise.
if(KYTHIRA_BUILD_S3)
    add_subdirectory(services/s3)
endif()

# The khold module (services/README.md, .kiro/specs/khold-block-service/),
# entered likewise.
if(KYTHIRA_BUILD_KHOLD)
    add_subdirectory(services/khold)
endif()

# kythira_node, the composite daemon (.kiro/specs/service-colocation/),
# after every module, so the module libraries it links whole-archive exist.
add_subdirectory(cmd/kythira_node)

# Installation rules
install(TARGETS network_simulator
    EXPORT network_simulator_targets
    LIBRARY DESTINATION lib
    ARCHIVE DESTINATION lib
    RUNTIME DESTINATION bin
    INCLUDES DESTINATION include
)

install(DIRECTORY include/
    DESTINATION include
    FILES_MATCHING PATTERN "*.hpp"
)
# <raft/pkcs11.hpp> includes the vendored OASIS headers by name.
install(DIRECTORY third_party/pkcs11/
    DESTINATION include/kythira/third_party/pkcs11
)

install(EXPORT network_simulator_targets
    FILE network_simulator_targets.cmake
    NAMESPACE network_simulator::
    DESTINATION lib/cmake/network_simulator
)
# Thread safety test was removed after verification

# Coverage targets — only available when configured with -DENABLE_COVERAGE=ON
if(ENABLE_COVERAGE)
    include(ProcessorCount)
    ProcessorCount(PROCESSOR_COUNT)
    if(PROCESSOR_COUNT EQUAL 0)
        set(PROCESSOR_COUNT 4)
    endif()

    find_program(LLVM_PROFDATA NAMES llvm-profdata-18 llvm-profdata
        HINTS /usr/bin /usr/local/bin
    )
    find_program(LLVM_COV NAMES llvm-cov-18 llvm-cov
        HINTS /usr/bin /usr/local/bin
    )

    if(NOT LLVM_PROFDATA OR NOT LLVM_COV)
        message(WARNING "llvm-profdata/llvm-cov not found — coverage targets unavailable. "
                        "Install with: apt-get install llvm")
        foreach(_t coverage coverage-html coverage-reset)
            add_custom_target(${_t}
                COMMAND ${CMAKE_COMMAND} -E echo
                    "ERROR: llvm-profdata/llvm-cov not found"
                COMMAND ${CMAKE_COMMAND} -E false
            )
        endforeach()
    else()
        set(COVERAGE_REPORT   "${CMAKE_BINARY_DIR}/coverage-report")
        set(COVERAGE_PROFDATA "${CMAKE_BINARY_DIR}/merged.profdata")
        set(LLVM_COVERAGE_SCRIPT "${CMAKE_SOURCE_DIR}/cmake/llvm_coverage.cmake")

        # Semicolon-separated ignore list passed to cmake/llvm_coverage.cmake.
        set(_IGNORE_LIST
            ".*/build-coverage/.*"
            ".*/vcpkg_installed/.*"
            ".*/usr/.*"
            ".*/cmd/.*"
            ".*/tests/docker_chaos/.*"
            ".*/examples/.*"
        )
        string(JOIN ";" _IGNORE_JOINED ${_IGNORE_LIST})

        add_custom_target(coverage-reset
            COMMAND ${CMAKE_COMMAND} -E echo "Resetting coverage counters..."
            COMMAND find "${CMAKE_BINARY_DIR}" -name "*.profraw" -delete
            WORKING_DIRECTORY "${CMAKE_BINARY_DIR}"
            COMMENT "Resetting coverage counters"
        )

        # %m, not %p-%m: every process of one binary merges its counters
        # into that binary's single profile under a file lock, instead of
        # leaving its own copy of the binary's whole counter, data and name
        # sections behind. The sums are the same; the disk used is one
        # profile per binary rather than one per process, which matters for
        # tests that start and kill daemons hundreds of times.
        add_custom_target(coverage
            COMMAND find "${CMAKE_BINARY_DIR}" -name "*.profraw" -delete
            COMMAND ${CMAKE_COMMAND} -E env
                    "LLVM_PROFILE_FILE=${CMAKE_BINARY_DIR}/profiles/%m.profraw"
                    ${CMAKE_CTEST_COMMAND} -j${PROCESSOR_COUNT} --output-on-failure
            COMMAND ${CMAKE_COMMAND}
                    -DBUILD_DIR=${CMAKE_BINARY_DIR}
                    -DLLVM_PROFDATA=${LLVM_PROFDATA}
                    -DLLVM_COV=${LLVM_COV}
                    -DPROFDATA=${COVERAGE_PROFDATA}
                    -DMODE=report
                    "-DIGNORE_LIST=${_IGNORE_JOINED}"
                    -P "${LLVM_COVERAGE_SCRIPT}"
            WORKING_DIRECTORY "${CMAKE_BINARY_DIR}"
            COMMENT "Source-based coverage report"
        )

        add_custom_target(coverage-html
            COMMAND find "${CMAKE_BINARY_DIR}" -name "*.profraw" -delete
            COMMAND ${CMAKE_COMMAND} -E env
                    "LLVM_PROFILE_FILE=${CMAKE_BINARY_DIR}/profiles/%m.profraw"
                    ${CMAKE_CTEST_COMMAND} -j${PROCESSOR_COUNT} --output-on-failure
            COMMAND ${CMAKE_COMMAND}
                    -DBUILD_DIR=${CMAKE_BINARY_DIR}
                    -DLLVM_PROFDATA=${LLVM_PROFDATA}
                    -DLLVM_COV=${LLVM_COV}
                    -DPROFDATA=${COVERAGE_PROFDATA}
                    -DMODE=html
                    -DHTML_DIR=${COVERAGE_REPORT}
                    "-DIGNORE_LIST=${_IGNORE_JOINED}"
                    -P "${LLVM_COVERAGE_SCRIPT}"
            WORKING_DIRECTORY "${CMAKE_BINARY_DIR}"
            COMMENT "Source-based HTML coverage report"
        )
    endif()
endif()

# ── Kconfig targets ───────────────────────────────────────────────────────────
# menuconfig/guiconfig/savedefconfig/kconfig-check follow the same
# stub-target-when-tool-missing pattern as format/format-check and
# static-analysis/static-analysis-fix below: `cmake --build build --target
# help` always lists them, but invoking one without python3/kconfiglib
# available prints an actionable install hint and fails only that target.
if(_KYTHIRA_KCONFIG_OK)
    add_custom_target(menuconfig
        COMMAND ${CMAKE_COMMAND} -E env "KCONFIG_CONFIG=${CMAKE_BINARY_DIR}/.config"
                ${Python3_EXECUTABLE} -m menuconfig "${CMAKE_SOURCE_DIR}/Kconfig"
        WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
        COMMENT "Interactive Kconfig menu -- writes ${CMAKE_BINARY_DIR}/.config"
        USES_TERMINAL
        VERBATIM
    )
    add_custom_target(guiconfig
        COMMAND ${CMAKE_COMMAND} -E env "KCONFIG_CONFIG=${CMAKE_BINARY_DIR}/.config"
                ${Python3_EXECUTABLE} -m guiconfig "${CMAKE_SOURCE_DIR}/Kconfig"
        WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
        COMMENT "Tkinter Kconfig menu -- writes ${CMAKE_BINARY_DIR}/.config"
        USES_TERMINAL
        VERBATIM
    )
    add_custom_target(savedefconfig
        COMMAND ${CMAKE_COMMAND} -E env "KCONFIG_CONFIG=${CMAKE_BINARY_DIR}/.config"
                ${Python3_EXECUTABLE} -m savedefconfig
                --kconfig "${CMAKE_SOURCE_DIR}/Kconfig"
                --out "${CMAKE_BINARY_DIR}/defconfig"
        COMMAND ${CMAKE_COMMAND} -E echo
            "savedefconfig: wrote ${CMAKE_BINARY_DIR}/defconfig -- cp it into configs/<name>_defconfig to check it in"
        WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
        COMMENT "Writing minimal defconfig from ${CMAKE_BINARY_DIR}/.config"
        VERBATIM
    )
    add_custom_target(kconfig-check
        COMMAND ${Python3_EXECUTABLE} "${CMAKE_SOURCE_DIR}/scripts/kconfig/check_defconfigs.py"
                "${CMAKE_SOURCE_DIR}/Kconfig" "${CMAKE_SOURCE_DIR}/configs"
        WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
        COMMENT "Validating every configs/*_defconfig against Kconfig"
        VERBATIM
    )
else()
    foreach(_t menuconfig guiconfig savedefconfig kconfig-check)
        add_custom_target(${_t}
            COMMAND ${CMAKE_COMMAND} -E echo
                "ERROR: python3/kconfiglib not found. Install with: pip install -r scripts/kconfig/requirements.txt"
            COMMAND ${CMAKE_COMMAND} -E false
        )
    endforeach()
endif()

# ── clang-format targets ──────────────────────────────────────────────────────
find_program(CLANG_FORMAT_EXECUTABLE clang-format
    HINTS "$ENV{HOME}/.local/bin" /usr/local/bin /usr/bin
)

file(GLOB_RECURSE FORMAT_SOURCES
    "${CMAKE_SOURCE_DIR}/src/*.cpp"      "${CMAKE_SOURCE_DIR}/src/*.hpp"
    "${CMAKE_SOURCE_DIR}/include/*.cpp"  "${CMAKE_SOURCE_DIR}/include/*.hpp"
    "${CMAKE_SOURCE_DIR}/tests/*.cpp"    "${CMAKE_SOURCE_DIR}/tests/*.hpp"
    "${CMAKE_SOURCE_DIR}/examples/*.cpp" "${CMAKE_SOURCE_DIR}/examples/*.hpp"
    "${CMAKE_SOURCE_DIR}/cmd/*.cpp"      "${CMAKE_SOURCE_DIR}/cmd/*.hpp"
    # The service modules' code; not their docker/ trees, which hold
    # client projects built inside images.
    "${CMAKE_SOURCE_DIR}/services/*/include/*.hpp"
    "${CMAKE_SOURCE_DIR}/services/*/cmd/*.cpp"   "${CMAKE_SOURCE_DIR}/services/*/cmd/*.hpp"
    "${CMAKE_SOURCE_DIR}/services/*/tests/*.cpp" "${CMAKE_SOURCE_DIR}/services/*/tests/*.hpp"
)
list(LENGTH FORMAT_SOURCES FORMAT_SOURCES_COUNT)

if(NOT CLANG_FORMAT_EXECUTABLE)
    message(WARNING "clang-format not found — 'format' and 'format-check' targets unavailable. "
                    "Install with: pip3 install clang-format  or  apt install clang-format")
    foreach(_t format format-check)
        add_custom_target(${_t}
            COMMAND ${CMAKE_COMMAND} -E echo "ERROR: clang-format not found."
            COMMAND ${CMAKE_COMMAND} -E false
        )
    endforeach()
else()
    add_custom_target(format
        COMMAND ${CLANG_FORMAT_EXECUTABLE} -i ${FORMAT_SOURCES}
        COMMAND ${CMAKE_COMMAND} -E echo
            "format: reformatted ${FORMAT_SOURCES_COUNT} files"
        WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
        COMMENT "Reformatting C++ sources with clang-format"
    )

    add_custom_target(format-check
        COMMAND ${CLANG_FORMAT_EXECUTABLE} --dry-run --Werror ${FORMAT_SOURCES}
        COMMAND ${CMAKE_COMMAND} -E echo
            "format-check: all ${FORMAT_SOURCES_COUNT} files OK"
        WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
        COMMENT "Checking C++ formatting with clang-format"
    )
endif()

# ── clang-tidy targets ────────────────────────────────────────────────────────
# clang-tidy-18 is the versioned name Ubuntu's clang-tidy-18 package
# installs. GitHub's runner image also ships an unversioned clang-tidy, so
# that name is tried first and nothing changes there; the self-hosted
# runners' stock image has only what the job's apt step installs.
find_program(CLANG_TIDY_EXECUTABLE
    NAMES clang-tidy clang-tidy-18
    HINTS "$ENV{HOME}/.local/bin" /usr/local/bin /usr/bin /usr/lib/llvm-18/bin
)
find_program(RUN_CLANG_TIDY_EXECUTABLE
    NAMES run-clang-tidy run-clang-tidy-18 run-clang-tidy.py run-clang-tidy-18.py
    HINTS /usr/bin /usr/lib/llvm-18/bin "$ENV{HOME}/.local/bin"
)

# .cpp files only — headers are checked transitively through their TUs
file(GLOB_RECURSE TIDY_SOURCES
    "${CMAKE_SOURCE_DIR}/src/*.cpp"
    "${CMAKE_SOURCE_DIR}/tests/*.cpp"
    "${CMAKE_SOURCE_DIR}/examples/*.cpp"
    "${CMAKE_SOURCE_DIR}/cmd/*.cpp"
    # The service modules' code, as for format-check above.
    "${CMAKE_SOURCE_DIR}/services/*/cmd/*.cpp"
    "${CMAKE_SOURCE_DIR}/services/*/tests/*.cpp"
)
# khold builds only where std::expected compiles (see its gate above), which
# clang-tidy-18 over libstdc++ 13 is not, so its files have no compile
# command here; drop them rather than fail the "every file has an entry"
# check. They are analysed nowhere until the tidy toolchain reaches Clang 19
# (services/khold/README.md).
if(NOT KYTHIRA_BUILD_KHOLD)
    list(FILTER TIDY_SOURCES EXCLUDE REGEX "/services/khold/")
    # The EC2 test of ec2_node's image manifest reader links khold's build
    # of antikythera's object store client, so it builds only with khold.
    list(FILTER TIDY_SOURCES EXCLUDE REGEX
        "/services/ec2/tests/ec2_image_manifests_test\\.cpp$")
endif()
# The same holds for the EC2 sources that use antikythera's link codecs
# (KYTHIRA_EC2_FLEET, services/ec2/README.md "Toolchains"), including the
# ec2-controller-scale tests in services/ec2/scale/; the rest of the module
# is analysed as usual.
if(NOT KYTHIRA_EC2_FLEET)
    list(FILTER TIDY_SOURCES EXCLUDE REGEX
        "/services/ec2/tests/ec2_(proto_vectors|fleet|link_listener|signer|helm_relay|workflow|volume_master|network_frames|network_publisher|data_groups|fleet_layer|module|batch_signer|vpc_stream|stream_refs|credentials|usage_stream|scale_harness|storage_policy|volume_link|cell_keys)_test\\.cpp$")
    list(FILTER TIDY_SOURCES EXCLUDE REGEX
        "/services/ec2/cmd/[^/]+/ec2_module_kythira_node\\.cpp$")
endif()
list(SORT TIDY_SOURCES)

# configs/tidy-variant-sources.txt names the translation units that only
# build under an optional dependency the ci_full_defconfig shards lack, and
# the CI variant (KYTHIRA_TIDY_VARIANT) that analyses each one instead; that
# file's header has the format and the variants. With no variant the listed
# files leave the shard lists; with one, the variant's files are the list.
# Either way cmake/check_compdb.cmake then fails the target on any file in
# the list that has no compile command, which run-clang-tidy would otherwise
# skip without a word.
set(KYTHIRA_TIDY_VARIANT "" CACHE STRING
    "Analyse only this variant's files from configs/tidy-variant-sources.txt (empty: every other file)")
set(_tidy_variant_file "${CMAKE_SOURCE_DIR}/configs/tidy-variant-sources.txt")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${_tidy_variant_file}")
file(STRINGS "${_tidy_variant_file}" _tidy_variant_lines)
set(_tidy_variant_all "")
set(_tidy_variant_mine "")
set(_tidy_variant_names "")
foreach(_line IN LISTS _tidy_variant_lines)
    string(STRIP "${_line}" _line)
    if(_line STREQUAL "" OR _line MATCHES "^#")
        continue()
    endif()
    if(NOT _line MATCHES "^([A-Za-z0-9_-]+)[ \t]+([^ \t]+)$")
        message(FATAL_ERROR "${_tidy_variant_file}: malformed line '${_line}' "
                            "(want '<variant> <path>')")
    endif()
    set(_v "${CMAKE_MATCH_1}")
    set(_f "${CMAKE_SOURCE_DIR}/${CMAKE_MATCH_2}")
    if(NOT EXISTS "${_f}")
        message(FATAL_ERROR "${_tidy_variant_file}: ${CMAKE_MATCH_2} does not exist")
    endif()
    list(APPEND _tidy_variant_all "${_f}")
    list(APPEND _tidy_variant_names "${_v}")
    if(_v STREQUAL KYTHIRA_TIDY_VARIANT)
        list(APPEND _tidy_variant_mine "${_f}")
    endif()
endforeach()
if(KYTHIRA_TIDY_VARIANT STREQUAL "")
    list(REMOVE_ITEM TIDY_SOURCES ${_tidy_variant_all})
else()
    list(REMOVE_DUPLICATES _tidy_variant_names)
    if(NOT KYTHIRA_TIDY_VARIANT IN_LIST _tidy_variant_names)
        message(FATAL_ERROR "KYTHIRA_TIDY_VARIANT=${KYTHIRA_TIDY_VARIANT} names no variant in "
                            "${_tidy_variant_file} (have: ${_tidy_variant_names})")
    endif()
    set(TIDY_SOURCES ${_tidy_variant_mine})
    list(SORT TIDY_SOURCES)
endif()

# A full run is ~3.5 hours on a 4-core CI runner, so CI splits it across
# parallel jobs: each configures with its own KYTHIRA_TIDY_SHARD_INDEX and
# analyses one shard of the file list. scripts/tidy-shard.py deals the files
# longest-first by the measured cost in configs/tidy-file-costs.txt, so the
# shards finish together (clang-tidy-result-cache Requirement 8); the old
# round robin gave one shard 27 minutes and another 66 in the same run.
# Without Python it falls back to that round robin. The defaults (one shard)
# analyse everything.
set(KYTHIRA_TIDY_SHARD_COUNT 1 CACHE STRING
    "Split the static-analysis file list into this many shards")
set(KYTHIRA_TIDY_SHARD_INDEX 0 CACHE STRING
    "Which shard (0-based) the static-analysis targets analyse")
set(_tidy_costs "${CMAKE_SOURCE_DIR}/configs/tidy-file-costs.txt")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${_tidy_costs}")
if(KYTHIRA_TIDY_SHARD_COUNT GREATER 1)
    if(KYTHIRA_TIDY_SHARD_INDEX LESS 0 OR
       NOT KYTHIRA_TIDY_SHARD_INDEX LESS KYTHIRA_TIDY_SHARD_COUNT)
        message(FATAL_ERROR "KYTHIRA_TIDY_SHARD_INDEX=${KYTHIRA_TIDY_SHARD_INDEX} "
                            "is outside 0..KYTHIRA_TIDY_SHARD_COUNT-1")
    endif()
    if(NOT Python3_EXECUTABLE)
        find_package(Python3 QUIET COMPONENTS Interpreter)
    endif()
    if(Python3_EXECUTABLE)
        # The same -j the static-analysis target passes run-clang-tidy below.
        # CMAKE_BUILD_PARALLEL_LEVEL is usually an environment variable (the
        # bit63 runner pods set it to their 4-CPU quota), not a cache
        # variable; without the ENV check every shard ran 48 clang-tidy
        # processes in a 4-CPU pod, and a few shards at once took ~211 GiB
        # and drove reliant into a host-wide OOM.
        if(CMAKE_BUILD_PARALLEL_LEVEL)
            set(_tidy_plan_jobs ${CMAKE_BUILD_PARALLEL_LEVEL})
        elseif(DEFINED ENV{CMAKE_BUILD_PARALLEL_LEVEL})
            set(_tidy_plan_jobs $ENV{CMAKE_BUILD_PARALLEL_LEVEL})
        else()
            cmake_host_system_information(RESULT _tidy_plan_jobs QUERY NUMBER_OF_LOGICAL_CORES)
        endif()
        string(REPLACE ";" "\n" _tidy_all "${TIDY_SOURCES}")
        file(WRITE "${CMAKE_BINARY_DIR}/tidy-all-sources.txt" "${_tidy_all}\n")
        execute_process(
            COMMAND ${Python3_EXECUTABLE} "${CMAKE_SOURCE_DIR}/scripts/tidy-shard.py" plan
                    --count ${KYTHIRA_TIDY_SHARD_COUNT}
                    --index ${KYTHIRA_TIDY_SHARD_INDEX}
                    --jobs ${_tidy_plan_jobs}
                    --costs "${_tidy_costs}"
                    --root "${CMAKE_SOURCE_DIR}"
                    --files-from "${CMAKE_BINARY_DIR}/tidy-all-sources.txt"
                    --out "${CMAKE_BINARY_DIR}/tidy-shard-sources.txt"
            RESULT_VARIABLE _tidy_rc
            OUTPUT_VARIABLE _tidy_plan
            ERROR_VARIABLE _tidy_err
            OUTPUT_STRIP_TRAILING_WHITESPACE)
        if(NOT _tidy_rc EQUAL 0)
            message(FATAL_ERROR "scripts/tidy-shard.py failed (${_tidy_rc}): ${_tidy_err}")
        endif()
        message(STATUS "${_tidy_plan}")
        file(STRINGS "${CMAKE_BINARY_DIR}/tidy-shard-sources.txt" TIDY_SOURCES)
    else()
        message(WARNING "python3 not found: clang-tidy shards fall back to round robin, "
                        "which ignores configs/tidy-file-costs.txt")
        file(REMOVE "${CMAKE_BINARY_DIR}/tidy-shard-sources.txt")
        set(_tidy_shard "")
        set(_tidy_i 0)
        foreach(_f IN LISTS TIDY_SOURCES)
            math(EXPR _tidy_mod "${_tidy_i} % ${KYTHIRA_TIDY_SHARD_COUNT}")
            if(_tidy_mod EQUAL KYTHIRA_TIDY_SHARD_INDEX)
                list(APPEND _tidy_shard "${_f}")
            endif()
            math(EXPR _tidy_i "${_tidy_i} + 1")
        endforeach()
        set(TIDY_SOURCES ${_tidy_shard})
    endif()
endif()
list(LENGTH TIDY_SOURCES TIDY_SOURCES_COUNT)
# The exact list each run analyses, for CI logs and ad-hoc runs.
string(REPLACE ";" "\n" _tidy_list "${TIDY_SOURCES}")
file(WRITE "${CMAKE_BINARY_DIR}/tidy-sources.txt" "${_tidy_list}\n")

# KYTHIRA_TIDY_CACHE (clang-tidy-result-cache Requirements 7.1 and 10.1):
# off runs run-clang-tidy exactly as before; any other mode makes
# static-analysis run scripts/tidy-cache.py, which skips TUs whose cache key
# matches a stored clean result. read and readwrite use the S3-compatible
# build-cache bucket from the AWS_* and SCCACHE_BUCKET variables the
# oci-build-cache action exports; env takes read or readwrite from its
# OCI_BUILD_CACHE_MODE; local:<dir> needs no credentials. The uncached
# command stays available as static-analysis-uncached, and
# static-analysis-fix is never cached.
set(KYTHIRA_TIDY_CACHE "off" CACHE STRING
    "clang-tidy result cache: off, read, readwrite, env or local:<dir>")
if(NOT KYTHIRA_TIDY_CACHE MATCHES "^(off|read|readwrite|env|local:.+)$")
    message(FATAL_ERROR "KYTHIRA_TIDY_CACHE=${KYTHIRA_TIDY_CACHE}: want off, read, readwrite, "
                        "env or local:<dir>")
endif()
if(KYTHIRA_TIDY_CACHE STREQUAL "off")
    set(_tidy_main_target static-analysis)
else()
    set(_tidy_main_target static-analysis-uncached)
endif()

if(NOT CLANG_TIDY_EXECUTABLE)
    message(WARNING "clang-tidy not found — 'static-analysis' and 'static-analysis-fix' targets "
                    "unavailable.  Install with: apt install clang-tidy")
    foreach(_t static-analysis static-analysis-fix)
        add_custom_target(${_t}
            COMMAND ${CMAKE_COMMAND} -E echo "ERROR: clang-tidy not found."
            COMMAND ${CMAKE_COMMAND} -E false
        )
    endforeach()
else()
    # Verify compile_commands.json exists before defining targets that need it
    set(_COMPDB "${CMAKE_BINARY_DIR}/compile_commands.json")

    if(RUN_CLANG_TIDY_EXECUTABLE)
        # Parallel path via run-clang-tidy
        if(CMAKE_BUILD_PARALLEL_LEVEL)
            set(_TIDY_JOBS ${CMAKE_BUILD_PARALLEL_LEVEL})
        elseif(DEFINED ENV{CMAKE_BUILD_PARALLEL_LEVEL})
            set(_TIDY_JOBS $ENV{CMAKE_BUILD_PARALLEL_LEVEL})
        else()
            cmake_host_system_information(RESULT _TIDY_JOBS QUERY NUMBER_OF_LOGICAL_CORES)
        endif()

        add_custom_target(${_tidy_main_target}
            COMMAND ${CMAKE_COMMAND} -E cmake_echo_color --cyan
                "static-analysis: running clang-tidy on ${TIDY_SOURCES_COUNT} files, parallel"
            COMMAND ${CMAKE_COMMAND} -DFILE=${_COMPDB}
                    -DSOURCES=${CMAKE_BINARY_DIR}/tidy-sources.txt
                    -P ${CMAKE_SOURCE_DIR}/cmake/check_compdb.cmake
            COMMAND ${RUN_CLANG_TIDY_EXECUTABLE}
                    -clang-tidy-binary ${CLANG_TIDY_EXECUTABLE}
                    -p ${CMAKE_BINARY_DIR}
                    -j ${_TIDY_JOBS}
                    ${TIDY_SOURCES}
            COMMAND ${CMAKE_COMMAND} -E echo
                "static-analysis: all ${TIDY_SOURCES_COUNT} files clean"
            WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
            COMMENT "Running clang-tidy static analysis"
        )

        add_custom_target(static-analysis-fix
            COMMAND ${CMAKE_COMMAND} -E cmake_echo_color --cyan
                "static-analysis-fix: applying clang-tidy fixes on ${TIDY_SOURCES_COUNT} files"
            COMMAND ${CMAKE_COMMAND} -DFILE=${_COMPDB}
                    -P ${CMAKE_SOURCE_DIR}/cmake/check_compdb.cmake
            COMMAND ${RUN_CLANG_TIDY_EXECUTABLE}
                    -clang-tidy-binary ${CLANG_TIDY_EXECUTABLE}
                    -p ${CMAKE_BINARY_DIR}
                    -fix
                    ${TIDY_SOURCES}
            WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
            COMMENT "Applying clang-tidy auto-fixes"
        )
    else()
        # Sequential fallback — run-clang-tidy not found
        add_custom_target(${_tidy_main_target}
            COMMAND ${CMAKE_COMMAND} -E cmake_echo_color --cyan
                "static-analysis: running clang-tidy on ${TIDY_SOURCES_COUNT} files, sequential"
            COMMAND ${CMAKE_COMMAND} -DFILE=${_COMPDB}
                    -DSOURCES=${CMAKE_BINARY_DIR}/tidy-sources.txt
                    -P ${CMAKE_SOURCE_DIR}/cmake/check_compdb.cmake
            COMMAND ${CLANG_TIDY_EXECUTABLE} -p ${CMAKE_BINARY_DIR} ${TIDY_SOURCES}
            COMMAND ${CMAKE_COMMAND} -E echo
                "static-analysis: all ${TIDY_SOURCES_COUNT} files clean"
            WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
            COMMENT "Running clang-tidy static analysis, sequential"
        )

        add_custom_target(static-analysis-fix
            COMMAND ${CMAKE_COMMAND} -E cmake_echo_color --cyan
                "static-analysis-fix: applying clang-tidy fixes on ${TIDY_SOURCES_COUNT} files"
            COMMAND ${CMAKE_COMMAND} -DFILE=${_COMPDB}
                    -P ${CMAKE_SOURCE_DIR}/cmake/check_compdb.cmake
            COMMAND ${CLANG_TIDY_EXECUTABLE} -p ${CMAKE_BINARY_DIR} --fix --fix-errors
                    ${TIDY_SOURCES}
            WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
            COMMENT "Applying clang-tidy auto-fixes, sequential"
        )
    endif()

    if(NOT KYTHIRA_TIDY_CACHE STREQUAL "off")
        if(NOT Python3_EXECUTABLE)
            find_package(Python3 REQUIRED COMPONENTS Interpreter)
        endif()
        if(CMAKE_BUILD_PARALLEL_LEVEL)
            set(_tidy_cache_jobs ${CMAKE_BUILD_PARALLEL_LEVEL})
        elseif(DEFINED ENV{CMAKE_BUILD_PARALLEL_LEVEL})
            set(_tidy_cache_jobs $ENV{CMAKE_BUILD_PARALLEL_LEVEL})
        else()
            cmake_host_system_information(RESULT _tidy_cache_jobs QUERY NUMBER_OF_LOGICAL_CORES)
        endif()
        add_custom_target(static-analysis
            COMMAND ${CMAKE_COMMAND} -E cmake_echo_color --cyan
                "static-analysis: running clang-tidy on ${TIDY_SOURCES_COUNT} files, cache ${KYTHIRA_TIDY_CACHE}"
            COMMAND ${CMAKE_COMMAND} -DFILE=${_COMPDB}
                    -DSOURCES=${CMAKE_BINARY_DIR}/tidy-sources.txt
                    -P ${CMAKE_SOURCE_DIR}/cmake/check_compdb.cmake
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/scripts/tidy-cache.py run
                    -p ${CMAKE_BINARY_DIR}
                    --src ${CMAKE_SOURCE_DIR}
                    --mode ${KYTHIRA_TIDY_CACHE}
                    --clang-tidy ${CLANG_TIDY_EXECUTABLE}
                    --jobs ${_tidy_cache_jobs}
                    --costs ${CMAKE_SOURCE_DIR}/configs/tidy-file-costs.txt
                    --files-from ${CMAKE_BINARY_DIR}/tidy-sources.txt
            COMMAND ${CMAKE_COMMAND} -E echo
                "static-analysis: all ${TIDY_SOURCES_COUNT} files clean"
            WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
            COMMENT "Running clang-tidy static analysis through the result cache"
            VERBATIM
        )
    endif()
endif()

# ── Doxygen documentation target ─────────────────────────────────────────────
find_package(Doxygen QUIET)
if(DOXYGEN_FOUND)
    message(STATUS "Doxygen ${DOXYGEN_VERSION} found — 'docs' target available")
    add_custom_target(docs
        COMMAND ${DOXYGEN_EXECUTABLE} ${CMAKE_SOURCE_DIR}/Doxyfile
        WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
        COMMENT "Generating API documentation with Doxygen"
        VERBATIM
    )
else()
    message(STATUS "Doxygen not found — 'docs' target unavailable. "
                   "Install with: apt install doxygen")
    add_custom_target(docs
        COMMAND ${CMAKE_COMMAND} -E echo "ERROR: doxygen not found."
        COMMAND ${CMAKE_COMMAND} -E false
    )
endif()

kythira_attach_test_reports()

# Last: performance/benchmark tests keep the Release level, and configure
# fails if KYTHIRA_TEST_OPTIMIZATION reached a directory that ships.
kythira_finish_test_optimization()
