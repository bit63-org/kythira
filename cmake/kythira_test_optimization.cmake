# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# Optimisation level for test targets (.kiro/specs/test-optimization-level/,
# Requirements 2, 3.1 and 4.2-4.3).
#
# KYTHIRA_TEST_OPTIMIZATION=default|O2|O1. `default` changes nothing: every
# compile command is byte-identical to a tree without this file. O2 or O1, in
# a Release build, replaces the -O token of CMAKE_CXX_FLAGS_RELEASE and
# CMAKE_C_FLAGS_RELEASE in the test directories only, so test targets
# compile at that level while keeping -DNDEBUG. NDEBUG must not change: Folly
# and Proxygen change class layout with it (see the comment above
# CMAKE_MAP_IMPORTED_CONFIG_RELWITHDEBINFO in the top-level CMakeLists.txt).
#
# -O0 is not offered. The Coverage leg already builds the suite unoptimised,
# and -O0 drops the __OPTIMIZE__ macro some dependency headers branch on, so
# the tests would compile different header code from what ships.
#
# Why a directory-scoped variable and not a per-target option: CMake reads
# CMAKE_<LANG>_FLAGS_<CONFIG> per directory, at generate time, from the value
# the directory ended with, and a subdirectory starts from its parent's value.
# Setting it in tests/ and services/<svc>/tests/ therefore reaches every
# target defined there and in their subdirectories, and nothing in the
# parent or sibling directories. Replacing the token (rather than appending
# -O1) keeps one -O on the command line, which is what a reader and the
# compiler-cache key both see.
#
# Three pieces:
#   kythira_apply_test_optimization()  each test directory calls it first.
#   kythira_keep_release_opt(<target>) puts one test target back on the
#                                      Release level (Requirement 4.2).
#   kythira_finish_test_optimization() the top-level CMakeLists.txt calls it
#                                      last: keeps performance/benchmark
#                                      tests on Release flags and fails
#                                      configure if the level leaked out of,
#                                      or failed to reach, a test directory.

# Included once, from the top-level CMakeLists.txt before any
# add_subdirectory(), so the variables below reach every directory with the
# top-level Release flags (kythira_test_helpers.cmake includes it again,
# which the guard makes a no-op).
include_guard(GLOBAL)

set(KYTHIRA_TEST_OPTIMIZATION "default" CACHE STRING
    "Optimisation for test targets in Release builds: default (the Release flags), O2 or O1")
set_property(CACHE KYTHIRA_TEST_OPTIMIZATION PROPERTY STRINGS default O2 O1)
if(NOT KYTHIRA_TEST_OPTIMIZATION MATCHES "^(default|O2|O1)$")
    message(FATAL_ERROR
        "KYTHIRA_TEST_OPTIMIZATION=${KYTHIRA_TEST_OPTIMIZATION}: expected default, O2 or O1")
endif()

# True when this configure lowers the test level at all.
if(CMAKE_BUILD_TYPE STREQUAL "Release" AND NOT KYTHIRA_TEST_OPTIMIZATION STREQUAL "default")
    set(_KYTHIRA_TEST_OPT_ACTIVE TRUE)
else()
    set(_KYTHIRA_TEST_OPT_ACTIVE FALSE)
endif()

# A test directory is tests/ or services/<svc>/tests/, and anything below
# either. Sets <out> to TRUE or FALSE.
function(_kythira_is_test_directory dir out)
    file(RELATIVE_PATH _rel "${CMAKE_SOURCE_DIR}" "${dir}")
    if(_rel MATCHES "^tests(/|$)" OR _rel MATCHES "^services/[^/]+/tests(/|$)")
        set(${out} TRUE PARENT_SCOPE)
    else()
        set(${out} FALSE PARENT_SCOPE)
    endif()
endfunction()

# Call at the top of a test directory's CMakeLists.txt, before any target or
# add_subdirectory(). A macro, so the flags change in the caller's scope.
macro(kythira_apply_test_optimization)
    _kythira_is_test_directory("${CMAKE_CURRENT_SOURCE_DIR}" _kythira_test_dir)
    if(NOT _kythira_test_dir)
        message(FATAL_ERROR
            "kythira_apply_test_optimization() called from ${CMAKE_CURRENT_SOURCE_DIR}, "
            "which is not under tests/ or services/<svc>/tests/; only test targets "
            "may change optimisation level (.kiro/specs/test-optimization-level/ "
            "Requirement 2.4)")
    endif()
    unset(_kythira_test_dir)
    if(_KYTHIRA_TEST_OPT_ACTIVE)
        foreach(_kythira_lang CXX C)
            if(CMAKE_${_kythira_lang}_FLAGS_RELEASE MATCHES "(^| )-O[0-9sz]( |$)")
                string(REGEX REPLACE "(^| )-O[0-9sz]( |$)" "\\1-${KYTHIRA_TEST_OPTIMIZATION}\\2"
                       CMAKE_${_kythira_lang}_FLAGS_RELEASE
                       "${CMAKE_${_kythira_lang}_FLAGS_RELEASE}")
            else()
                string(APPEND CMAKE_${_kythira_lang}_FLAGS_RELEASE " -${KYTHIRA_TEST_OPTIMIZATION}")
            endif()
        endforeach()
        unset(_kythira_lang)
        set_property(DIRECTORY PROPERTY KYTHIRA_TEST_OPTIMIZATION_APPLIED ON)
    endif()
endmacro()

# Puts one test target back on the Release optimisation level. Records the
# choice as the target property KYTHIRA_TEST_KEEP_RELEASE_OPT either way; the
# flags change only while a lower level is active, so `default` stays
# byte-identical.
#
# The target also stops using tests/'s shared PCH, because a precompiled
# header built at one -O level is invalid at another under GCC: g++-13 warns
# "created and used with differing settings of '-munroll-only-small-loops'"
# and parses the headers instead. PRECOMPILE_HEADERS_REUSE_FROM cannot be
# unset once set (CMake 3.28 keeps an empty value and rejects it), so
# DISABLE_PRECOMPILE_HEADERS turns the PCH off for the target; its sources
# then compile with only the headers they include themselves.
function(kythira_keep_release_opt target)
    set_property(TARGET ${target} PROPERTY KYTHIRA_TEST_KEEP_RELEASE_OPT ON)
    if(NOT _KYTHIRA_TEST_OPT_ACTIVE)
        return()
    endif()
    string(REGEX MATCH "-O[0-9sz]" _release_opt "${_KYTHIRA_RELEASE_CXX_FLAGS}")
    if(NOT _release_opt)
        set(_release_opt "-O3")
    endif()
    target_compile_options(${target} PRIVATE $<$<CONFIG:Release>:${_release_opt}>)
    set_property(TARGET ${target} PROPERTY DISABLE_PRECOMPILE_HEADERS ON)
endfunction()

# The Release flags of the top-level directory, which every non-test
# directory must still have when configure ends.
set(_KYTHIRA_RELEASE_CXX_FLAGS "${CMAKE_CXX_FLAGS_RELEASE}")
set(_KYTHIRA_RELEASE_C_FLAGS "${CMAKE_C_FLAGS_RELEASE}")

function(_kythira_collect_directories dir out)
    set(_all "${dir}")
    get_property(_subs DIRECTORY "${dir}" PROPERTY SUBDIRECTORIES)
    foreach(_sub IN LISTS _subs)
        _kythira_collect_directories("${_sub}" _below)
        list(APPEND _all ${_below})
    endforeach()
    set(${out} "${_all}" PARENT_SCOPE)
endfunction()

# Call once, at the end of the top-level CMakeLists.txt.
function(kythira_finish_test_optimization)
    _kythira_collect_directories("${CMAKE_SOURCE_DIR}" _dirs)
    set(_kept "")
    foreach(_dir IN LISTS _dirs)
        _kythira_is_test_directory("${_dir}" _is_test)
        get_property(_applied DIRECTORY "${_dir}" PROPERTY KYTHIRA_TEST_OPTIMIZATION_APPLIED)
        get_directory_property(_cxx DIRECTORY "${_dir}" DEFINITION CMAKE_CXX_FLAGS_RELEASE)
        get_directory_property(_c DIRECTORY "${_dir}" DEFINITION CMAKE_C_FLAGS_RELEASE)
        file(RELATIVE_PATH _rel "${CMAKE_SOURCE_DIR}" "${_dir}")

        # Requirement 2.4: nothing that ships changes. Only the test level is
        # looked for, not any difference, so a directory with a legitimate
        # flag change of its own (none today) does not fail every configure.
        if(NOT _is_test)
            set(_leaked FALSE)
            if(_applied)
                set(_leaked TRUE)
            elseif(_KYTHIRA_TEST_OPT_ACTIVE)
                foreach(_pair IN ITEMS "_cxx;_KYTHIRA_RELEASE_CXX_FLAGS" "_c;_KYTHIRA_RELEASE_C_FLAGS")
                    list(GET _pair 0 _here)
                    list(GET _pair 1 _top)
                    if("${${_here}}" MATCHES "(^| )-${KYTHIRA_TEST_OPTIMIZATION}( |$)"
                       AND NOT "${${_top}}" MATCHES "(^| )-${KYTHIRA_TEST_OPTIMIZATION}( |$)")
                        set(_leaked TRUE)
                    endif()
                endforeach()
            endif()
            if(_leaked)
                message(FATAL_ERROR
                    "${_rel}/ is not a test directory but its Release flags are "
                    "'${_cxx}' instead of '${_KYTHIRA_RELEASE_CXX_FLAGS}': the test "
                    "optimisation level leaked out of the test directories "
                    "(.kiro/specs/test-optimization-level/ Requirement 2.4)")
            endif()
            continue()
        endif()

        if(NOT _KYTHIRA_TEST_OPT_ACTIVE)
            continue()
        endif()

        # Requirement 2.2: every test directory that defines targets runs at
        # the chosen level, whether it called the macro or inherited it.
        get_property(_targets DIRECTORY "${_dir}" PROPERTY BUILDSYSTEM_TARGETS)
        if(_targets AND NOT _cxx MATCHES "(^| )-${KYTHIRA_TEST_OPTIMIZATION}( |$)")
            message(FATAL_ERROR
                "${_rel}/ defines test targets but compiles them with '${_cxx}': "
                "call kythira_apply_test_optimization() at the top of its "
                "CMakeLists.txt (or of the test directory above it)")
        endif()

        # Requirement 4.3: performance and benchmark tests are compared with
        # release builds, so they keep the Release level. A test is matched
        # to the executable of the same name, the convention every
        # add_test(NAME x COMMAND x) here follows.
        get_property(_tests DIRECTORY "${_dir}" PROPERTY TESTS)
        foreach(_test IN LISTS _tests)
            get_test_property(${_test} LABELS DIRECTORY "${_dir}" _labels)
            if(NOT _labels OR NOT TARGET ${_test})
                continue()
            endif()
            if("performance" IN_LIST _labels OR "benchmark" IN_LIST _labels)
                kythira_keep_release_opt(${_test})
            endif()
        endforeach()
    endforeach()

    if(_KYTHIRA_TEST_OPT_ACTIVE)
        foreach(_dir IN LISTS _dirs)
            get_property(_targets DIRECTORY "${_dir}" PROPERTY BUILDSYSTEM_TARGETS)
            foreach(_t IN LISTS _targets)
                get_target_property(_keep ${_t} KYTHIRA_TEST_KEEP_RELEASE_OPT)
                if(_keep)
                    list(APPEND _kept ${_t})
                endif()
            endforeach()
        endforeach()
        list(LENGTH _kept _n)
        list(JOIN _kept ", " _kept_text)
        if(_n EQUAL 0)
            set(_kept_text "none")
        endif()
        message(STATUS "Test targets compile at -${KYTHIRA_TEST_OPTIMIZATION} "
                       "(KYTHIRA_TEST_OPTIMIZATION); ${_n} kept the Release level: ${_kept_text}")
    endif()
endfunction()
