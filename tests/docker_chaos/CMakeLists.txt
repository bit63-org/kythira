# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

if(NOT Boost_FOUND OR NOT httplib_FOUND)
    message(STATUS "docker_chaos tests skipped: requires Boost and httplib")
    return()
endif()

# add_docker_chaos_scenario_test, kythira_detect_container_runtime() and the
# boost_json resolution (_boost_json_lib) live in
# cmake/kythira_test_helpers.cmake, so the service modules under services/
# build their container scenarios the same way.
include(kythira_test_helpers)

# tests/CMakeLists.txt applies KYTHIRA_TEST_TIMEOUT_SCALE with
# add_compile_definitions at its very end, after this directory is added, so
# it never reaches these targets. checkers/liveness.hpp scales its bound by
# it, so pass it here too.
if(KYTHIRA_TEST_TIMEOUT_SCALE GREATER 1)
    add_compile_definitions(KYTHIRA_TEST_TIMEOUT_SCALE=${KYTHIRA_TEST_TIMEOUT_SCALE})
endif()

find_package(Threads REQUIRED)

# Helper: build one unit-test executable and register in CTest.
function(add_docker_chaos_unit_test test_name source_file)
    add_executable(${test_name} "${source_file}")
    target_include_directories(${test_name} PRIVATE
        "${CMAKE_SOURCE_DIR}/tests/docker_chaos"
    )
    target_link_libraries(${test_name} PRIVATE
        Boost::unit_test_framework
        httplib::httplib
        ${_boost_json_lib}
    )
    target_compile_features(${test_name} PRIVATE cxx_std_23)
    add_test(NAME ${test_name} COMMAND ${test_name})
    set_tests_properties(${test_name} PROPERTIES LABELS "docker_chaos_unit")
endfunction()


# ── Harness unit tests (no Docker required) ───────────────────────────────────
# Tests command-string construction, HTTP response parsing, and ChaosNode/
# ChaosCluster lifecycle logic using injected mocks. Registered in CTest so
# they run as part of the standard `ctest` invocation.

add_docker_chaos_unit_test(docker_chaos_harness_unit_tests
    "${CMAKE_SOURCE_DIR}/tests/docker_chaos/harness_unit_test.cpp")
# chaos5_compose_matches_node_table reads docker/chaos-5-compose.yml.
target_compile_definitions(docker_chaos_harness_unit_tests PRIVATE
    KYTHIRA_SOURCE_DIR="${CMAKE_SOURCE_DIR}")

add_docker_chaos_unit_test(docker_chaos_fault_control_unit_tests
    "${CMAKE_SOURCE_DIR}/tests/docker_chaos/fault_control_unit_test.cpp")

# cmd/chaos_workload's core and the history format (cairn-chaos-testing task 4).
add_docker_chaos_unit_test(chaos_workload_unit_tests
    "${CMAKE_SOURCE_DIR}/tests/docker_chaos/chaos_workload_unit_test.cpp")
target_include_directories(chaos_workload_unit_tests PRIVATE
    "${CMAKE_SOURCE_DIR}/cmd/chaos_workload")

# Linearizability, Raft safety and liveness checkers (cairn-chaos-testing
# task 5), against hand-written histories including known-bad ones.
add_docker_chaos_unit_test(docker_chaos_checkers_unit_tests
    "${CMAKE_SOURCE_DIR}/tests/docker_chaos/checkers_unit_test.cpp")

# cmd/chaos_ctl's tools, schedule log and replay (cairn-chaos-testing task 7),
# over the CmdExecutor/HttpGet stubs. Reads docker/cairn/failpoints.allowlist.
add_docker_chaos_unit_test(chaos_ctl_unit_tests
    "${CMAKE_SOURCE_DIR}/tests/docker_chaos/chaos_ctl_unit_test.cpp")
target_include_directories(chaos_ctl_unit_tests PRIVATE
    "${CMAKE_SOURCE_DIR}/cmd/chaos_ctl")
target_compile_definitions(chaos_ctl_unit_tests PRIVATE
    KYTHIRA_SOURCE_DIR="${CMAKE_SOURCE_DIR}")

# ── Docker scenario tests (require Docker at runtime) ─────────────────────────
# Each scenario test is its own executable — Boost.Test embeds BOOST_TEST_MODULE
# in every TU so they cannot share a binary.

set(_scenario_tests
    docker_chaos_smoke_test
    docker_chaos_election_recovery_test
    docker_chaos_crash_recovery_test
    docker_chaos_network_degradation_test
    docker_chaos_az_partition_test
    docker_chaos_persistence_faults_test
    docker_chaos_safety_assertions_test
    docker_chaos_five_node_test
    docker_chaos_chaos_ctl_test
)

add_docker_chaos_scenario_test(docker_chaos_smoke_test
    "${CMAKE_SOURCE_DIR}/tests/docker_chaos/chaos_smoke_test.cpp")
add_docker_chaos_scenario_test(docker_chaos_election_recovery_test
    "${CMAKE_SOURCE_DIR}/tests/docker_chaos/election_recovery_test.cpp")
add_docker_chaos_scenario_test(docker_chaos_crash_recovery_test
    "${CMAKE_SOURCE_DIR}/tests/docker_chaos/crash_recovery_test.cpp")
add_docker_chaos_scenario_test(docker_chaos_network_degradation_test
    "${CMAKE_SOURCE_DIR}/tests/docker_chaos/network_degradation_test.cpp")
add_docker_chaos_scenario_test(docker_chaos_az_partition_test
    "${CMAKE_SOURCE_DIR}/tests/docker_chaos/az_partition_test.cpp")
add_docker_chaos_scenario_test(docker_chaos_persistence_faults_test
    "${CMAKE_SOURCE_DIR}/tests/docker_chaos/persistence_faults_test.cpp")
add_docker_chaos_scenario_test(docker_chaos_safety_assertions_test
    "${CMAKE_SOURCE_DIR}/tests/docker_chaos/safety_assertions_test.cpp")
add_docker_chaos_scenario_test(docker_chaos_five_node_test
    "${CMAKE_SOURCE_DIR}/tests/docker_chaos/five_node_test.cpp")
# Drives the chaos_ctl binary one process per call, as the cairn MCP adapter
# will (cairn-chaos-testing task 7).
add_docker_chaos_scenario_test(docker_chaos_chaos_ctl_test
    "${CMAKE_SOURCE_DIR}/tests/docker_chaos/chaos_ctl_scenario_test.cpp")

# ── Chaos findings (cairn-chaos-testing task 12) ─────────────────────────────
# `chaos_ctl report` writes one draft test per finding into findings/; each
# is built like a scenario test, from a glob so a reviewed draft needs no
# edit here. They replay a Cairn run's schedule in real time (half an hour
# or more each), so only the docker-chaos-findings target below runs them.

file(GLOB _chaos_finding_sources CONFIGURE_DEPENDS
    "${CMAKE_SOURCE_DIR}/tests/docker_chaos/findings/*_test.cpp")
set(_chaos_finding_tests "")
foreach(_src IN LISTS _chaos_finding_sources)
    get_filename_component(_finding "${_src}" NAME_WE)
    set(_target "chaos_finding_${_finding}")
    add_docker_chaos_scenario_test(${_target} "${_src}")
    target_include_directories(${_target} PRIVATE "${CMAKE_SOURCE_DIR}/cmd/chaos_ctl")
    target_compile_definitions(${_target} PRIVATE KYTHIRA_SOURCE_DIR="${CMAKE_SOURCE_DIR}")
    list(APPEND _chaos_finding_tests ${_target})
endforeach()

# ── Quorum healing Docker scenario tests (Req 19) ────────────────────────────

add_docker_chaos_scenario_test(quorum_healing_tests
    "${CMAKE_SOURCE_DIR}/tests/docker_chaos/quorum_healing_test.cpp")

# ── poco_peer_discovery Docker scenario test ──────────────────────────────────

add_docker_chaos_scenario_test(docker_poco_discovery_test
    "${CMAKE_SOURCE_DIR}/tests/docker_chaos/poco_discovery_test.cpp")

# ── DNS / DNS-SD Docker scenario tests ───────────────────────────────────────

add_docker_chaos_scenario_test(docker_dns_discovery_test
    "${CMAKE_SOURCE_DIR}/tests/docker_chaos/dns_discovery_test.cpp")

add_docker_chaos_scenario_test(docker_dns_sd_discovery_test
    "${CMAKE_SOURCE_DIR}/tests/docker_chaos/dns_sd_discovery_test.cpp")

# ── OTLP telemetry backend Docker scenario test (Requirement 7) ─────────────
# Real chaos_node + real otel/opentelemetry-collector-contrib; no custom
# image needed for the collector (pulled directly, mirroring
# docker/ca-provisioning-compose.yml's use of stock alpine).

add_docker_chaos_scenario_test(docker_otlp_collector_test
    "${CMAKE_SOURCE_DIR}/tests/docker_chaos/otlp_collector_test.cpp")

# fleet-cells Requirement 10.1: a cell's collector forwarding per-cell
# rollups to the regional collector (docker/otlp-cell-rollup-compose.yml).
# Stock collector images only; the test plays the servers itself.
add_docker_chaos_scenario_test(docker_otlp_cell_rollup_test
    "${CMAKE_SOURCE_DIR}/tests/docker_chaos/otlp_cell_rollup_test.cpp")

# ── Mutual-TLS chaos scenario ────────────────────────────────────────────────
# Real chaos_nodes on the TLS RPC transport, with certificates ca_service
# issues inside the stack (docker/mtls-chaos-compose.yml), plus impostors at a
# member's address that must never be replicated to.

add_docker_chaos_scenario_test(docker_mtls_chaos_test
    "${CMAKE_SOURCE_DIR}/tests/docker_chaos/mtls_chaos_test.cpp")

# ── Self-hosted metrics backend scenario tests (doc/TODO.md "Metrics
# Backends", Docker tier). Each pairs a real chaos_node (wired to the
# backend via its env var) with the real agent's stock upstream image —
# no custom Dockerfiles, same as the OTLP collector above.

add_docker_chaos_scenario_test(docker_prometheus_metrics_test
    "${CMAKE_SOURCE_DIR}/tests/docker_chaos/prometheus_metrics_scenario_test.cpp")

# The remote-write PUSH path, as distinct from the scrape PULL path above:
# a Collector running an unmodified cloud-vendor example config exports into
# a real Prometheus whose scrape_configs are empty, so a queryable series can
# only have arrived by remote write. See the test's header for what a green
# here does and does not mean.
add_docker_chaos_scenario_test(docker_prometheus_remote_write_test
    "${CMAKE_SOURCE_DIR}/tests/docker_chaos/prometheus_remote_write_scenario_test.cpp")

add_docker_chaos_scenario_test(docker_victoriametrics_metrics_test
    "${CMAKE_SOURCE_DIR}/tests/docker_chaos/victoriametrics_metrics_scenario_test.cpp")

add_docker_chaos_scenario_test(docker_telegraf_metrics_test
    "${CMAKE_SOURCE_DIR}/tests/docker_chaos/telegraf_metrics_scenario_test.cpp")

add_docker_chaos_scenario_test(docker_netdata_metrics_test
    "${CMAKE_SOURCE_DIR}/tests/docker_chaos/netdata_metrics_scenario_test.cpp")

# ── Cloud-vendor monitoring configs (doc/TODO.md "Metrics Backends",
# cloud-vendor entries, Docker tier). These entries are config-only — no
# bespoke kythira::metrics per vendor — so their Docker tier checks the
# shipped example configs (docker/cloud-monitoring/): a full LocalStack
# round-trip for CloudWatch (the one vendor with a self-hostable emulator
# of its ingestion API), Collector-`validate` schema checks for the rest.

add_docker_chaos_scenario_test(docker_cloudwatch_metrics_test
    "${CMAKE_SOURCE_DIR}/tests/docker_chaos/cloudwatch_metrics_scenario_test.cpp")

add_docker_chaos_scenario_test(docker_cloud_monitoring_config_test
    "${CMAKE_SOURCE_DIR}/tests/docker_chaos/cloud_monitoring_config_validation_test.cpp")

# ── Elastic shard capacity, end to end ───────────────────────────────────────
# .kiro/specs/elastic-shard-capacity/ task 16: three multi_raft_node hosts,
# one running the capacity controller over docker_quorum_manager, scale out
# by creating a fourth container through the container API.

add_docker_chaos_scenario_test(docker_elastic_capacity_test
    "${CMAKE_SOURCE_DIR}/tests/docker_chaos/elastic_capacity_docker_test.cpp")

# ── Container runtime detection ───────────────────────────────────────────────
# CONTAINER_RUNTIME / COMPOSE_COMMAND cache variables, _RUNTIME_EXE,
# _IMAGE_FORMAT_ARGS and _RT_ENV: see cmake/kythira_test_helpers.cmake.

kythira_detect_container_runtime()

# ── Image and scenario-runner custom targets ──────────────────────────────────

if(_RUNTIME_EXE)
    set(_CHAOS_COMPOSE_FILE              "${CMAKE_SOURCE_DIR}/docker/docker-compose.yml")
    set(_CHAOS5_COMPOSE_FILE             "${CMAKE_SOURCE_DIR}/docker/chaos-5-compose.yml")
    set(_CHAOS_DOCKERFILE                "${CMAKE_SOURCE_DIR}/docker/chaos_node/Dockerfile")
    set(_QUORUM_COMPOSE_FILE             "${CMAKE_SOURCE_DIR}/docker/docker-compose.quorum.yml")
    set(_QUORUM5_COMPOSE_FILE            "${CMAKE_SOURCE_DIR}/docker/docker-compose.quorum-5.yml")
    set(_POCO_DISCOVERY_COMPOSE_FILE     "${CMAKE_SOURCE_DIR}/docker/poco-discovery-compose.yml")
    set(_POCO_DISCOVERY_DOCKERFILE       "${CMAKE_SOURCE_DIR}/docker/poco_discovery_node/Dockerfile")
    set(_BIND9_DOCKERFILE                "${CMAKE_SOURCE_DIR}/docker/bind9/Dockerfile")
    set(_DNS_DISCOVERY_COMPOSE_FILE      "${CMAKE_SOURCE_DIR}/docker/dns-discovery-compose.yml")
    set(_DNS_DISCOVERY_DOCKERFILE        "${CMAKE_SOURCE_DIR}/docker/dns_discovery_node/Dockerfile")
    set(_DNS_SD_DISCOVERY_COMPOSE_FILE   "${CMAKE_SOURCE_DIR}/docker/dns-sd-discovery-compose.yml")
    set(_DNS_SD_DISCOVERY_DOCKERFILE     "${CMAKE_SOURCE_DIR}/docker/dns_sd_discovery_node/Dockerfile")
    set(_OTLP_COLLECTOR_COMPOSE_FILE     "${CMAKE_SOURCE_DIR}/docker/otlp-collector-compose.yml")
    set(_OTLP_CELL_ROLLUP_COMPOSE_FILE   "${CMAKE_SOURCE_DIR}/docker/otlp-cell-rollup-compose.yml")
    set(_PROMETHEUS_METRICS_COMPOSE_FILE "${CMAKE_SOURCE_DIR}/docker/prometheus-metrics-compose.yml")
    set(_PROMETHEUS_REMOTE_WRITE_COMPOSE_FILE "${CMAKE_SOURCE_DIR}/docker/prometheus-remote-write-compose.yml")
    set(_VICTORIAMETRICS_METRICS_COMPOSE_FILE "${CMAKE_SOURCE_DIR}/docker/victoriametrics-metrics-compose.yml")
    set(_TELEGRAF_METRICS_COMPOSE_FILE   "${CMAKE_SOURCE_DIR}/docker/telegraf-metrics-compose.yml")
    set(_NETDATA_METRICS_COMPOSE_FILE    "${CMAKE_SOURCE_DIR}/docker/netdata-metrics-compose.yml")
    set(_CLOUDWATCH_METRICS_COMPOSE_FILE "${CMAKE_SOURCE_DIR}/docker/cloudwatch-localstack-compose.yml")
    set(_CLOUD_MONITORING_CONFIG_DIR     "${CMAKE_SOURCE_DIR}/docker/cloud-monitoring")
    set(_MULTI_RAFT_NODE_DOCKERFILE      "${CMAKE_SOURCE_DIR}/docker/multi_raft_node/Dockerfile")
    set(_ELASTIC_CAPACITY_COMPOSE_FILE   "${CMAKE_SOURCE_DIR}/docker/elastic-capacity-compose.yml")
    set(_MTLS_CHAOS_COMPOSE_FILE         "${CMAKE_SOURCE_DIR}/docker/mtls-chaos-compose.yml")
    set(_MTLS_CHAOS_DOCKERFILE           "${CMAKE_SOURCE_DIR}/docker/mtls_chaos/Dockerfile")

    # docker-chaos-image: stage the host-built chaos_node binary, then
    # package it into a runtime-only image (.kiro/specs/chaos-node-host-build/).
    # Guarded exactly like cmd/chaos_node's own inclusion at the top level
    # (NOT ENABLE_COVERAGE AND KYTHIRA_FUTURE_BACKEND_AVAILABLE AND Boost_FOUND
    # AND httplib_FOUND)
    # — this guard predates cmd/chaos_node moving ahead of tests/ at the top
    # level, and keeps matching its inclusion rather than testing
    # `if(TARGET chaos_node)`. It must match the top-level
    # CMakeLists.txt guard exactly, including NOT ENABLE_COVERAGE, or a
    # coverage build (which skips add_subdirectory(cmd/chaos_node) entirely)
    # hits this branch with a future backend, Boost and httplib all found but
    # no chaos_node target actually defined, failing CMake generate on
    # `$<TARGET_FILE:chaos_node>` with "No target chaos_node".
    # A seeded-bug build (KYTHIRA_CHAOS_SEEDED_BUG) gets its own tag, so it
    # can never overwrite :dev, which every scenario and the cairn fence run.
    set(_CHAOS_IMAGE_TAG kythira-chaos-node:dev)
    if(KYTHIRA_CHAOS_SEEDED_BUG STREQUAL "vote_term")
        set(_CHAOS_IMAGE_TAG kythira-chaos-node:seeded-vote-term)
    endif()
    if(NOT ENABLE_COVERAGE AND KYTHIRA_FUTURE_BACKEND_AVAILABLE AND Boost_FOUND AND httplib_FOUND)
        add_custom_target(docker-chaos-image
            DEPENDS chaos_node chaos_workload chaos_s3_mock
            COMMAND ${CMAKE_COMMAND} -E make_directory
                    "${CMAKE_SOURCE_DIR}/docker/chaos_node/dist"
            COMMAND ${CMAKE_COMMAND} -E copy
                    "$<TARGET_FILE:chaos_node>"
                    "${CMAKE_SOURCE_DIR}/docker/chaos_node/dist/chaos_node"
            COMMAND ${CMAKE_COMMAND} -E copy
                    "$<TARGET_FILE:chaos_workload>"
                    "${CMAKE_SOURCE_DIR}/docker/chaos_node/dist/chaos_workload"
            # The S3 store of the -s3 layouts (cairn-chaos-testing task 14)
            # runs from this image too, with chaos_s3_mock as its entrypoint.
            COMMAND ${CMAKE_COMMAND} -E copy
                    "$<TARGET_FILE:chaos_s3_mock>"
                    "${CMAKE_SOURCE_DIR}/docker/chaos_node/dist/chaos_s3_mock"
            COMMAND ${_RUNTIME_EXE} build ${_IMAGE_FORMAT_ARGS}
                    --file "${_CHAOS_DOCKERFILE}"
                    --tag ${_CHAOS_IMAGE_TAG}
                    "${CMAKE_SOURCE_DIR}"
            COMMENT "Staging chaos_node binary and building ${_CHAOS_IMAGE_TAG} image"
            WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
        )
    else()
        add_custom_target(docker-chaos-image
            COMMAND ${CMAKE_COMMAND} -E echo
                    "'docker-chaos-image' requires chaos_node to be buildable (a future backend + Boost + httplib)"
            COMMAND ${CMAKE_COMMAND} -E false
        )
    endif()

    # docker-poco-discovery-image: stage the host-built poco_discovery_node
    # binary, then package it into a runtime-only image
    # (.kiro/specs/discovery-nodes-host-build/). Guarded exactly like
    # cmd/poco_discovery_node's own inclusion at the top level, for the same
    # `if(TARGET ...)`-isn't-usable-here reason docker-chaos-image's own
    # comment above documents (cmd/poco_discovery_node is also added after
    # tests/ at the top level).
    if(POCO_DNSSD_FOUND AND KYTHIRA_FUTURE_BACKEND_AVAILABLE AND Boost_FOUND AND httplib_FOUND)
        add_custom_target(docker-poco-discovery-image
            DEPENDS poco_discovery_node
            COMMAND ${CMAKE_COMMAND} -E make_directory
                    "${CMAKE_SOURCE_DIR}/docker/poco_discovery_node/dist"
            COMMAND ${CMAKE_COMMAND} -E copy
                    "$<TARGET_FILE:poco_discovery_node>"
                    "${CMAKE_SOURCE_DIR}/docker/poco_discovery_node/dist/poco_discovery_node"
            COMMAND ${_RUNTIME_EXE} build ${_IMAGE_FORMAT_ARGS}
                    --file "${_POCO_DISCOVERY_DOCKERFILE}"
                    --tag kythira-poco-discovery:dev
                    "${CMAKE_SOURCE_DIR}"
            COMMENT "Staging poco_discovery_node binary and building kythira-poco-discovery:dev image"
            WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
        )
    else()
        add_custom_target(docker-poco-discovery-image
            COMMAND ${CMAKE_COMMAND} -E echo
                    "'docker-poco-discovery-image' requires poco_discovery_node to be buildable (Poco DNSSD + a future backend + Boost + httplib)"
            COMMAND ${CMAKE_COMMAND} -E false
        )
    endif()

    # docker-multi-raft-node-image: stage the host-built multi_raft_node and
    # package it, as scripts/build-tier-e-image.sh does. Unlike chaos_node,
    # cmd/multi_raft_node is added BEFORE tests/ at the top level, so
    # `if(TARGET ...)` works here.
    if(TARGET multi_raft_node)
        add_custom_target(docker-multi-raft-node-image
            DEPENDS multi_raft_node
            COMMAND ${CMAKE_COMMAND} -E make_directory
                    "${CMAKE_SOURCE_DIR}/docker/multi_raft_node/dist"
            COMMAND ${CMAKE_COMMAND} -E copy
                    "$<TARGET_FILE:multi_raft_node>"
                    "${CMAKE_SOURCE_DIR}/docker/multi_raft_node/dist/multi_raft_node"
            COMMAND ${_RUNTIME_EXE} build ${_IMAGE_FORMAT_ARGS}
                    --file "${_MULTI_RAFT_NODE_DOCKERFILE}"
                    --tag kythira-multi-raft-node:dev
                    "${CMAKE_SOURCE_DIR}"
            COMMENT "Staging multi_raft_node binary and building kythira-multi-raft-node:dev image"
            WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
        )
    else()
        add_custom_target(docker-multi-raft-node-image
            COMMAND ${CMAKE_COMMAND} -E echo
                    "'docker-multi-raft-node-image' requires multi_raft_node to be buildable (future backend + Boost + httplib)"
            COMMAND ${CMAKE_COMMAND} -E false
        )
    endif()

    add_custom_target(docker-elastic-capacity-tests
        COMMAND ${CMAKE_COMMAND} -E env
                ${_RT_ENV}
                KYTHIRA_DOCKER_INTEGRATION_TESTS=1
                KYTHIRA_ELASTIC_CAPACITY_COMPOSE_FILE=${_ELASTIC_CAPACITY_COMPOSE_FILE}
                $<TARGET_FILE:docker_elastic_capacity_test>
                --log_level=message
        DEPENDS docker-multi-raft-node-image docker_elastic_capacity_test
        COMMENT "Running elastic shard capacity scale-out scenario test (runtime: ${CONTAINER_RUNTIME})"
        WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
    )

    # The chaos_ctl scenario needs the chaos_ctl binary, which exists under
    # the same guard as chaos_node (docker-chaos-image above): a coverage
    # build skips cmd/ entirely, and $<TARGET_FILE:chaos_ctl> would fail
    # generation there.
    set(_chaos_ctl_scenario_command "")
    set(_chaos_ctl_target "")
    if(NOT ENABLE_COVERAGE AND KYTHIRA_FUTURE_BACKEND_AVAILABLE AND Boost_FOUND AND httplib_FOUND)
        set(_chaos_ctl_target chaos_ctl)
        set(_chaos_ctl_scenario_command
            COMMAND ${CMAKE_COMMAND} -E env
                    ${_RT_ENV}
                    KYTHIRA_COMPOSE_FILE=${_CHAOS_COMPOSE_FILE}
                    KYTHIRA_CHAOS_CTL=$<TARGET_FILE:chaos_ctl>
                    $<TARGET_FILE:docker_chaos_chaos_ctl_test>
                    --log_level=message)
    endif()

    add_custom_target(docker-chaos-tests
        COMMAND ${CMAKE_COMMAND} -E env
                ${_RT_ENV}
                KYTHIRA_COMPOSE_FILE=${_CHAOS_COMPOSE_FILE}
                $<TARGET_FILE:docker_chaos_smoke_test>
                --log_level=message
        COMMAND ${CMAKE_COMMAND} -E env
                ${_RT_ENV}
                KYTHIRA_COMPOSE_FILE=${_CHAOS_COMPOSE_FILE}
                $<TARGET_FILE:docker_chaos_election_recovery_test>
                --log_level=message
        COMMAND ${CMAKE_COMMAND} -E env
                ${_RT_ENV}
                KYTHIRA_COMPOSE_FILE=${_CHAOS_COMPOSE_FILE}
                $<TARGET_FILE:docker_chaos_crash_recovery_test>
                --log_level=message
        COMMAND ${CMAKE_COMMAND} -E env
                ${_RT_ENV}
                KYTHIRA_COMPOSE_FILE=${_CHAOS_COMPOSE_FILE}
                $<TARGET_FILE:docker_chaos_network_degradation_test>
                --log_level=message
        COMMAND ${CMAKE_COMMAND} -E env
                ${_RT_ENV}
                KYTHIRA_COMPOSE_FILE=${_CHAOS_COMPOSE_FILE}
                $<TARGET_FILE:docker_chaos_az_partition_test>
                --log_level=message
        COMMAND ${CMAKE_COMMAND} -E env
                ${_RT_ENV}
                KYTHIRA_COMPOSE_FILE=${_CHAOS_COMPOSE_FILE}
                $<TARGET_FILE:docker_chaos_persistence_faults_test>
                --log_level=message
        COMMAND ${CMAKE_COMMAND} -E env
                ${_RT_ENV}
                KYTHIRA_COMPOSE_FILE=${_CHAOS_COMPOSE_FILE}
                $<TARGET_FILE:docker_chaos_safety_assertions_test>
                --log_level=message
        COMMAND ${CMAKE_COMMAND} -E env
                ${_RT_ENV}
                KYTHIRA_CHAOS5_COMPOSE_FILE=${_CHAOS5_COMPOSE_FILE}
                $<TARGET_FILE:docker_chaos_five_node_test>
                --log_level=message
        ${_chaos_ctl_scenario_command}
        DEPENDS docker-chaos-image ${_chaos_ctl_target} ${_scenario_tests}
        COMMENT "Running chaos scenario tests (runtime: ${CONTAINER_RUNTIME})"
        WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
    )

    # The cairn fence (.kiro/specs/cairn-chaos-testing/ task 8):
    # docker-cairn-tool-server-image stages chaos_ctl and builds the tool
    # server on top of kythira-chaos-node:dev; docker-cairn-fence-tests
    # brings up docker/cairn/cairn-compose.yml and checks it with
    # scripts/cairn/fence-check.sh. Same guard as the chaos_ctl scenario.
    if(_chaos_ctl_target)
        add_custom_target(docker-cairn-tool-server-image
            DEPENDS docker-chaos-image chaos_ctl
            COMMAND ${CMAKE_COMMAND} -E make_directory
                    "${CMAKE_SOURCE_DIR}/docker/cairn/tool_server/dist"
            COMMAND ${CMAKE_COMMAND} -E copy
                    "$<TARGET_FILE:chaos_ctl>"
                    "${CMAKE_SOURCE_DIR}/docker/cairn/tool_server/dist/chaos_ctl"
            COMMAND ${_RUNTIME_EXE} build ${_IMAGE_FORMAT_ARGS}
                    --file "${CMAKE_SOURCE_DIR}/docker/cairn/tool_server/Dockerfile"
                    --tag kythira-cairn-tool-server:dev
                    "${CMAKE_SOURCE_DIR}"
            COMMENT "Staging chaos_ctl and building kythira-cairn-tool-server:dev image"
            WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
        )
        add_custom_target(docker-cairn-fence-tests
            COMMAND ${CMAKE_COMMAND} -E env
                    ${_RT_ENV}
                    KYTHIRA_CHAOS_CTL=$<TARGET_FILE:chaos_ctl>
                    "${CMAKE_SOURCE_DIR}/scripts/cairn/fence-check.sh"
            DEPENDS docker-cairn-tool-server-image
            COMMENT "Checking the cairn fence (runtime: ${CONTAINER_RUNTIME})"
            WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
            USES_TERMINAL
        )

        # Every finding test, against the image docker-chaos-image builds:
        # kythira-chaos-node:dev, where each must pass once its bug is
        # fixed, or the seeded-bug tag in a KYTHIRA_CHAOS_SEEDED_BUG build,
        # where the M1 findings must fail (Requirement 6.3).
        if(_chaos_finding_tests)
            set(_chaos_finding_commands "")
            foreach(_t IN LISTS _chaos_finding_tests)
                list(APPEND _chaos_finding_commands
                    COMMAND ${CMAKE_COMMAND} -E env
                            ${_RT_ENV}
                            KYTHIRA_COMPOSE_FILE=${_CHAOS_COMPOSE_FILE}
                            KYTHIRA_CHAOS_NODE_IMAGE=${_CHAOS_IMAGE_TAG}
                            KYTHIRA_CHAOS_WORKLOAD=$<TARGET_FILE:chaos_workload>
                            $<TARGET_FILE:${_t}>
                            --log_level=message)
            endforeach()
            add_custom_target(docker-chaos-findings
                ${_chaos_finding_commands}
                DEPENDS docker-chaos-image chaos_workload ${_chaos_finding_tests}
                COMMENT "Replaying every chaos finding on ${_CHAOS_IMAGE_TAG} (runtime: ${CONTAINER_RUNTIME})"
                WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
                USES_TERMINAL
            )
        endif()
    endif()

    add_custom_target(quorum-healing-tests
        COMMAND ${CMAKE_COMMAND} -E env
                ${_RT_ENV}
                KYTHIRA_DOCKER_INTEGRATION_TESTS=1
                KYTHIRA_QUORUM_COMPOSE_FILE=${_QUORUM_COMPOSE_FILE}
                KYTHIRA_QUORUM5_COMPOSE_FILE=${_QUORUM5_COMPOSE_FILE}
                $<TARGET_FILE:quorum_healing_tests>
                --log_level=message
        DEPENDS docker-chaos-image quorum_healing_tests
        COMMENT "Running quorum healing scenario tests (runtime: ${CONTAINER_RUNTIME})"
        WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
    )

    add_custom_target(docker-poco-discovery-tests
        COMMAND ${CMAKE_COMMAND} -E env
                ${_RT_ENV}
                KYTHIRA_POCO_DISCOVERY_COMPOSE_FILE=${_POCO_DISCOVERY_COMPOSE_FILE}
                $<TARGET_FILE:docker_poco_discovery_test>
                --log_level=message
        DEPENDS docker-poco-discovery-image docker_poco_discovery_test
        COMMENT "Running poco_peer_discovery scenario tests (runtime: ${CONTAINER_RUNTIME})"
        WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
    )

    add_custom_target(docker-bind9-image
        COMMAND ${_RUNTIME_EXE} build ${_IMAGE_FORMAT_ARGS}
                --file "${_BIND9_DOCKERFILE}"
                --tag kythira-bind9:dev
                "${CMAKE_SOURCE_DIR}/docker/bind9"
        COMMENT "Building kythira-bind9:dev image"
        WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
    )

    # docker-dns-discovery-image / docker-dns-sd-discovery-image: stage each
    # host-built binary, then package into a runtime-only image
    # (.kiro/specs/discovery-nodes-host-build/) — same shape and rationale as
    # docker-poco-discovery-image above, guarded on cmd/dns_discovery_node's
    # and cmd/dns_sd_discovery_node's own condition.
    if(LIBLDNS_FOUND AND KYTHIRA_FUTURE_BACKEND_AVAILABLE AND httplib_FOUND)
        add_custom_target(docker-dns-discovery-image
            DEPENDS dns_discovery_node
            COMMAND ${CMAKE_COMMAND} -E make_directory
                    "${CMAKE_SOURCE_DIR}/docker/dns_discovery_node/dist"
            COMMAND ${CMAKE_COMMAND} -E copy
                    "$<TARGET_FILE:dns_discovery_node>"
                    "${CMAKE_SOURCE_DIR}/docker/dns_discovery_node/dist/dns_discovery_node"
            COMMAND ${_RUNTIME_EXE} build ${_IMAGE_FORMAT_ARGS}
                    --file "${_DNS_DISCOVERY_DOCKERFILE}"
                    --tag kythira-dns-discovery:dev
                    "${CMAKE_SOURCE_DIR}"
            COMMENT "Staging dns_discovery_node binary and building kythira-dns-discovery:dev image"
            WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
        )
        add_custom_target(docker-dns-sd-discovery-image
            DEPENDS dns_sd_discovery_node
            COMMAND ${CMAKE_COMMAND} -E make_directory
                    "${CMAKE_SOURCE_DIR}/docker/dns_sd_discovery_node/dist"
            COMMAND ${CMAKE_COMMAND} -E copy
                    "$<TARGET_FILE:dns_sd_discovery_node>"
                    "${CMAKE_SOURCE_DIR}/docker/dns_sd_discovery_node/dist/dns_sd_discovery_node"
            COMMAND ${_RUNTIME_EXE} build ${_IMAGE_FORMAT_ARGS}
                    --file "${_DNS_SD_DISCOVERY_DOCKERFILE}"
                    --tag kythira-dns-sd-discovery:dev
                    "${CMAKE_SOURCE_DIR}"
            COMMENT "Staging dns_sd_discovery_node binary and building kythira-dns-sd-discovery:dev image"
            WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
        )
    else()
        foreach(_t docker-dns-discovery-image docker-dns-sd-discovery-image)
            add_custom_target(${_t}
                COMMAND ${CMAKE_COMMAND} -E echo
                        "'${_t}' requires the relevant node to be buildable (libldns + a future backend + httplib)"
                COMMAND ${CMAKE_COMMAND} -E false
            )
        endforeach()
    endif()

    add_custom_target(docker-dns-discovery-tests
        COMMAND ${CMAKE_COMMAND} -E env
                ${_RT_ENV}
                KYTHIRA_DNS_DISCOVERY_COMPOSE_FILE=${_DNS_DISCOVERY_COMPOSE_FILE}
                $<TARGET_FILE:docker_dns_discovery_test>
                --log_level=message
        DEPENDS docker-bind9-image docker-dns-discovery-image docker_dns_discovery_test
        COMMENT "Running DNS (RFC 2136) discovery scenario tests (runtime: ${CONTAINER_RUNTIME})"
        WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
    )

    add_custom_target(docker-dns-sd-discovery-tests
        COMMAND ${CMAKE_COMMAND} -E env
                ${_RT_ENV}
                KYTHIRA_DNS_SD_DISCOVERY_COMPOSE_FILE=${_DNS_SD_DISCOVERY_COMPOSE_FILE}
                $<TARGET_FILE:docker_dns_sd_discovery_test>
                --log_level=message
        DEPENDS docker-bind9-image docker-dns-sd-discovery-image docker_dns_sd_discovery_test
        COMMENT "Running DNS-SD discovery scenario tests (runtime: ${CONTAINER_RUNTIME})"
        WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
    )

    # otel-collector's image is pulled directly (no custom Dockerfile, per
    # Requirement 7.2) — this target only needs the existing chaos-node image.
    # kythira-chaos-node:dev plus ca_service, which the stack runs as its
    # one-shot CA. chaos_node has its RPC_TLS_* path only when linked with
    # certificate_authority under KYTHIRA_HTTP_TLS
    # (cmd/chaos_node/CMakeLists.txt); ca_service needs the former too. It
    # reuses docker-chaos-image's own condition rather than
    # if(TARGET chaos_node).
    if(NOT ENABLE_COVERAGE AND KYTHIRA_FUTURE_BACKEND_AVAILABLE AND Boost_FOUND AND httplib_FOUND
       AND TARGET ca_service AND TARGET certificate_authority AND KYTHIRA_HTTP_TLS)
        add_custom_target(docker-mtls-chaos-image
            DEPENDS docker-chaos-image ca_service
            COMMAND ${CMAKE_COMMAND} -E make_directory
                    "${CMAKE_SOURCE_DIR}/docker/mtls_chaos/dist"
            COMMAND ${CMAKE_COMMAND} -E copy
                    "$<TARGET_FILE:ca_service>"
                    "${CMAKE_SOURCE_DIR}/docker/mtls_chaos/dist/ca_service"
            COMMAND ${_RUNTIME_EXE} build ${_IMAGE_FORMAT_ARGS}
                    --file "${_MTLS_CHAOS_DOCKERFILE}"
                    --tag kythira-mtls-chaos-node:dev
                    "${CMAKE_SOURCE_DIR}"
            COMMENT "Staging ca_service and building kythira-mtls-chaos-node:dev image"
            WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
        )
        add_custom_target(docker-mtls-chaos-tests
            COMMAND ${CMAKE_COMMAND} -E env
                    ${_RT_ENV}
                    KYTHIRA_MTLS_COMPOSE_FILE=${_MTLS_CHAOS_COMPOSE_FILE}
                    $<TARGET_FILE:docker_mtls_chaos_test>
                    --log_level=message
            DEPENDS docker-mtls-chaos-image docker_mtls_chaos_test
            COMMENT "Running mutual-TLS chaos scenario tests (runtime: ${CONTAINER_RUNTIME})"
            WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
        )
    else()
        foreach(_t docker-mtls-chaos-image docker-mtls-chaos-tests)
            add_custom_target(${_t}
                COMMAND ${CMAKE_COMMAND} -E echo
                        "'${_t}' requires chaos_node, ca_service, certificate_authority (OpenSSL) and CONFIG_HTTP_TRANSPORT_TLS"
                COMMAND ${CMAKE_COMMAND} -E false
            )
        endforeach()
    endif()

    add_custom_target(docker-otlp-collector-tests
        COMMAND ${CMAKE_COMMAND} -E env
                ${_RT_ENV}
                KYTHIRA_OTLP_COLLECTOR_COMPOSE_FILE=${_OTLP_COLLECTOR_COMPOSE_FILE}
                $<TARGET_FILE:docker_otlp_collector_test>
                --log_level=message
        DEPENDS docker-chaos-image docker_otlp_collector_test
        COMMENT "Running OTLP telemetry backend Collector scenario test (runtime: ${CONTAINER_RUNTIME})"
        WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
    )

    # Collectors only (no chaos_node image): the test POSTs OTLP itself.
    add_custom_target(docker-otlp-cell-rollup-tests
        COMMAND ${CMAKE_COMMAND} -E env
                ${_RT_ENV}
                KYTHIRA_OTLP_CELL_ROLLUP_COMPOSE_FILE=${_OTLP_CELL_ROLLUP_COMPOSE_FILE}
                $<TARGET_FILE:docker_otlp_cell_rollup_test>
                --log_level=message
        DEPENDS docker_otlp_cell_rollup_test
        COMMENT "Running the per-cell telemetry rollup scenario test (runtime: ${CONTAINER_RUNTIME})"
        WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
    )

    # Agent images are pulled directly (no custom Dockerfiles) — these
    # targets only need the existing chaos-node image, same as OTLP above.
    add_custom_target(docker-prometheus-metrics-tests
        COMMAND ${CMAKE_COMMAND} -E env
                ${_RT_ENV}
                KYTHIRA_PROMETHEUS_METRICS_COMPOSE_FILE=${_PROMETHEUS_METRICS_COMPOSE_FILE}
                $<TARGET_FILE:docker_prometheus_metrics_test>
                --log_level=message
        DEPENDS docker-chaos-image docker_prometheus_metrics_test
        COMMENT "Running Prometheus metrics backend scenario test (runtime: ${CONTAINER_RUNTIME})"
        WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
    )

    add_custom_target(docker-prometheus-remote-write-tests
        COMMAND ${CMAKE_COMMAND} -E env
                ${_RT_ENV}
                KYTHIRA_PROMETHEUS_REMOTE_WRITE_COMPOSE_FILE=${_PROMETHEUS_REMOTE_WRITE_COMPOSE_FILE}
                $<TARGET_FILE:docker_prometheus_remote_write_test>
                --log_level=message
        DEPENDS docker-chaos-image docker_prometheus_remote_write_test
        COMMENT "Running Prometheus remote-write scenario test (runtime: ${CONTAINER_RUNTIME})"
        WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
    )

    add_custom_target(docker-victoriametrics-metrics-tests
        COMMAND ${CMAKE_COMMAND} -E env
                ${_RT_ENV}
                KYTHIRA_VICTORIAMETRICS_METRICS_COMPOSE_FILE=${_VICTORIAMETRICS_METRICS_COMPOSE_FILE}
                $<TARGET_FILE:docker_victoriametrics_metrics_test>
                --log_level=message
        DEPENDS docker-chaos-image docker_victoriametrics_metrics_test
        COMMENT "Running VictoriaMetrics metrics backend scenario test (runtime: ${CONTAINER_RUNTIME})"
        WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
    )

    add_custom_target(docker-telegraf-metrics-tests
        COMMAND ${CMAKE_COMMAND} -E env
                ${_RT_ENV}
                KYTHIRA_TELEGRAF_METRICS_COMPOSE_FILE=${_TELEGRAF_METRICS_COMPOSE_FILE}
                $<TARGET_FILE:docker_telegraf_metrics_test>
                --log_level=message
        DEPENDS docker-chaos-image docker_telegraf_metrics_test
        COMMENT "Running Telegraf metrics backend scenario test (runtime: ${CONTAINER_RUNTIME})"
        WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
    )

    add_custom_target(docker-netdata-metrics-tests
        COMMAND ${CMAKE_COMMAND} -E env
                ${_RT_ENV}
                KYTHIRA_NETDATA_METRICS_COMPOSE_FILE=${_NETDATA_METRICS_COMPOSE_FILE}
                $<TARGET_FILE:docker_netdata_metrics_test>
                --log_level=message
        DEPENDS docker-chaos-image docker_netdata_metrics_test
        COMMENT "Running NetData metrics backend scenario test (runtime: ${CONTAINER_RUNTIME})"
        WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
    )

    add_custom_target(docker-cloudwatch-metrics-tests
        COMMAND ${CMAKE_COMMAND} -E env
                ${_RT_ENV}
                KYTHIRA_CLOUDWATCH_METRICS_COMPOSE_FILE=${_CLOUDWATCH_METRICS_COMPOSE_FILE}
                $<TARGET_FILE:docker_cloudwatch_metrics_test>
                --log_level=message
        DEPENDS docker-chaos-image docker_cloudwatch_metrics_test
        COMMENT "Running CloudWatch (LocalStack) monitoring config scenario test (runtime: ${CONTAINER_RUNTIME})"
        WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
    )

    # No chaos-node image needed: this target only shells the Collector
    # image's `validate` against the example configs (plus the OCI
    # .properties key check, which is pure file inspection).
    add_custom_target(docker-cloud-monitoring-config-tests
        COMMAND ${CMAKE_COMMAND} -E env
                ${_RT_ENV}
                KYTHIRA_CLOUD_MONITORING_CONFIG_DIR=${_CLOUD_MONITORING_CONFIG_DIR}
                $<TARGET_FILE:docker_cloud_monitoring_config_test>
                --log_level=message
        DEPENDS docker_cloud_monitoring_config_test
        COMMENT "Validating cloud-vendor monitoring example configs (runtime: ${CONTAINER_RUNTIME})"
        WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
    )

    message(STATUS
        "Container runtime: ${_RUNTIME_EXE} — "
        "docker-chaos-image, docker-chaos-tests, "
        "docker-poco-discovery-image, docker-poco-discovery-tests, "
        "docker-bind9-image, "
        "docker-dns-discovery-image, docker-dns-discovery-tests, "
        "docker-dns-sd-discovery-image, docker-dns-sd-discovery-tests, "
        "docker-otlp-collector-tests, docker-otlp-cell-rollup-tests, "
        "docker-mtls-chaos-image, docker-mtls-chaos-tests, "
        "docker-prometheus-metrics-tests, docker-prometheus-remote-write-tests, "
        "docker-victoriametrics-metrics-tests, "
        "docker-telegraf-metrics-tests, docker-netdata-metrics-tests, "
        "docker-cloudwatch-metrics-tests, docker-cloud-monitoring-config-tests, "
        "docker-multi-raft-node-image, docker-elastic-capacity-tests targets available")
else()
    foreach(_t
        docker-chaos-image docker-chaos-tests
        quorum-healing-tests
        docker-poco-discovery-image docker-poco-discovery-tests
        docker-bind9-image
        docker-dns-discovery-image docker-dns-discovery-tests
        docker-dns-sd-discovery-image docker-dns-sd-discovery-tests
        docker-otlp-collector-tests docker-otlp-cell-rollup-tests
        docker-mtls-chaos-image docker-mtls-chaos-tests
        docker-prometheus-metrics-tests docker-prometheus-remote-write-tests
        docker-victoriametrics-metrics-tests
        docker-telegraf-metrics-tests docker-netdata-metrics-tests
        docker-cloudwatch-metrics-tests docker-cloud-monitoring-config-tests
        docker-multi-raft-node-image docker-elastic-capacity-tests)
        add_custom_target(${_t}
            COMMAND ${CMAKE_COMMAND} -E echo
                    "'${_t}' requires docker or podman on PATH"
            COMMAND ${CMAKE_COMMAND} -E false
        )
    endforeach()
    message(STATUS "No container runtime found — all docker-* targets disabled")
endif()

# Two suites model a numeric cluster and cannot pass against binaries built
# with KYTHIRA_NODE_ID_KIND=text (the Kconfig default since
# .kiro/specs/cloud-composite-node-ids/ task 10.3):
#   * quorum-healing-tests: chaos_node's in-container docker_quorum_manager
#     becomes docker_quorum_manager<std::string>, which names replacements by
#     a random suffix where the harness waits for kythira-<cluster>-<n>, and
#     the compose file's QUORUM_CLUSTER makes the text-mode default peer
#     address "{native}:<port>", which for a decimal id is not a host name.
#   * docker-elastic-capacity-tests: the test reads the admitted node from
#     /capacity/status as a JSON number; a text build writes a string.
# Rather than fail in ways that look like Raft bugs, both refuse to run in a
# text build. The container-test workflows pin -DKYTHIRA_NODE_ID_KIND=numeric
# for them, so this fires only when someone builds the two suites against
# text binaries; run them from a numeric build instead
# (-DKYTHIRA_NODE_ID_KIND=numeric, configs/ci_numeric_node_id_defconfig, or
# CONFIG_KYTHIRA_NODE_ID_NUMERIC=y). KYTHIRA_HOST_NODE_ID_KIND is the kind the
# root CMakeLists.txt resolved, whichever way it was chosen.
if(KYTHIRA_HOST_NODE_ID_KIND STREQUAL "text")
    add_custom_target(docker-numeric-node-id-guard
        COMMAND ${CMAKE_COMMAND} -E echo
                "quorum-healing-tests and docker-elastic-capacity-tests model a numeric cluster,"
                "but this build has KYTHIRA_NODE_ID_KIND=text. Configure with"
                "-DKYTHIRA_NODE_ID_KIND=numeric, or with CONFIG_KYTHIRA_NODE_ID_NUMERIC=y"
                "e.g. from configs/ci_numeric_node_id_defconfig."
        COMMAND ${CMAKE_COMMAND} -E false
        VERBATIM
    )
    foreach(_t quorum-healing-tests docker-elastic-capacity-tests)
        if(TARGET ${_t})
            add_dependencies(${_t} docker-numeric-node-id-guard)
        endif()
    endforeach()
endif()

# Boost.Test case reports for CI; see cmake/TestReports.cmake.
kythira_attach_test_reports()
