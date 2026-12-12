# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# The S3 migration path in containers
# (.kiro/specs/s3-compatible-storage/ task 20): s3_gateway_node containers
# from compose.yml walking from three co-located nodes to the four-way
# split and back, with one node of every layer killed on the way, driven by
# s3_path_scenario_test. Like every container scenario it is not registered
# in CTest: it needs Docker or rootless Podman at run time and is run
# through its custom target, docker-s3-node-tests. The node image needs the
# daemon built with RocksDB (the index on Raft); its Dockerfile refuses one
# without.

if(NOT Boost_FOUND OR NOT httplib_FOUND)
    message(STATUS "S3 container scenario skipped: requires Boost and httplib")
    return()
endif()

include(kythira_test_helpers)
kythira_detect_container_runtime()

find_package(Threads REQUIRED)

add_docker_chaos_scenario_test(s3_path_scenario_test
    "${CMAKE_CURRENT_SOURCE_DIR}/s3_path_scenario_test.cpp")
set_target_properties(s3_path_scenario_test PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests/docker_chaos")

set(_S3_DOCKER_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../docker")
set(_S3_NODE_DIST "${_S3_DOCKER_DIR}/s3_node/dist")
set(_S3_COMPOSE_FILE "${CMAKE_CURRENT_SOURCE_DIR}/compose.yml")

if(_RUNTIME_EXE)
    # The node image is staged from the host build, as the SQS node's is.
    add_custom_target(docker-s3-node-image
        DEPENDS s3_gateway_node
        COMMAND ${CMAKE_COMMAND} -E make_directory "${_S3_NODE_DIST}"
        COMMAND ${CMAKE_COMMAND} -E copy "$<TARGET_FILE:s3_gateway_node>"
                "${_S3_NODE_DIST}/s3_gateway_node"
        COMMAND ${_RUNTIME_EXE} build ${_IMAGE_FORMAT_ARGS}
                --file "${_S3_DOCKER_DIR}/s3_node/Dockerfile"
                --tag kythira-s3-node:dev
                "${KYTHIRA_IMAGE_CONTEXT}"
        COMMAND ${_RUNTIME_EXE} build ${_IMAGE_FORMAT_ARGS}
                --file "${_S3_DOCKER_DIR}/s3_clients/Dockerfile"
                --tag kythira-s3-clients:dev
                "${KYTHIRA_IMAGE_CONTEXT}"
        COMMENT "Staging s3_gateway_node and building the kythira-s3-node and -clients :dev images"
        WORKING_DIRECTORY "${KYTHIRA_IMAGE_CONTEXT}"
    )

    add_custom_target(docker-s3-node-tests
        COMMAND ${CMAKE_COMMAND} -E env
                ${_RT_ENV}
                KYTHIRA_S3_COMPOSE_FILE=${_S3_COMPOSE_FILE}
                $<TARGET_FILE:s3_path_scenario_test>
                --log_level=message
        DEPENDS docker-s3-node-image s3_path_scenario_test
        COMMENT "Running the S3 migration-path container scenario (runtime: ${CONTAINER_RUNTIME})"
        WORKING_DIRECTORY "${KYTHIRA_IMAGE_CONTEXT}"
    )
    message(STATUS "Container runtime: docker-s3-node-image, docker-s3-node-tests targets available")
else()
    foreach(_t docker-s3-node-image docker-s3-node-tests)
        add_custom_target(${_t}
            COMMAND ${CMAKE_COMMAND} -E echo "'${_t}' requires docker or podman on PATH"
            COMMAND ${CMAKE_COMMAND} -E false
        )
    endforeach()
endif()
