# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# The SNS migration path in containers
# (.kiro/specs/sns-compatible-notifications/ task 10): sns_node containers
# from compose.yml walking from three co-located nodes to five layers and
# back, with one node of every layer killed on the way, driven by
# sns_path_scenario_test. Like every container scenario it is not
# registered in CTest: it needs Docker or rootless Podman at run time and is
# run through its custom target, docker-sns-node-tests.

if(NOT Boost_FOUND OR NOT httplib_FOUND)
    message(STATUS "SNS container scenario skipped: requires Boost and httplib")
    return()
endif()

include(kythira_test_helpers)
kythira_detect_container_runtime()

find_package(Threads REQUIRED)

add_docker_chaos_scenario_test(sns_path_scenario_test
    "${CMAKE_CURRENT_SOURCE_DIR}/sns_path_scenario_test.cpp")
set_target_properties(sns_path_scenario_test PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests/docker_chaos")

set(_SNS_DOCKER_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../docker")
set(_SNS_NODE_DIST "${_SNS_DOCKER_DIR}/sns_node/dist")
set(_SNS_COMPOSE_FILE "${CMAKE_CURRENT_SOURCE_DIR}/compose.yml")

# The subscriber queues are a Kythira sqs_node, staged into the same image.
# Without the SQS module there is nothing to stage, and no scenario.
if(_RUNTIME_EXE AND TARGET sqs_node)
    # The node image is staged from the host build, as the SQS node's is.
    # The scenario needs the durable sns_node, which the including
    # directory only enters this file with (KYTHIRA_SNS_MODULE_AVAILABLE).
    add_custom_target(docker-sns-node-image
        DEPENDS sns_node sqs_node
        COMMAND ${CMAKE_COMMAND} -E make_directory "${_SNS_NODE_DIST}"
        COMMAND ${CMAKE_COMMAND} -E copy "$<TARGET_FILE:sns_node>" "${_SNS_NODE_DIST}/sns_node"
        COMMAND ${CMAKE_COMMAND} -E copy "$<TARGET_FILE:sqs_node>" "${_SNS_NODE_DIST}/sqs_node"
        COMMAND ${_RUNTIME_EXE} build ${_IMAGE_FORMAT_ARGS}
                --file "${_SNS_DOCKER_DIR}/sns_node/Dockerfile"
                --tag kythira-sns-node:dev
                "${KYTHIRA_IMAGE_CONTEXT}"
        COMMAND ${_RUNTIME_EXE} build ${_IMAGE_FORMAT_ARGS}
                --file "${_SNS_DOCKER_DIR}/sns_clients/Dockerfile"
                --tag kythira-sns-clients:dev
                "${KYTHIRA_IMAGE_CONTEXT}"
        COMMENT "Staging sns_node and sqs_node and building the kythira-sns-node and -clients :dev images"
        WORKING_DIRECTORY "${KYTHIRA_IMAGE_CONTEXT}"
    )

    add_custom_target(docker-sns-node-tests
        COMMAND ${CMAKE_COMMAND} -E env
                ${_RT_ENV}
                KYTHIRA_SNS_COMPOSE_FILE=${_SNS_COMPOSE_FILE}
                $<TARGET_FILE:sns_path_scenario_test>
                --log_level=message
        DEPENDS docker-sns-node-image sns_path_scenario_test
        COMMENT "Running the SNS migration-path container scenario (runtime: ${CONTAINER_RUNTIME})"
        WORKING_DIRECTORY "${KYTHIRA_IMAGE_CONTEXT}"
    )
    message(STATUS "Container runtime: docker-sns-node-image, docker-sns-node-tests targets available")
else()
    foreach(_t docker-sns-node-image docker-sns-node-tests)
        add_custom_target(${_t}
            COMMAND ${CMAKE_COMMAND} -E echo "'${_t}' requires docker or podman on PATH and the SQS module"
            COMMAND ${CMAKE_COMMAND} -E false
        )
    endforeach()
endif()
