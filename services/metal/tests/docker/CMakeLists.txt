# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# The metal module in containers (.kiro/specs/metal-host-lifecycle/
# task 4c): metal_node containers from compose.yml, every workflow driven
# through the admin API with members killed on the way, by
# metal_lifecycle_scenario_test. Like every container scenario it is not
# registered in CTest: it needs Docker or rootless Podman at run time and
# is run through its custom target, docker-metal-node-tests.

if(NOT Boost_FOUND OR NOT httplib_FOUND)
    message(STATUS "Metal container scenario skipped: requires Boost and httplib")
    return()
endif()

include(kythira_test_helpers)
kythira_detect_container_runtime()

find_package(Threads REQUIRED)

add_docker_chaos_scenario_test(metal_lifecycle_scenario_test
    "${CMAKE_CURRENT_SOURCE_DIR}/metal_lifecycle_scenario_test.cpp")
set_target_properties(metal_lifecycle_scenario_test PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests/docker_chaos")

set(_METAL_DOCKER_DIR "${KYTHIRA_METAL_SOURCE_DIR}/docker")
set(_METAL_NODE_DIST "${_METAL_DOCKER_DIR}/metal_node/dist")
set(_METAL_COMPOSE_FILE "${CMAKE_CURRENT_SOURCE_DIR}/compose.yml")

if(_RUNTIME_EXE)
    # The image is staged from the host build, as the SQS node's is: the
    # daemon and the CLI the scenario runs inside the members' containers.
    add_custom_target(docker-metal-node-image
        DEPENDS metal_node kythira-metal
        COMMAND ${CMAKE_COMMAND} -E make_directory "${_METAL_NODE_DIST}"
        COMMAND ${CMAKE_COMMAND} -E copy "$<TARGET_FILE:metal_node>" "${_METAL_NODE_DIST}/metal_node"
        COMMAND ${CMAKE_COMMAND} -E copy "$<TARGET_FILE:kythira-metal>"
                "${_METAL_NODE_DIST}/kythira-metal"
        COMMAND ${_RUNTIME_EXE} build ${_IMAGE_FORMAT_ARGS}
                --file "${_METAL_DOCKER_DIR}/metal_node/Dockerfile"
                --tag kythira-metal-node:dev
                "${KYTHIRA_IMAGE_CONTEXT}"
        COMMENT "Staging metal_node and kythira-metal and building kythira-metal-node:dev"
        WORKING_DIRECTORY "${KYTHIRA_IMAGE_CONTEXT}"
    )

    add_custom_target(docker-metal-node-tests
        COMMAND ${CMAKE_COMMAND} -E env
                ${_RT_ENV}
                KYTHIRA_METAL_COMPOSE_FILE=${_METAL_COMPOSE_FILE}
                $<TARGET_FILE:metal_lifecycle_scenario_test>
                --log_level=message
        DEPENDS docker-metal-node-image metal_lifecycle_scenario_test
        COMMENT "Running the metal container scenario (runtime: ${CONTAINER_RUNTIME})"
        WORKING_DIRECTORY "${KYTHIRA_IMAGE_CONTEXT}"
    )
    message(STATUS "Container runtime: docker-metal-node-image, docker-metal-node-tests targets available")
else()
    foreach(_t docker-metal-node-image docker-metal-node-tests)
        add_custom_target(${_t}
            COMMAND ${CMAKE_COMMAND} -E echo "'${_t}' requires docker or podman on PATH"
            COMMAND ${CMAKE_COMMAND} -E false
        )
    endforeach()
endif()
