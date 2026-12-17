# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# The EC2 module's composition root (.kiro/specs/ec2-compatible-api/).
# ec2_node serves the EC2 API on core's Beast HTTPS server: today the region
# describes behind the full front end (KYTHIRA_EC2_NODE_SERVE), with the data
# and fleet layers to follow; --self-test checks the operation table. Like
# the other module daemons it runs from the build tree and is in no install
# target. The module requires OpenSSL and Boost, which is all the listener
# needs besides threads.

find_package(Threads REQUIRED)
add_executable(ec2_node ec2_node/main.cpp)
target_link_libraries(ec2_node PRIVATE kythira_ec2 OpenSSL::SSL Threads::Threads)
target_compile_definitions(ec2_node PRIVATE KYTHIRA_EC2_NODE_SERVE=1)
target_compile_features(ec2_node PRIVATE cxx_std_23)
set_target_properties(ec2_node PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
