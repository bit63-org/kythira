# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# The SNS module's composition root (.kiro/specs/sns-compatible-notifications/).
# sns_node serves the whole API on core's Beast HTTPS server, a single node
# with every layer in the process and its topics in memory, until the
# durable module and the split layers arrive (task 9); --self-test runs in
# every build. Like the other module daemons it runs from the build tree
# and is in no install target. The module requires OpenSSL and Boost, which
# is all the listener and the delivery clients need besides threads.

find_package(Threads REQUIRED)
add_executable(sns_node sns_node/main.cpp)
# network_simulator: the publish log is core's record segment store, whose
# headers include the future backend (Folly, and with it glog's compile
# definitions, or Boost.Thread).
target_link_libraries(sns_node PRIVATE kythira_sns network_simulator OpenSSL::SSL
    Threads::Threads)
target_compile_definitions(sns_node PRIVATE KYTHIRA_SNS_NODE_SERVE=1)
target_compile_features(sns_node PRIVATE cxx_std_23)
set_target_properties(sns_node PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
