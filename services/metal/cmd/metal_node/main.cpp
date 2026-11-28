// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// metal_node: the bare-metal host lifecycle daemon
// (.kiro/specs/metal-host-lifecycle/).
//
// The metal module (metal_module.hpp) alone on a node: kythira_node's Raft
// transport and host, the module in a stand-alone group space, its settings
// from KYTHIRA_NODE_* and KYTHIRA_METAL_* (metal_module.hpp lists them).
// Built without the node's stack (KYTHIRA_METAL_NODE_DAEMON unset) it is
// the self-test only.

#include <kythira/metal/metal_roles.hpp>
#include <raft/service_module.hpp>

#if defined(KYTHIRA_METAL_NODE_DAEMON)
#include "metal_module.hpp"

#include <raft/kythira_node_host.hpp>
#include <raft/node_core.hpp>
#include <raft/process_init.hpp>

#include <pthread.h>

#include <csignal>
#include <iostream>
#include <memory>
#include <optional>
#include <variant>
#endif

#include <cstdio>
#include <cstdlib>
#include <exception>
#include <string>
#include <string_view>

namespace {

constexpr std::string_view usage =
    "usage: metal_node [--help | --self-test | --roles]\n"
    "\n"
    "The Kythira bare-metal host lifecycle daemon: the host registry (a Raft\n"
    "group over KYTHIRA_NODE_PEERS), the admin API and the workflow engine.\n"
    "With no argument it serves until SIGINT or SIGTERM.\n"
    "\n"
    "  --help       print this text\n"
    "  --self-test  check the role set, then exit\n"
    "  --roles      print the layers KYTHIRA_METAL_ROLES selects, then exit\n"
    "\n"
    "Settings: KYTHIRA_NODE_ID, KYTHIRA_NODE_DATA_DIR, KYTHIRA_NODE_PEERS,\n"
    "KYTHIRA_NODE_RAFT_BIND/_PORT, KYTHIRA_NODE_TLS_CERT/_KEY/_CA or\n"
    "KYTHIRA_NODE_INSECURE_PLAINTEXT=1; KYTHIRA_METAL_STATIC_KEYS_FILE,\n"
    "KYTHIRA_METAL_API_BIND/_PORT, KYTHIRA_METAL_SIMULATED_HOSTS and the rest\n"
    "listed in services/metal/cmd/metal_node/metal_module.hpp.\n";

auto fail(const char* what) -> int {
    std::fprintf(stderr, "self-test: %s\n", what);
    return 1;
}

auto self_test() -> int {
    namespace m = kythira::metal;
    if (m::metal_roles_from_env(nullptr) != m::all_metal_roles()) {
        return fail("unset KYTHIRA_METAL_ROLES does not run every layer");
    }
    if (m::metal_role_names(m::all_metal_roles()) != "gateway,front_end,data,boot") {
        return fail("the role names no longer print in layer order");
    }
    if (m::parse_metal_roles("boot") != m::role_set{m::boot_role}) {
        return fail("a boot-only node does not parse");
    }
    std::printf("self-test ok: module %u, roles %s\n",
                static_cast<unsigned>(kythira::service_node::module_numbers::metal),
                m::metal_role_names(m::all_metal_roles()).c_str());
    return 0;
}

auto print_roles() -> int {
    try {
        const auto roles =
            kythira::metal::metal_roles_from_env(std::getenv("KYTHIRA_METAL_ROLES"));  // NOLINT
        std::printf("%s\n", kythira::metal::metal_role_names(roles).c_str());
        return 0;
    } catch (const std::exception& e) {
        std::fprintf(stderr, "metal_node: %s\n", e.what());
        return 2;
    }
}

#if defined(KYTHIRA_METAL_NODE_DAEMON)
auto process_env(std::string_view name) -> std::optional<std::string> {
    const char* v = std::getenv(std::string(name).c_str());  // NOLINT(concurrency-mt-unsafe)
    return v == nullptr ? std::nullopt : std::optional<std::string>(v);
}

auto serve() -> int {
    namespace sn = kythira::service_node;
    using host_type = sn::kythira_node_host;
    // Block the stop signals before any thread starts, so only sigwait
    // takes them.
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGINT);
    sigaddset(&set, SIGTERM);
    pthread_sigmask(SIG_BLOCK, &set, nullptr);
    (void)std::signal(SIGPIPE, SIG_IGN);  // NOLINT(cppcoreguidelines-pro-type-cstyle-cast)

    auto parsed = sn::node_config_from_env(process_env);
    if (const auto* refused = std::get_if<std::string>(&parsed)) {
        std::cerr << "metal_node: " << *refused << std::endl;
        return 2;
    }
    const auto config = std::get<sn::node_config>(parsed);
    int status = 0;
    try {
        sn::kythira_node_stack stack(config);
        host_type host(config, sn::kythira_node_stack::parse_id(config.node_id), stack.client(),
                       stack.server());
        sn::module_plan<host_type> plan;
        plan.modules.push_back(
            std::make_unique<kythira::metal_node::metal_module<host_type>>(true));
        plan.spaces.push_back(sn::group_space::standalone(sn::module_numbers::metal));
        sn::node_runner<host_type> runner(
            std::move(plan), config, [](bool error, std::string_view line) {
                std::cerr << "metal_node: " << (error ? "error: " : "") << line << std::endl;
            });
        try {
            runner.start(host, process_env);
            int sig = 0;
            (void)sigwait(&set, &sig);
        } catch (const std::invalid_argument& e) {
            std::cerr << "metal_node: " << e.what() << std::endl;
            status = 2;
        } catch (const std::exception& e) {
            std::cerr << "metal_node: " << e.what() << std::endl;
            status = 1;
        }
        // The module closes its listener and stops its group before the
        // transport goes.
        runner.stop([&stack] { stack.shutdown(); });
    } catch (const std::exception& e) {
        std::cerr << "metal_node: " << e.what() << std::endl;
        return 1;
    }
    if (status == 0) {
        std::cout << "metal_node stopped" << std::endl;
    }
    return status;
}
#endif

}  // namespace

auto main(int argc, char** argv) -> int {
    const std::string_view arg = argc > 1 ? std::string_view(argv[1]) : std::string_view();
    if (argc == 2 && arg == "--self-test") {
        return self_test();
    }
    if (argc == 2 && arg == "--roles") {
        return print_roles();
    }
    if (argc == 2 && arg == "--help") {
        std::fputs(usage.data(), stdout);
        return 0;
    }
#if defined(KYTHIRA_METAL_NODE_DAEMON)
    if (argc == 1) {
        const kythira::process_init process_init(argv[0]);
        return serve();
    }
#else
    if (argc == 1) {
        std::fputs(
            "metal_node: this build has no daemon (it needs a future backend, the Beast "
            "transport and OpenSSL); only --self-test and --roles\n",
            stderr);
        return 2;
    }
#endif
    std::fputs(usage.data(), stderr);
    return 2;
}
