// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// metal_node: the bare-metal host lifecycle daemon
// (.kiro/specs/metal-host-lifecycle/).
//
// A placeholder until the registry (task 2), the admin API (task 3) and the
// boot layer (task 5) arrive. Today it links the module, so the target, its
// build flags and the module boundary are exercised from task 1 on; it
// reads KYTHIRA_METAL_ROLES and reports the layers it would run.

#include <kythira/metal/metal_roles.hpp>
#include <raft/service_module.hpp>

#include <cstdio>
#include <cstdlib>
#include <exception>
#include <string>
#include <string_view>

namespace {

constexpr std::string_view usage =
    "usage: metal_node [--help | --self-test | --roles]\n"
    "\n"
    "The Kythira bare-metal host lifecycle daemon. Not implemented yet: the\n"
    "registry, admin API and boot layer arrive with\n"
    ".kiro/specs/metal-host-lifecycle/ tasks 2 onward.\n"
    "\n"
    "  --help       print this text\n"
    "  --self-test  check the role set, then exit\n"
    "  --roles      print the layers KYTHIRA_METAL_ROLES selects, then exit\n";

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

}  // namespace

auto main(int argc, char** argv) -> int {
    const std::string_view arg = argc > 1 ? std::string_view(argv[1]) : std::string_view();
    if (argc == 2 && arg == "--self-test") {
        return self_test();
    }
    if (argc == 2 && arg == "--roles") {
        return print_roles();
    }
    std::fputs(usage.data(), argc == 2 && arg == "--help" ? stdout : stderr);
    return argc == 2 && arg == "--help" ? 0 : 2;
}
