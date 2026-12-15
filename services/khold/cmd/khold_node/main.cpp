// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// khold_node: the Kythira block server (.kiro/specs/khold-block-service/
// task 13): kythira_node with only the khold module (khold_module.hpp).
//
// The same node as kythira_node: the KYTHIRA_NODE_* settings (the node id
// is the server id the controller's layouts name), Raft listener, metrics
// and health endpoint, and the module's KYTHIRA_KHOLD_* settings. Its
// group space and data directory (KYTHIRA_NODE_DATA_DIR/khold) are those
// the module has in kythira_node.
//
// On antikythera, ak-khold launches it (task 17's file contract): layouts
// in KYTHIRA_KHOLD_LAYOUT_DIR, reports out to KYTHIRA_KHOLD_REPORT_DIR, the
// node's certificate re-read on SIGHUP; SIGINT or SIGTERM stops it.
//
// --self-test round-trips a hold v2 frame and a volume layout (the
// container smoke job runs it); builds without the Beast transport,
// OpenSSL or a future backend have only the self-test.

#include <kythira/khold/khold_proto.hpp>

#if defined(KYTHIRA_KHOLD_NODE_DAEMON)
#include "khold_module.hpp"
#include "khold_module_factory.hpp"

#include <raft/kythira_node_host.hpp>
#include <raft/module_registry.hpp>
#include <raft/node_core.hpp>
#include <raft/node_endpoint.hpp>
#include <raft/process_init.hpp>

#include <csignal>
#include <cstdlib>
#include <exception>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <pthread.h>
#endif

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <string>
#include <string_view>

namespace {

constexpr std::string_view usage_head =
    "usage: khold_node [--help | --self-test]\n"
    "\n"
    "The Kythira block server: kythira_node with only the khold module.\n"
    "KYTHIRA_SERVICES is not needed (\"khold\" if set).\n"
    "\n"
    "  --help       print this text\n"
    "  --self-test  round-trip a hold wire v2 frame and a volume layout, then exit\n";

constexpr std::uint64_t self_test_volume = 0x200;
constexpr std::uint64_t self_test_group = 0x5001;
constexpr std::uint64_t self_test_term = 4;
constexpr std::uint64_t self_test_capacity = std::uint64_t{1} << 20U;
constexpr std::uint16_t self_test_port = 7400;

auto fail(const char* what) -> int {
    std::fprintf(stderr, "self-test: %s\n", what);
    return 1;
}

auto self_test() -> int {
    namespace kh = kythira::khold;
    namespace p = ak::proto;

    // A v2 ping: encodes, is seen as v2, decodes to the same header.
    p::HoldV2Header h{};
    h.opcode = p::HoldV2Opcode::ping;
    h.request_id = 1;
    h.volume_id = self_test_volume;
    h.epoch = 1;
    h.group_id = self_test_group;
    h.term = self_test_term;
    const auto frame = p::encode_hold_v2_frame({.header = h, .payload = {}});
    if (!frame) {
        return fail("cannot encode a hold v2 ping");
    }
    const auto version = kh::hold_wire_version(*frame);
    if (!version || *version != kh::HoldWireVersion::v2) {
        return fail("a hold v2 frame is not seen as version 2");
    }
    const auto back = p::decode_hold_v2_frame(*frame);
    if (!back || back->header != h) {
        return fail("a hold v2 ping does not round-trip");
    }

    // A general-class layout (2 data + 1 witness): encodes, decodes, and
    // classifies as the general shape.
    p::VolumeLayout l{};
    l.key_id = 1;
    l.server_id = 1;
    l.volume_id = self_test_volume;
    l.epoch = 1;
    l.lineage_id = 1;
    l.capacity_blocks = self_test_capacity;
    l.qos = {.iops = 3000, .mib_per_s = 125, .burst_iops = 3000, .burst_mib = 125};
    l.timings = {.member_deadline_ms = 1000, .election_min_ms = 1000, .resync_window_s = 900};
    p::StripeGroup g{.group_id = self_test_group, .members = {}};
    for (std::uint64_t s = 1; s <= 3; ++s) {
        p::LayoutMember m{};
        m.server_id = s;
        m.endpoint[0] = std::byte{0xFD};
        m.endpoint[p::ipv6_address_size - 1] = static_cast<std::byte>(s);
        m.port = self_test_port;
        m.kind = s == 3 ? p::MemberKind::witness : p::MemberKind::data;
        g.members.push_back(m);
    }
    l.groups.push_back(g);
    const auto bytes = p::encode_volume_layout(l);
    if (!bytes) {
        return fail("cannot encode a general-class volume layout");
    }
    const auto decoded = p::decode_volume_layout(*bytes);
    if (!decoded || *decoded != l) {
        return fail("a volume layout does not round-trip");
    }
    if (kh::group_shape(decoded->groups.front()) != kh::general_group_shape) {
        return fail("a 2 data + 1 witness group is not the general shape");
    }

    std::puts("khold_node self-test passed");
    return 0;
}

#if defined(KYTHIRA_KHOLD_NODE_DAEMON)

namespace sn = kythira::service_node;
using host_type = sn::kythira_node_host;

auto env_lookup() -> sn::env_lookup {
    return [](std::string_view name) -> std::optional<std::string> {
        const char* v = std::getenv(std::string(name).c_str());  // NOLINT(concurrency-mt-unsafe)
        if (v == nullptr || *v == '\0') {
            return std::nullopt;
        }
        return std::string(v);
    };
}

auto khold_catalog() -> const sn::module_catalog<host_type>& {
    static const sn::module_catalog<host_type> catalog = [] {
        sn::module_catalog<host_type> c;
        c.add("khold", [] { return kythira::khold_node::make_khold_module(); });
        return c;
    }();
    return catalog;
}

auto usage() -> std::string {
    return std::string(usage_head) + "\nNode settings:\n" + sn::node_config_usage() +
           "\nkhold settings:\n" + std::string(kythira::khold_node::usage_text());
}

auto stderr_log() -> sn::log_sink {
    auto mutex = std::make_shared<std::mutex>();
    return [mutex](bool warning, std::string_view line) {
        const std::lock_guard lock(*mutex);
        std::cerr << (warning ? "level=warn " : "level=info ") << line << '\n';
    };
}

auto run() -> int {
    const auto log = stderr_log();
    const auto env = env_lookup();
    if (const auto services = env("KYTHIRA_SERVICES"); services && *services != "khold") {
        std::cerr << "khold_node: KYTHIRA_SERVICES is '" << *services
                  << "'; khold_node runs only khold (kythira_node co-locates services)\n";
        return 2;
    }
    auto parsed = sn::node_config_from_env(env);
    if (auto* e = std::get_if<std::string>(&parsed)) {
        std::cerr << "khold_node: " << *e << '\n';
        return 2;
    }
    auto config = std::get<sn::node_config>(std::move(parsed));
    auto planned = sn::plan_modules(khold_catalog(), {"khold"}, true);
    if (auto* e = std::get_if<std::string>(&planned)) {
        std::cerr << "khold_node: " << *e << '\n';
        return 2;
    }
    const auto id = kythira::parse_host_node_id(config.node_id);
    if (!id) {
        std::cerr << "khold_node: KYTHIRA_NODE_ID: " << id.error() << '\n';
        return 2;
    }
    // Before any thread starts, so every thread inherits the mask: SIGINT
    // and SIGTERM stop, SIGHUP re-reads the certificate.
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGINT);
    sigaddset(&set, SIGTERM);
    sigaddset(&set, SIGHUP);
    pthread_sigmask(SIG_BLOCK, &set, nullptr);
    sn::kythira_node_stack stack(config);
    host_type host(config, id.value(), stack.client(), stack.server());
    sn::node_runner<host_type> runner(std::get<sn::module_plan<host_type>>(std::move(planned)),
                                      config, log);
    sn::node_endpoint<host_type> endpoint(runner, log);
    try {
        runner.start(host, env);
        endpoint.start();
    } catch (const std::exception& e) {
        log(true, std::string("service=node stopping: ") + e.what());
        runner.stop([&stack] { stack.shutdown(); });
        return 1;
    }
    log(false, "service=node serving khold; metrics on port " + std::to_string(endpoint.port()));
    for (;;) {
        int sig = 0;
        sigwait(&set, &sig);
        if (sig == SIGHUP) {
            log(false, "service=khold SIGHUP: re-reading the certificate");
            ++kythira::khold_node::tls_reloads;
            continue;
        }
        log(false, "service=node signal " + std::to_string(sig) + ", stopping");
        break;
    }
    endpoint.stop();
    runner.stop([&stack] { stack.shutdown(); });
    return 0;
}

#else

auto usage() -> std::string {
    return std::string(usage_head) +
           "\nThis build has the self-test only: the daemon needs the Boost.Beast\n"
           "transport, OpenSSL and a future backend.\n";
}

#endif

}  // namespace

auto main(int argc, char** argv) -> int {
    const std::string_view arg = argc > 1 ? std::string_view{argv[1]} : std::string_view{};
    if (argc == 2 && arg == "--self-test") {
        return self_test();
    }
    if (argc == 2 && (arg == "--help" || arg == "-h")) {
        std::fputs(usage().c_str(), stdout);
        return 0;
    }
#if defined(KYTHIRA_KHOLD_NODE_DAEMON)
    if (argc == 1) {
        const kythira::process_init process_init(argv[0]);
        try {
            return run();
        } catch (const std::exception& e) {
            std::cerr << "khold_node: " << e.what() << '\n';
            return 1;
        }
    }
#endif
    std::fputs(usage().c_str(), stderr);
    return 2;
}
