// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// ec2_node: the Amazon EC2-compatible daemon and antikythera's controller
// (.kiro/specs/ec2-compatible-api/).
//
// With no argument it serves the EC2 API on one node: the full front end
// (SigV4 through static keys, the query codec, authorization, DryRun) with
// the region describes (DescribeRegions, DescribeAvailabilityZones,
// DescribeInstanceTypes) answered from its settings, and every other
// modelled operation refused with UnsupportedOperation until the data and
// fleet layers are hosted here. Settings come from the environment
// (ec2_node_options.hpp).
//
// --self-test checks the generated operation table and exits.

#include <kythira/ec2/model/operations.hpp>

#ifdef KYTHIRA_EC2_NODE_SERVE
#include <kythira/ec2/ec2_listener.hpp>
#include <kythira/ec2/ec2_node_options.hpp>
#include <kythira/ec2/ec2_region.hpp>

#include <raft/beast_https_server.hpp>
#include <raft/static_keys_file.hpp>

#include <pthread.h>

#include <csignal>
#include <cstdlib>
#include <exception>
#include <fstream>
#include <iostream>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <variant>
#endif

#include <algorithm>
#include <cstddef>
#include <cstdio>
#include <memory>
#include <string_view>

namespace {

constexpr std::string_view usage =
    "usage: ec2_node [--help | --self-test]\n"
    "\n"
    "The Kythira Amazon EC2-compatible daemon (antikythera's controller). With no\n"
    "argument it serves the EC2 API on EC2_LISTEN until SIGINT or SIGTERM: the\n"
    "region describes (DescribeRegions, DescribeAvailabilityZones,\n"
    "DescribeInstanceTypes) from its settings, every other operation refused\n"
    "as UnsupportedOperation until the data and fleet layers are hosted.\n"
    "Settings come from the environment: EC2_LISTEN, EC2_TLS_CERT, EC2_TLS_KEY,\n"
    "EC2_ALLOW_PLAINTEXT, EC2_STATIC_KEYS_FILE (required), EC2_REGION,\n"
    "EC2_PARTITION, EC2_ENDPOINT, EC2_ZONES, EC2_INSTANCE_TYPES_FILE,\n"
    "EC2_MAX_BODY_BYTES (services/ec2/include/kythira/ec2/ec2_node_options.hpp).\n"
    "\n"
    "  --help       print this text\n"
    "  --self-test  check the generated operation table, then exit\n";

auto fail(const char* what) -> int {
    std::fprintf(stderr, "self-test: %s\n", what);
    return 1;
}

auto find(std::string_view name) -> const kythira::ec2::model::operation_info* {
    const auto& ops = kythira::ec2::model::operations;
    const auto* it =
        std::lower_bound(ops.begin(), ops.end(), name,
                         [](const auto& op, std::string_view n) { return op._name < n; });
    return it != ops.end() && it->_name == name ? it : nullptr;
}

auto self_test() -> int {
    namespace m = kythira::ec2::model;
    const auto& ops = m::operations;
    // Strictly sorted: the front end looks operations up by binary search.
    const auto not_before = [](const auto& a, const auto& b) { return a._name >= b._name; };
    if (std::adjacent_find(ops.begin(), ops.end(), not_before) != ops.end()) {
        return fail("operation table is not strictly sorted");
    }
    // The operations the spec builds first, with the members it relies on
    // (Requirements 3.4, 4.3 and 4.5).
    const auto* run = find("RunInstances");
    const auto* describe = find("DescribeInstances");
    const auto* volume = find("CreateVolume");
    if (run == nullptr || describe == nullptr || volume == nullptr) {
        return fail("RunInstances, DescribeInstances or CreateVolume is missing");
    }
    if (!run->_client_token || !run->_dry_run || !volume->_client_token) {
        return fail("RunInstances or CreateVolume lost ClientToken or DryRun");
    }
    if (!describe->_filters || !describe->_paged || !describe->_dry_run) {
        return fail("DescribeInstances lost its filters, paging or DryRun");
    }
    std::size_t tokens = 0;
    std::size_t paged = 0;
    for (const auto& op : ops) {
        tokens += op._client_token ? 1U : 0U;
        paged += op._paged ? 1U : 0U;
    }
    if (m::signing_name != "ec2" || m::api_version != "2016-11-15") {
        return fail("the pinned model no longer signs as ec2 at API version 2016-11-15");
    }
    std::printf(
        "self-test ok: %zu operations (%zu take ClientToken, %zu page), API version %.*s, "
        "botocore %.*s\n",
        ops.size(), tokens, paged, static_cast<int>(m::api_version.size()), m::api_version.data(),
        static_cast<int>(m::botocore_version.size()), m::botocore_version.data());
    return 0;
}

#ifdef KYTHIRA_EC2_NODE_SERVE

auto read_file(const std::string& path, std::string_view what) -> std::string {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        throw std::runtime_error("cannot read " + std::string(what) + " " + path);
    }
    std::ostringstream buf;
    buf << in.rdbuf();
    return buf.str();
}

auto serve() -> int {
    namespace e = kythira::ec2;
    namespace az = kythira::aws_auth;
    // Signals are taken by sigwait below, not by a handler on some thread.
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGINT);
    sigaddset(&set, SIGTERM);
    pthread_sigmask(SIG_BLOCK, &set, nullptr);

    auto parsed = e::ec2_node_options_from_env([](std::string_view name) {
        const auto* v = std::getenv(std::string(name).c_str());
        return v == nullptr ? std::nullopt : std::optional<std::string>(v);
    });
    if (const auto* refused = std::get_if<std::string>(&parsed)) {
        std::cerr << "ec2_node: " << *refused << std::endl;
        return 2;
    }
    const auto opt = std::get<e::ec2_node_options>(parsed);
    try {
        auto keys = az::parse_static_keys(read_file(opt._static_keys_file, "EC2_STATIC_KEYS_FILE"));
        auto types = e::instance_type_catalog::defaults();
        if (!opt._instance_types_file.empty()) {
            std::string bad;
            auto read = e::instance_type_catalog::parse(
                read_file(opt._instance_types_file, "EC2_INSTANCE_TYPES_FILE"), &bad);
            if (!read) {
                std::cerr << "ec2_node: EC2_INSTANCE_TYPES_FILE: " << bad << std::endl;
                return 2;
            }
            types = std::move(*read);
        }

        kythira::https::server_config hc;
        hc.bind_address = opt._listen_host;
        hc.port = opt._listen_port;
        hc.tls_cert_path = opt._tls_cert_path;
        hc.tls_key_path = opt._tls_key_path;
        hc.insecure_plaintext = opt._allow_plaintext;
        hc.max_body_bytes = opt._max_body_bytes;

        // The handler needs the endpoint, which needs the port, which an
        // ephemeral listener only knows once started.
        std::unique_ptr<e::ec2_region_stack> stack;
        kythira::https::server server(
            hc,
            [&stack](const kythira::https::request& req,
                     const kythira::https::request_context& ctx) { return (*stack)(req, ctx); },
            [](bool warning, std::string_view message) {
                std::cerr << "ec2_node: " << (warning ? "warning: " : "") << message << std::endl;
            });
        if (opt._listen_port == 0) {
            server.start();
        }
        const auto port = opt._listen_port == 0 ? server.port() : opt._listen_port;
        const auto endpoint =
            opt._endpoint.empty() ? "localhost:" + std::to_string(port) : opt._endpoint;
        stack =
            std::make_unique<e::ec2_region_stack>(opt, std::move(keys), std::move(types), endpoint);
        if (opt._listen_port != 0) {
            server.start();
        }
        std::cout << "ec2_node: serving region " << opt._region << " on "
                  << (opt._allow_plaintext ? "http" : "https") << "://" << opt._listen_host << ":"
                  << port << "/" << std::endl;
        int sig = 0;
        (void)sigwait(&set, &sig);
        server.stop();
        return 0;
    } catch (const std::exception& ex) {
        std::cerr << "ec2_node: " << ex.what() << std::endl;
        return 1;
    }
}

#endif

}  // namespace

auto main(int argc, char** argv) -> int {
    const std::string_view arg = argc > 1 ? std::string_view(argv[1]) : std::string_view();
    if (argc == 2 && arg == "--self-test") {
        return self_test();
    }
#ifdef KYTHIRA_EC2_NODE_SERVE
    if (argc == 1) {
        return serve();
    }
#endif
    std::fputs(usage.data(), argc == 2 && arg == "--help" ? stdout : stderr);
    return argc == 2 && arg == "--help" ? 0 : 2;
}
