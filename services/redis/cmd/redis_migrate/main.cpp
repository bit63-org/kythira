// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file main.cpp
/// `kythira-redis-migrate`: the bulk-copy and RDB-file migration paths as a
/// stand-alone command-line tool, outside any Kythira cluster
/// (.kiro/specs/redis-migration-tooling/ task 8, Requirement 11.4). The
/// engine and the syntax are in <kythira/redis/redis_migrate_tool.hpp>;
/// this file connects it to TCP/TLS, the environment, the checkpoint file
/// and the terminal.
///
/// Exit status: 0 done, 4 done with refused keys (listed) or, for a
/// verification, with differences (listed), 3 stopped by a signal (run the
/// same command again to resume), 2 a usage error, 1 a failure.

#include <kythira/redis/redis_endpoint_tls.hpp>
#include <kythira/redis/redis_forward_link.hpp>
#include <kythira/redis/redis_migrate_tool.hpp>
#include <kythira/redis/redis_peer.hpp>
#include <raft/build_version.hpp>

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <optional>
#include <sstream>
#include <string>
#include <thread>
#include <variant>
#include <vector>

namespace {

std::atomic<bool> g_stop{false};

extern "C" void on_signal(int /*sig*/) {
    g_stop.store(true);
}

constexpr const char* k_usage = R"(usage:
  kythira-redis-migrate copy FROM <endpoint> [endpoint options]
                             TO <endpoint> [endpoint options]
                             [DB n] [MATCH pattern] [COUNT n] [RATE keys/s]
                             [ON-CONFLICT replace|skip] [CHECKPOINT file]
  kythira-redis-migrate import <file.rdb> TO <endpoint> [endpoint options]
                             [DB n] [RATE keys/s] [ON-CONFLICT replace|skip]
                             [CHECKPOINT file]
  kythira-redis-migrate export <file.rdb> FROM <endpoint> [endpoint options]
                             [DB n|ALL] [MATCH pattern] [COUNT n] [RATE keys/s]
                             [VERSION 10|11|12|80] [CHECKPOINT file]
  kythira-redis-migrate verify FROM <endpoint> [endpoint options]
                             TO <endpoint> [endpoint options]
                             [DB n] [MATCH pattern] [COUNT n] [RATE keys/s]
                             [SAMPLE n|FULL] [TOLERANCE ms] [LIMIT n]

An endpoint is host:port, redis://[user@]host:port or rediss://[user@]host:port.
Endpoint options: USER name, PASSWORD-FILE path, PASSWORD-ENV KYTHIRA_MIGRATE_<NAME>,
IAM elasticache|elasticache-serverless|memorydb <region> <name>, TLS, INSECURE,
CACERT file, CERT file, KEY file.

Run the same command with the same CHECKPOINT file again to resume (an
export starts over). A verification compares TO with FROM, the reference.
Exit status: 0 done, 4 done with refused keys or differences, 3 stopped,
2 usage, 1 failed.
)";

auto getenv_of(const std::string& name) -> std::optional<std::string> {
    const char* v = std::getenv(name.c_str());  // NOLINT(concurrency-mt-unsafe)
    if (v == nullptr) {
        return std::nullopt;
    }
    return std::string(v);
}

auto now_ms() -> std::uint64_t {
    return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                          std::chrono::system_clock::now().time_since_epoch())
                                          .count());
}

/// redis_forward_link as the engine's byte stream; a read may wait a
/// minute (a big DUMP or a slow SCAN), a write ten seconds.
class tcp_link final : public kythira::redis_psync_link {
public:
    explicit tcp_link(kythira::redis_forward_link& link) : _link(link) {}

    void write(std::string_view bytes) override {
        _link.set_deadline(std::chrono::steady_clock::now() + std::chrono::seconds{10});
        _link.write(boost::asio::buffer(bytes.data(), bytes.size()));
    }
    auto read_some(std::span<char> out) -> std::size_t override {
        _link.set_deadline(std::chrono::steady_clock::now() + std::chrono::seconds{60});
        return _link.read_some(boost::asio::buffer(out.data(), out.size()));
    }
    auto wait_readable(std::chrono::milliseconds timeout) -> bool override {
        return _link.wait_readable(timeout);
    }

private:
    kythira::redis_forward_link& _link;
};

class tcp_conn final : public kythira::redis_migrate_conn {
public:
    tcp_conn(const kythira::redis_replicaof_options& o, const std::string& host, std::uint16_t port)
        : _link(o._tls ? kythira::redis_endpoint_tls_context(o) : nullptr),
          _io(_link),
          _client(_io) {
        _link.set_deadline(std::chrono::steady_clock::now() + std::chrono::seconds{10});
        try {
            _link.connect(host, port);
        } catch (const std::exception& e) {
            throw kythira::redis_psync_error("cannot connect to " + host + ":" +
                                             std::to_string(port) + ": " + e.what());
        }
        auto side = o;
        if (!side._password_file.empty() || !side._password_env.empty() ||
            !side._iam_service.empty()) {
            // Read per connection: a rotated file or a fresh IAM token.
            if (auto err = kythira::redis_resolve_password(side, getenv_of)) {
                throw kythira::redis_psync_error(*err);
            }
        }
        if (side._password) {
            auto r = side._user ? _client.call({"AUTH", *side._user, *side._password})
                                : _client.call({"AUTH", *side._password});
            if (r.is_error()) {
                throw kythira::redis_psync_error(host + ":" + std::to_string(port) +
                                                 " refused AUTH: " + r._text);
            }
        }
        // Name ourselves (Requirement 1.5); servers before Redis 7.2 refuse it.
        (void)_client.pipeline(kythira::redis_peer_introduction(kythira::build_version()));
    }

    auto client() -> kythira::redis_remote_client& override { return _client; }

private:
    kythira::redis_forward_link _link;
    tcp_link _io;
    kythira::redis_remote_client _client;
};

void log_line(const std::string& line) {
    const auto t = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
    std::tm tm{};
    gmtime_r(&t, &tm);
    std::array<char, 32> stamp{};
    (void)std::strftime(stamp.data(), stamp.size(), "%Y-%m-%dT%H:%M:%SZ", &tm);
    std::cerr << stamp.data() << " " << line << "\n";
}

}  // namespace

auto main(int argc, char** argv) -> int {
    std::vector<std::string> args(argv + 1, argv + argc);
    if (args.empty() || args[0] == "--help" || args[0] == "-h" || args[0] == "help") {
        std::cout << k_usage;
        return args.empty() ? 2 : 0;
    }
    if (args[0] == "--version") {
        std::cout << "kythira-redis-migrate " << kythira::build_version() << "\n";
        return 0;
    }
    auto parsed = kythira::parse_redis_migrate_args(args);
    if (const auto* err = std::get_if<std::string>(&parsed)) {
        std::cerr << *err << "\n\n" << k_usage;
        return 2;
    }
    auto a = std::get<kythira::redis_migrate_args>(std::move(parsed));
    // Password files are named relative to where the tool runs.
    for (auto* o : {&a._from, &a._to}) {
        if (!o->_password_file.empty()) {
            o->_password_file = std::filesystem::absolute(o->_password_file).string();
        }
    }

    kythira::redis_migrate_checkpoint start;
    if (!a._checkpoint.empty() && std::filesystem::exists(a._checkpoint)) {
        std::ifstream in(a._checkpoint, std::ios::binary);
        std::ostringstream text;
        text << in.rdbuf();
        auto cp = kythira::decode_redis_migrate_checkpoint(text.str());
        if (!cp) {
            std::cerr << "ERR " << a._checkpoint << " is not a checkpoint this tool wrote\n";
            return 2;
        }
        if (cp->_job != kythira::redis_migrate_job_name(a)) {
            std::cerr << "ERR " << a._checkpoint << " is the checkpoint of another job ("
                      << cp->_job << ")\n";
            return 2;
        }
        start = std::move(*cp);
        log_line("resuming from " + a._checkpoint);
    }

    (void)std::signal(SIGINT, on_signal);
    (void)std::signal(SIGTERM, on_signal);
    (void)std::signal(SIGPIPE, SIG_IGN);

    kythira::redis_migrate_hooks hooks;
    hooks._connect = [](const kythira::redis_replicaof_options& o, const std::string& host,
                        std::uint16_t port) -> std::unique_ptr<kythira::redis_migrate_conn> {
        if (o._insecure) {
            log_line("WARNING: TLS to " + host + ":" + std::to_string(port) +
                     " does not check the server's certificate (INSECURE)");
        }
        return std::make_unique<tcp_conn>(o, host, port);
    };
    hooks._now_ms = now_ms;
    hooks._sleep_ms = [](std::uint64_t ms) {
        std::this_thread::sleep_for(std::chrono::milliseconds{ms});
    };
    const auto path = a._checkpoint;
    hooks._save = [path](const kythira::redis_migrate_checkpoint& cp) {
        if (!path.empty()) {
            kythira::save_redis_migrate_checkpoint(path, cp);
        }
    };
    hooks._log = log_line;
    hooks._stop = [] { return g_stop.load(); };

    kythira::redis_migrate_runner runner(a, hooks, std::move(start));
    const auto result = runner.run();
    for (const auto& [name, n] : result._checkpoint._counts) {
        std::cout << name << " " << n << "\n";
    }
    for (const auto& r : result._refusals) {
        std::cout << "refused " << r << "\n";
    }
    for (const auto& d : result._differences) {
        std::cout << "difference " << d << "\n";
    }
    if (!result._error.empty()) {
        std::cerr << "ERR " << result._error << "\n";
        return 1;
    }
    if (result._stopped) {
        log_line("stopped" + (path.empty()
                                  ? std::string("; no CHECKPOINT, so a new run starts over")
                                  : "; run the same command again to resume"));
        return 3;
    }
    const auto& counts = result._checkpoint._counts;
    return counts.contains("keys-refused") || counts.contains("differences") ? 4 : 0;
}
