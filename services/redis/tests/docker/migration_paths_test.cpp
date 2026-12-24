// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file migration_paths_test.cpp
/// @brief Every migration path between Redis or Valkey and Kythira, both
///        ways, in containers (.kiro/specs/redis-migration-tooling/
///        task 9, Requirement 13).
///
/// services/redis/docker/migration-paths/compose.yml runs a three-node
/// Kythira cluster (two shards), Redis 7.2, Valkey 8 and a three-node
/// Redis 7.2 cluster. Each case seeds a dataset of every type both sides
/// hold (strings, hashes, sets, lists), with deadlines and a second
/// database, moves it, and ends with a full `KYTHIRA.MIGRATE VERIFY`
/// showing no difference:
///
///   - RDB: Redis's and Valkey's `dump.rdb` into Kythira; Kythira's
///     export loaded by Redis and Valkey;
///   - replication: Kythira as the replica of Redis and Valkey under
///     writes, with the link cut once; Redis and Valkey as Kythira's
///     replica under writes, with the link cut once;
///   - bulk copy: from Redis and Valkey under writes (the source
///     connection cut during the Redis copy), from a user without `DUMP`
///     (the type-by-type path) and from the Redis cluster; and back out
///     to each, including to a user without `RESTORE`;
///   - a round trip Redis -> Kythira -> Redis by each kind of path keeps
///     every key's `DUMP` bytes;
///   - last, an import and a copy run while kv2, the copy's worker and a
///     voter of both groups, is killed for good: the copy moves to
///     another front end from its checkpoint (the catalog holds it) and
///     both finish over the other two nodes. Only once, and never
///     restarted: the gateways keep Raft state in memory, and a voter
///     that lost it must not rejoin (txn_bank_chaos_test.cpp explains).
///
/// The reference servers are driven with `exec ... redis-cli`; only kv1
/// and kv2 publish a port (tests/test_ports.hpp), and the runtime comes from
/// container_runtime() (CLAUDE.md). Skips unless
/// KYTHIRA_DOCKER_INTEGRATION_TESTS is set; KYTHIRA_MIG_KEEP_UP leaves the
/// stack running after the run.
///
/// Not here yet (task 9's remainder): function libraries through the
/// gateway's jobs (they count and leave them; the stand-alone tool's unit
/// tests carry them), and the layer cases (a job moving between a front
/// end and a migration node, and layer split and merge during
/// replication), which redis_catalog_test covers in process.

#define BOOST_TEST_MODULE redis_migration_paths_test
#include <boost/test/unit_test.hpp>

#include "os_faults.hpp"
#include "test_ports.hpp"

#include "redis_differential.hpp"

#include <kythira/redis/redis_reply.hpp>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

using namespace std::chrono_literals;
namespace os = docker_chaos::os;
namespace diff = kythira::redis_diff;

namespace {

auto env_or(const char* name, std::string fallback) -> std::string {
    const char* v = std::getenv(name);
    return v != nullptr && *v != 0 ? std::string(v) : std::move(fallback);
}

auto skipping() -> bool {
    if (env_or("KYTHIRA_DOCKER_INTEGRATION_TESTS", "").empty()) {
        BOOST_TEST_MESSAGE("KYTHIRA_DOCKER_INTEGRATION_TESTS is not set; skipping");
        return true;
    }
    return false;
}

auto compose_cmd(std::vector<std::string> args) -> std::vector<std::string> {
    auto cmd = os::compose_prefix();
    cmd.insert(cmd.end(), {"-f", env_or("KYTHIRA_MIG_COMPOSE_FILE",
                                        "services/redis/docker/migration-paths/compose.yml")});
    cmd.insert(cmd.end(), args.begin(), args.end());
    return cmd;
}
auto compose(std::vector<std::string> args) -> os::CmdResult {
    return os::real_exec(compose_cmd(std::move(args)));
}

auto trim(std::string s) -> std::string {
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ')) {
        s.pop_back();
    }
    return s;
}

/// A shell command inside a service (`exec -T`), its output trimmed.
auto sh(const std::string& service, const std::string& script) -> std::string {
    auto r = compose({"exec", "-T", service, "sh", "-c", script});
    if (r.code != 0) {
        throw std::runtime_error(service + ": `" + script + "` failed: " + r.out);
    }
    return trim(r.out);
}
/// redis-cli inside a reference service.
auto cli(const std::string& service, const std::string& args) -> std::string {
    return sh(service, "redis-cli " + args);
}

/// One authenticated connection to kv1's published port.
class resp_client {
public:
    explicit resp_client(std::uint16_t port) : _fd(::socket(AF_INET, SOCK_STREAM, 0)) {
        if (_fd < 0) {
            throw std::runtime_error("socket() failed");
        }
        timeval tv{.tv_sec = 120, .tv_usec = 0};
        ::setsockopt(_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        int one = 1;
        ::setsockopt(_fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(port);
        ::inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
        if (::connect(_fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) != 0) {
            ::close(_fd);
            throw std::runtime_error("connect to 127.0.0.1:" + std::to_string(port) + " refused");
        }
        if (call({"AUTH", "ops", "ops-secret"}) != "+OK\r\n") {
            ::close(_fd);
            throw std::runtime_error("AUTH refused");
        }
    }
    ~resp_client() {
        if (_fd >= 0) {
            ::close(_fd);
        }
    }
    resp_client(const resp_client&) = delete;
    resp_client& operator=(const resp_client&) = delete;
    resp_client(resp_client&&) = delete;
    resp_client& operator=(resp_client&&) = delete;

    auto call(const std::vector<std::string>& argv) -> std::string {
        const auto out = diff::encode_command(argv);
        for (std::size_t sent = 0; sent < out.size();) {
            auto n = ::send(_fd, out.data() + sent, out.size() - sent, MSG_NOSIGNAL);
            if (n <= 0) {
                throw std::runtime_error("send failed");
            }
            sent += static_cast<std::size_t>(n);
        }
        for (;;) {
            std::size_t pos = 0;
            if (diff::parse_reply(_buffer, pos)) {
                auto raw = _buffer.substr(0, pos);
                _buffer.erase(0, pos);
                return raw;
            }
            std::array<char, 4096> chunk{};
            auto n = ::recv(_fd, chunk.data(), chunk.size(), 0);
            if (n <= 0) {
                throw std::runtime_error("connection closed or timed out awaiting a reply");
            }
            _buffer.append(chunk.data(), static_cast<std::size_t>(n));
        }
    }

private:
    int _fd;
    std::string _buffer;
};

/// A field of a RESP2 map (a flat name/value array).
auto field(const kythira::redis_reply& map, std::string_view name)
    -> std::optional<kythira::redis_reply> {
    for (std::size_t i = 0; i + 1 < map._elements.size(); i += 2) {
        if (map._elements[i]._text == name) {
            return map._elements[i + 1];
        }
    }
    return std::nullopt;
}
auto count(const kythira::redis_reply& job, std::string_view name) -> std::int64_t {
    auto counts = field(job, "counts");
    if (!counts) {
        return -1;
    }
    auto v = field(*counts, name);
    return v ? v->_integer : 0;
}
auto state(const kythira::redis_reply& job) -> std::string {
    auto s = field(job, "state");
    return s ? s->_text : "?";
}
/// The `refusals` of a job, one line each, for failure messages.
auto refusals(const kythira::redis_reply& job) -> std::string {
    std::string out;
    if (auto r = field(job, "refusals")) {
        for (const auto& e : r->_elements) {
            out += "\n  " + e._text;
        }
    }
    return out;
}

/// The stack, up once for every case (a global fixture).
class stack {
public:
    stack() : _port(kythira::testing::free_port()), _port2(kythira::testing::free_port()) {
        ::setenv("KYTHIRA_MIG_PORT_KV1", std::to_string(_port).c_str(), 1);
        ::setenv("KYTHIRA_MIG_PORT_KV2", std::to_string(_port2).c_str(), 1);
        if (env_or("KYTHIRA_DOCKER_INTEGRATION_TESTS", "").empty()) {
            return;
        }
        compose({"--profile", "load", "down", "-v", "--remove-orphans"});
        os::checked_exec(os::real_exec, compose_cmd({"up", "-d", "kv1", "kv2", "kv3", "redis",
                                                     "valkey", "rc1", "rc2", "rc3"}));
        _up = true;
        // The gateways' user writes exports into the servers' volumes.
        for (const auto* s : {"redis", "valkey"}) {
            sh(s, "chmod 0777 /data");
        }
        if (!wait_serving(180s)) {
            throw std::runtime_error("the Kythira cluster never served: " + _last + "\n" + logs());
        }
        // Typed values (3) and the catalog (4): jobs outlive their worker.
        for (int level = 3; level <= 4; ++level) {
            const auto r = call({"KYTHIRA.FORMAT", "UPGRADE", std::to_string(level)});
            if (r != "+OK\r\n") {
                throw std::runtime_error("KYTHIRA.FORMAT UPGRADE " + std::to_string(level) + ": " +
                                         r);
            }
        }
        form_redis_cluster();
    }
    ~stack() {
        if (!_up || !env_or("KYTHIRA_MIG_KEEP_UP", "").empty()) {
            return;
        }
        try {
            compose({"--profile", "load", "down", "-v", "--remove-orphans"});
        } catch (...) {
        }
    }
    stack(const stack&) = delete;
    stack& operator=(const stack&) = delete;
    stack(stack&&) = delete;
    stack& operator=(stack&&) = delete;

    [[nodiscard]] auto port() const -> std::uint16_t { return _port; }
    [[nodiscard]] auto port2() const -> std::uint16_t { return _port2; }

    /// A write lands on both shards (keys below and above the "m" cut).
    auto wait_serving(std::chrono::seconds budget) -> bool {
        const auto deadline = std::chrono::steady_clock::now() + budget;
        while (std::chrono::steady_clock::now() < deadline) {
            try {
                resp_client c(_port);
                if (c.call({"SET", "a:probe", "1"}) == "+OK\r\n" &&
                    c.call({"SET", "z:probe", "1"}) == "+OK\r\n") {
                    c.call({"DEL", "a:probe", "z:probe"});
                    return true;
                }
            } catch (const std::exception& e) {
                _last = e.what();
            }
            std::this_thread::sleep_for(1s);
        }
        return false;
    }

    /// One command through kv1, retried while a shard or kv1 settles.
    auto call(const std::vector<std::string>& argv) -> std::string {
        std::string reply;
        for (int attempt = 0; attempt < 120; ++attempt) {
            try {
                resp_client c(_port);
                reply = c.call(argv);
                if (!reply.starts_with("-TRYAGAIN") && !reply.starts_with("-CLUSTERDOWN") &&
                    !reply.starts_with("-UNAVAILABLE")) {
                    return reply;
                }
            } catch (const std::exception& e) {
                reply = e.what();
            }
            std::this_thread::sleep_for(500ms);
        }
        return reply;
    }
    auto tree(const std::vector<std::string>& argv) -> kythira::redis_reply {
        const auto raw = call(argv);
        auto parsed = kythira::parse_resp2_reply(raw);
        if (!parsed) {
            throw std::runtime_error("unparsable reply: " + raw);
        }
        return *parsed;
    }
    auto job(const std::string& id) -> kythira::redis_reply {
        return tree({"KYTHIRA.MIGRATE", "STATUS", id});
    }
    /// Polls a job until it ends.
    auto wait_job(const std::string& id, std::chrono::seconds budget) -> kythira::redis_reply {
        const auto deadline = std::chrono::steady_clock::now() + budget;
        kythira::redis_reply j;
        while (std::chrono::steady_clock::now() < deadline) {
            j = job(id);
            const auto s = state(j);
            if (s == "done" || s == "failed" || s == "cancelled") {
                return j;
            }
            std::this_thread::sleep_for(1s);
        }
        return j;
    }

    /// A full verification of Kythira against `endpoint` (with its
    /// options), retried while a live path catches up; the last job.
    auto verify(const std::vector<std::string>& endpoint, std::chrono::seconds settle = 0s)
        -> kythira::redis_reply {
        const auto deadline = std::chrono::steady_clock::now() + settle;
        for (;;) {
            std::vector<std::string> cmd{"KYTHIRA.MIGRATE", "VERIFY"};
            cmd.insert(cmd.end(), endpoint.begin(), endpoint.end());
            cmd.insert(cmd.end(), {"FULL", "WAIT"});
            auto j = tree(cmd);
            if (clean(j) || std::chrono::steady_clock::now() >= deadline) {
                return j;
            }
            std::this_thread::sleep_for(2s);
        }
    }
    [[nodiscard]] static auto clean(const kythira::redis_reply& j) -> bool {
        return state(j) == "done" && count(j, "keys-checked") > 0 &&
               count(j, "keys-missing") == 0 && count(j, "keys-extra") == 0 &&
               count(j, "keys-differing") == 0;
    }

    auto flush_kythira() -> void {
        const auto r = call({"FLUSHALL"});
        if (r != "+OK\r\n") {
            throw std::runtime_error("FLUSHALL on Kythira: " + r);
        }
    }

    [[nodiscard]] auto logs() const -> std::string {
        return compose({"logs", "--no-color", "--tail", "60", "kv1", "kv2", "kv3"}).out;
    }

private:
    /// rc1..rc3 into one cluster, by the addresses they have this run.
    void form_redis_cluster() {
        std::string nodes;
        for (const auto* n : {"rc1", "rc2", "rc3"}) {
            auto ip = sh(n, "hostname -i | cut -d' ' -f1");
            nodes += ip + ":6379 ";
        }
        sh("rc1", "redis-cli --cluster create " + nodes + "--cluster-yes >/dev/null");
        for (int i = 0; i < 60; ++i) {
            if (cli("rc1", "CLUSTER INFO").find("cluster_state:ok") != std::string::npos) {
                return;
            }
            std::this_thread::sleep_for(1s);
        }
        throw std::runtime_error("the Redis cluster never became ok");
    }

    std::uint16_t _port;
    std::uint16_t _port2;
    bool _up = false;
    std::string _last;
};

stack* g_stack = nullptr;
struct stack_fixture {
    stack_fixture() { g_stack = &_s; }
    ~stack_fixture() { g_stack = nullptr; }
    stack_fixture(const stack_fixture&) = delete;
    stack_fixture& operator=(const stack_fixture&) = delete;
    stack_fixture(stack_fixture&&) = delete;
    stack_fixture& operator=(stack_fixture&&) = delete;
    stack _s;
};

/// One absolute deadline, six hours out, for every seeded expiry in this
/// run. Two references seeded with the same names then hold the same
/// deadlines too, not ones a second or so apart (each seed is its own
/// docker exec), so a key reads the same whichever of them a job copied
/// it from last.
auto seed_deadline_ms() -> std::int64_t {
    static const std::int64_t at = std::chrono::duration_cast<std::chrono::milliseconds>(
                                       std::chrono::system_clock::now().time_since_epoch())
                                       .count() +
                                   21600000;
    return at;
}

/// The dataset, as a script piped into `redis-cli --pipe` (`-c` for a
/// cluster): `n` strings (every fifth with a deadline six hours out),
/// n/10 each of hashes (one over the listpack threshold), sets and
/// lists, and, unless `cluster`, ten keys in database 3.
auto seed_script(int n, bool cluster) -> std::string {
    const auto at = std::to_string(seed_deadline_ms());
    std::ostringstream s;
    s << "{ i=0; while [ $i -lt " << n << " ]; do "
      << "if [ $((i % 5)) -eq 0 ]; then echo \"SET s:$i v$i PXAT " << at << "\"; "
      << "else echo \"SET s:$i v$i\"; fi; i=$((i+1)); done; "
      << "i=0; while [ $i -lt " << n / 10 << " ]; do "
      << "echo \"HSET h:$i a $i b x$i\"; echo \"SADD t:$i m1 m2 $i\"; "
      << "echo \"RPUSH l:$i one two $i\"; i=$((i+1)); done; "
      << "echo \"PEXPIREAT h:1 " << at << "\"; "
      << "f=0; printf 'HSET h:big'; while [ $f -lt 600 ]; do printf ' f%d %d' $f $f; "
      << "f=$((f+1)); done; echo; } ";
    if (cluster) {
        // --pipe sends everything to one node: one command at a time with -c.
        return s.str() + "| while read -r line; do redis-cli -c $line >/dev/null; done";
    }
    return s.str() + "| redis-cli --pipe >/dev/null && " +
           "{ i=0; while [ $i -lt 10 ]; do echo \"SET d3:$i x\"; i=$((i+1)); done; } "
           "| redis-cli -n 3 --pipe >/dev/null";
}
void seed(const std::string& service, int n) {
    cli(service, "FLUSHALL");
    sh(service, seed_script(n, false));
}

/// Writes in a reference container until stop_writer().
void start_writer(const std::string& service) {
    compose({"exec", "-T", service, "rm", "-f", "/tmp/stop-writer", "/tmp/writer-done"});
    os::checked_exec(os::real_exec, compose_cmd({"exec", "-d", "-T", service, "sh", "-c",
                                                 "i=0; while [ ! -e /tmp/stop-writer ]; do "
                                                 "redis-cli SET w:$i v$i >/dev/null; "
                                                 "redis-cli HSET h:$((i % 50)) w $i >/dev/null; "
                                                 "redis-cli RPUSH l:$((i % 50)) w$i >/dev/null; "
                                                 "i=$((i+1)); done; touch /tmp/writer-done"}));
}
void stop_writer(const std::string& service) {
    sh(service, "touch /tmp/stop-writer");
    for (int i = 0; i < 60; ++i) {
        if (compose({"exec", "-T", service, "test", "-e", "/tmp/writer-done"}).code == 0) {
            return;
        }
        std::this_thread::sleep_for(500ms);
    }
}

/// Writes through kv1 from a thread until stopped.
class kythira_writer {
public:
    explicit kythira_writer(std::uint16_t port)
        : _thread([this, port] {
              std::uint64_t i = 0;
              while (!_stop.load()) {
                  try {
                      resp_client c(port);
                      while (!_stop.load()) {
                          const auto n = std::to_string(i++);
                          c.call({"SET", "kw:" + n, "v" + n});
                          c.call({"HSET", "h:" + std::to_string(i % 50), "kw", n});
                          c.call({"RPUSH", "l:" + std::to_string(i % 50), "kw" + n});
                      }
                  } catch (...) {
                      std::this_thread::sleep_for(200ms);
                  }
              }
          }) {}
    ~kythira_writer() { stop(); }
    kythira_writer(const kythira_writer&) = delete;
    kythira_writer& operator=(const kythira_writer&) = delete;
    kythira_writer(kythira_writer&&) = delete;
    kythira_writer& operator=(kythira_writer&&) = delete;
    void stop() {
        _stop.store(true);
        if (_thread.joinable()) {
            _thread.join();
        }
    }

private:
    std::atomic<bool> _stop{false};
    std::thread _thread;
};

/// Seeds Kythira by copying from Redis (the copy path is tested on its
/// own below; this only needs the dataset there).
void seed_kythira(stack& s, int n) {
    seed("redis", n);
    s.flush_kythira();
    auto j = s.tree({"KYTHIRA.MIGRATE", "FROM", "redis:6379", "WAIT"});
    BOOST_REQUIRE_MESSAGE(state(j) == "done", "seeding Kythira: " << state(j) << refusals(j));
}

/// Every key of a reference server with a digest of its DUMP bytes,
/// sorted: equal listings mean byte-identical DUMP output. Hashes and sets
/// are the exception the difference table allows (redis-general-data-types
/// D2): Kythira hands their fields and members back in byte order, so
/// Redis rebuilds them in that order, not in its insertion or hash-table
/// order. For those the digest is of the sorted contents and the encoding
/// Redis chose, which a round trip must still keep.
auto dump_listing(const std::string& service) -> std::string {
    return sh(service,
              "redis-cli --scan | sort | while read -r k; do printf '%s ' \"$k\"; "
              "case $(redis-cli TYPE \"$k\") in "
              "hash) { redis-cli HGETALL \"$k\" | paste - - | sort; "
              "redis-cli OBJECT ENCODING \"$k\"; } | sha256sum ;; "
              "set) { redis-cli SMEMBERS \"$k\" | sort; "
              "redis-cli OBJECT ENCODING \"$k\"; } | sha256sum ;; "
              "*) redis-cli --raw DUMP \"$k\" | sha256sum ;; esac; done");
}

/// The lines of two listings that differ (a few of them), for a failure
/// message.
auto listing_diff(const std::string& got, const std::string& want) -> std::string {
    const auto lines = [](const std::string& text) {
        std::set<std::string> out;
        std::istringstream in(text);
        for (std::string line; std::getline(in, line);) {
            out.insert(line);
        }
        return out;
    };
    const auto a = lines(got);
    const auto b = lines(want);
    std::ostringstream out;
    int shown = 0;
    for (const auto& l : a) {
        if (!b.contains(l) && shown++ < 10) {
            out << "\n  got  " << l;
        }
    }
    for (const auto& l : b) {
        if (!a.contains(l) && shown++ < 20) {
            out << "\n  want " << l;
        }
    }
    return out.str();
}

/// A bulk reply's text (INFO), or the raw reply.
auto bulk_text(const std::string& raw) -> std::string {
    auto r = kythira::parse_resp2_reply(raw);
    return r ? r->_text : raw;
}

auto master_link_up(const std::string& info) -> bool {
    return info.find("master_link_status:up") != std::string::npos;
}

}  // namespace

BOOST_TEST_GLOBAL_FIXTURE(stack_fixture);

BOOST_AUTO_TEST_SUITE(migration_paths)

// ── RDB files ───────────────────────────────────────────────────────────────

BOOST_AUTO_TEST_CASE(rdb_files_into_kythira, *boost::unit_test::timeout(900)) {
    if (skipping()) {
        return;
    }
    auto& s = *g_stack;
    for (const std::string ref : {"redis", "valkey"}) {
        BOOST_TEST_MESSAGE("dump.rdb from " << ref);
        s.flush_kythira();
        seed(ref, 4000);
        cli(ref, "SAVE");
        sh(ref, "chmod 0644 /data/dump.rdb");
        const auto id = s.call({"KYTHIRA.RDB", "IMPORT", ref + "/dump.rdb", "DB", "0"});
        BOOST_REQUIRE_MESSAGE(id.starts_with('$'), "IMPORT: " << id);
        const auto job_id = kythira::parse_resp2_reply(id)->_text;
        auto j = s.wait_job(job_id, 600s);
        BOOST_REQUIRE_MESSAGE(state(j) == "done", ref << " import: " << state(j) << refusals(j));
        BOOST_CHECK_EQUAL(count(j, "keys-other-db"), 10);
        BOOST_CHECK_EQUAL(count(j, "keys-refused"), 0);
        auto v = s.verify({ref + ":6379"});
        BOOST_CHECK_MESSAGE(stack::clean(v), ref << " import verify:" << refusals(v));
    }
}

BOOST_AUTO_TEST_CASE(rdb_files_out_of_kythira, *boost::unit_test::timeout(600)) {
    if (skipping()) {
        return;
    }
    auto& s = *g_stack;
    seed_kythira(s, 2000);
    for (const std::string ref : {"redis", "valkey"}) {
        BOOST_TEST_MESSAGE("Kythira's export into " << ref);
        auto j = s.tree({"KYTHIRA.RDB", "EXPORT", ref + "/kythira.rdb", "VERSION", "11", "WAIT"});
        BOOST_REQUIRE_MESSAGE(state(j) == "done", "export: " << state(j) << refusals(j));
        const auto loader = ref + "-load";
        os::checked_exec(os::real_exec, compose_cmd({"--profile", "load", "up", "-d", loader}));
        for (int i = 0; i < 60; ++i) {
            if (compose({"exec", "-T", loader, "redis-cli", "PING"}).out.starts_with("PONG")) {
                break;
            }
            std::this_thread::sleep_for(1s);
        }
        auto v = s.verify({loader + ":6379"});
        BOOST_CHECK_MESSAGE(stack::clean(v), loader << " verify:" << refusals(v));
        compose({"--profile", "load", "rm", "-s", "-f", loader});
    }
}

// ── replication ─────────────────────────────────────────────────────────────

BOOST_AUTO_TEST_CASE(replication_into_kythira, *boost::unit_test::timeout(900)) {
    if (skipping()) {
        return;
    }
    auto& s = *g_stack;
    for (const std::string ref : {"redis", "valkey"}) {
        BOOST_TEST_MESSAGE("Kythira replicates " << ref);
        s.flush_kythira();
        seed(ref, 3000);
        start_writer(ref);
        BOOST_REQUIRE_EQUAL(s.call({"REPLICAOF", ref, "6379"}), "+OK\r\n");
        const auto link_up = [&] {
            for (int i = 0; i < 120; ++i) {
                if (master_link_up(bulk_text(s.call({"INFO", "replication"})))) {
                    return true;
                }
                std::this_thread::sleep_for(1s);
            }
            return false;
        };
        BOOST_REQUIRE_MESSAGE(link_up(), ref << ": the link never came up\n" << s.logs());
        std::this_thread::sleep_for(3s);
        // Cut the link: Kythira reconnects and asks to continue.
        cli(ref, "CLIENT KILL TYPE replica");
        BOOST_REQUIRE_MESSAGE(link_up(), ref << ": the link never came back\n" << s.logs());
        std::this_thread::sleep_for(3s);
        stop_writer(ref);
        auto v = s.verify({ref + ":6379"}, 60s);
        BOOST_CHECK_MESSAGE(stack::clean(v), ref << " replica verify:" << refusals(v));
        const auto info = bulk_text(s.call({"INFO", "replication"}));
        BOOST_TEST_MESSAGE(info);
        BOOST_CHECK_EQUAL(s.call({"REPLICAOF", "NO", "ONE"}), "+OK\r\n");
    }
}

BOOST_AUTO_TEST_CASE(replication_out_of_kythira, *boost::unit_test::timeout(900)) {
    if (skipping()) {
        return;
    }
    auto& s = *g_stack;
    seed_kythira(s, 2000);
    for (const std::string ref : {"redis", "valkey"}) {
        BOOST_TEST_MESSAGE(ref << " replicates Kythira");
        cli(ref, "FLUSHALL");
        cli(ref, "CONFIG SET masteruser ops");
        cli(ref, "CONFIG SET masterauth ops-secret");
        kythira_writer writer(s.port());
        cli(ref, "REPLICAOF kv1 6379");
        const auto link_up = [&] {
            for (int i = 0; i < 120; ++i) {
                if (master_link_up(cli(ref, "INFO replication"))) {
                    return true;
                }
                std::this_thread::sleep_for(1s);
            }
            return false;
        };
        BOOST_REQUIRE_MESSAGE(link_up(), ref << ": the link never came up\n" << s.logs());
        std::this_thread::sleep_for(3s);
        // Cut the link from the replica's side: it reconnects with PSYNC.
        cli(ref, "CLIENT KILL TYPE master");
        BOOST_REQUIRE_MESSAGE(link_up(), ref << ": the link never came back\n" << s.logs());
        std::this_thread::sleep_for(3s);
        writer.stop();
        auto v = s.verify({ref + ":6379"}, 60s);
        BOOST_CHECK_MESSAGE(stack::clean(v), ref << " replica verify:" << refusals(v));
        cli(ref, "REPLICAOF NO ONE");
    }
}

// ── bulk copy ───────────────────────────────────────────────────────────────

BOOST_AUTO_TEST_CASE(bulk_copy_into_kythira, *boost::unit_test::timeout(1200)) {
    if (skipping()) {
        return;
    }
    auto& s = *g_stack;
    for (const std::string ref : {"redis", "valkey"}) {
        BOOST_TEST_MESSAGE("copy from " << ref << " under writes");
        s.flush_kythira();
        seed(ref, 4000);
        start_writer(ref);
        // Paced so the faults land mid-copy; keyspace notifications turned
        // on for the copy give the final pass the changed keys.
        const auto id =
            kythira::parse_resp2_reply(s.call({"KYTHIRA.MIGRATE", "FROM", ref + ":6379", "NOTIFY",
                                               "enable", "RATE", "4000", "COUNT", "200"}))
                ->_text;
        BOOST_REQUIRE_MESSAGE(id.starts_with("copy-in"), "FROM: " << id);
        if (ref == "redis") {
            std::this_thread::sleep_for(2s);
            // The source connection is cut: the walk retries and goes on.
            cli(ref, "CLIENT KILL TYPE normal SKIPME yes");
        }
        auto j = s.wait_job(id, 900s);
        stop_writer(ref);
        BOOST_REQUIRE_MESSAGE(state(j) == "done", ref << " copy: " << state(j) << refusals(j));
        // The writes after the final pass: a catch-up copy, then verify.
        auto c =
            s.tree({"KYTHIRA.MIGRATE", "FROM", ref + ":6379", "ON-CONFLICT", "replace", "WAIT"});
        BOOST_REQUIRE_EQUAL(state(c), "done");
        auto v = s.verify({ref + ":6379"});
        BOOST_CHECK_MESSAGE(stack::clean(v), ref << " copy verify:" << refusals(v));
    }

    BOOST_TEST_MESSAGE("copy from a user without DUMP (type by type)");
    s.flush_kythira();
    seed("redis", 2000);
    auto j = s.tree({"KYTHIRA.MIGRATE", "FROM", "redis:6379", "USER", "nodump", "PASSWORD-ENV",
                     "KYTHIRA_MIGRATE_NODUMP", "WAIT"});
    BOOST_REQUIRE_MESSAGE(state(j) == "done", "fallback copy: " << state(j) << refusals(j));
    BOOST_CHECK_GT(count(j, "keys-fallback"), 0);
    auto v = s.verify({"redis:6379"});
    BOOST_CHECK_MESSAGE(stack::clean(v), "fallback copy verify:" << refusals(v));

    BOOST_TEST_MESSAGE("copy from the Redis cluster");
    s.flush_kythira();
    for (const auto* n : {"rc1", "rc2", "rc3"}) {
        cli(n, "FLUSHALL");
    }
    sh("rc1", seed_script(1000, true));
    j = s.tree({"KYTHIRA.MIGRATE", "FROM", "rc1:6379", "WAIT"});
    BOOST_REQUIRE_MESSAGE(state(j) == "done", "cluster copy: " << state(j) << refusals(j));
    v = s.verify({"rc1:6379"});
    BOOST_CHECK_MESSAGE(stack::clean(v), "cluster copy verify:" << refusals(v));
}

BOOST_AUTO_TEST_CASE(bulk_copy_out_of_kythira, *boost::unit_test::timeout(900)) {
    if (skipping()) {
        return;
    }
    auto& s = *g_stack;
    seed_kythira(s, 2000);
    for (const std::string ref : {"redis", "valkey"}) {
        BOOST_TEST_MESSAGE("copy to " << ref << " under writes");
        cli(ref, "FLUSHALL");
        {
            kythira_writer writer(s.port());
            auto j = s.tree({"KYTHIRA.MIGRATE", "TO", ref + ":6379", "WAIT"});
            BOOST_REQUIRE_MESSAGE(state(j) == "done", ref << " copy: " << state(j) << refusals(j));
        }
        auto c = s.tree({"KYTHIRA.MIGRATE", "TO", ref + ":6379", "ON-CONFLICT", "replace", "WAIT"});
        BOOST_REQUIRE_EQUAL(state(c), "done");
        auto v = s.verify({ref + ":6379"});
        BOOST_CHECK_MESSAGE(stack::clean(v), ref << " copy-out verify:" << refusals(v));
    }

    BOOST_TEST_MESSAGE("copy to a user without RESTORE (type by type)");
    cli("redis", "FLUSHALL");
    auto j = s.tree({"KYTHIRA.MIGRATE", "TO", "redis:6379", "USER", "nodump", "PASSWORD-ENV",
                     "KYTHIRA_MIGRATE_NODUMP", "WAIT"});
    BOOST_REQUIRE_MESSAGE(state(j) == "done", "fallback copy-out: " << state(j) << refusals(j));
    BOOST_CHECK_GT(count(j, "keys-fallback"), 0);
    auto v = s.verify({"redis:6379"});
    BOOST_CHECK_MESSAGE(stack::clean(v), "fallback copy-out verify:" << refusals(v));

    BOOST_TEST_MESSAGE("copy to the Redis cluster");
    for (const auto* n : {"rc1", "rc2", "rc3"}) {
        cli(n, "FLUSHALL");
    }
    j = s.tree({"KYTHIRA.MIGRATE", "TO", "rc1:6379", "WAIT"});
    BOOST_REQUIRE_MESSAGE(state(j) == "done", "cluster copy-out: " << state(j) << refusals(j));
    v = s.verify({"rc1:6379"});
    BOOST_CHECK_MESSAGE(stack::clean(v), "cluster copy-out verify:" << refusals(v));
}

// ── round trips ─────────────────────────────────────────────────────────────

BOOST_AUTO_TEST_CASE(round_trips_keep_dump_bytes, *boost::unit_test::timeout(900)) {
    if (skipping()) {
        return;
    }
    auto& s = *g_stack;
    seed("redis", 2000);
    cli("redis", "SELECT 0");
    sh("redis", "redis-cli -n 3 FLUSHDB >/dev/null");  // Kythira holds database 0
    const auto original = dump_listing("redis");
    BOOST_REQUIRE(!original.empty());

    BOOST_TEST_MESSAGE("by bulk copy");
    s.flush_kythira();
    BOOST_REQUIRE_EQUAL(state(s.tree({"KYTHIRA.MIGRATE", "FROM", "redis:6379", "WAIT"})), "done");
    cli("redis", "FLUSHALL");
    BOOST_REQUIRE_EQUAL(state(s.tree({"KYTHIRA.MIGRATE", "TO", "redis:6379", "WAIT"})), "done");
    {
        const auto got = dump_listing("redis");
        BOOST_CHECK_MESSAGE(got == original, "DUMP bytes differ:" << listing_diff(got, original));
    }

    BOOST_TEST_MESSAGE("by RDB file");
    BOOST_REQUIRE_EQUAL(
        state(s.tree({"KYTHIRA.RDB", "EXPORT", "redis/kythira.rdb", "VERSION", "11", "WAIT"})),
        "done");
    os::checked_exec(os::real_exec, compose_cmd({"--profile", "load", "up", "-d", "redis-load"}));
    for (int i = 0; i < 60; ++i) {
        if (compose({"exec", "-T", "redis-load", "redis-cli", "PING"}).out.starts_with("PONG")) {
            break;
        }
        std::this_thread::sleep_for(1s);
    }
    {
        const auto got = dump_listing("redis-load");
        BOOST_CHECK_MESSAGE(got == original, "DUMP bytes differ:" << listing_diff(got, original));
    }
    compose({"--profile", "load", "rm", "-s", "-f", "redis-load"});

    BOOST_TEST_MESSAGE("by replication");
    cli("redis", "FLUSHALL");
    cli("redis", "CONFIG SET masteruser ops");
    cli("redis", "CONFIG SET masterauth ops-secret");
    cli("redis", "REPLICAOF kv1 6379");
    for (int i = 0; i < 120 && !master_link_up(cli("redis", "INFO replication")); ++i) {
        std::this_thread::sleep_for(1s);
    }
    std::this_thread::sleep_for(2s);
    {
        const auto got = dump_listing("redis");
        BOOST_CHECK_MESSAGE(got == original, "DUMP bytes differ:" << listing_diff(got, original));
    }
    cli("redis", "REPLICAOF NO ONE");
}

// ── faults: the last case, since the killed node stays down ─────────────────

BOOST_AUTO_TEST_CASE(a_worker_and_a_data_node_die_mid_job, *boost::unit_test::timeout(1200)) {
    if (skipping()) {
        return;
    }
    auto& s = *g_stack;
    s.flush_kythira();
    seed("redis", 4000);
    seed("valkey", 4000);
    cli("redis", "SAVE");
    sh("redis", "chmod 0644 /data/dump.rdb");
    // The import runs on kv1 (the file is there), the copy on kv2.
    const auto import_id =
        kythira::parse_resp2_reply(s.call({"KYTHIRA.RDB", "IMPORT", "redis/dump.rdb", "DB", "0"}))
            ->_text;
    std::string copy_id;
    {
        resp_client kv2(s.port2());
        copy_id = kythira::parse_resp2_reply(kv2.call({"KYTHIRA.MIGRATE", "FROM", "valkey:6379",
                                                       "RATE", "4000", "COUNT", "200"}))
                      ->_text;
    }
    BOOST_REQUIRE_MESSAGE(copy_id.starts_with("copy-in"), "FROM: " << copy_id);
    std::this_thread::sleep_for(3s);
    BOOST_TEST_MESSAGE("kill kv2 for good");
    os::checked_exec(os::real_exec, compose_cmd({"kill", "kv2"}));

    auto i = s.wait_job(import_id, 600s);
    BOOST_REQUIRE_MESSAGE(state(i) == "done", "import: " << state(i) << refusals(i) << "\n"
                                                         << s.logs());
    auto c = s.wait_job(copy_id, 900s);
    BOOST_REQUIRE_MESSAGE(state(c) == "done", "copy: " << state(c) << refusals(c) << "\n"
                                                       << s.logs());
    const auto owner = field(c, "lease-owner");
    BOOST_TEST_MESSAGE("the copy finished on " << (owner ? owner->_text : "?"));
    // Both datasets hold the same names, values and expiry deadlines
    // (seed_deadline_ms), so Kythira matches Valkey whichever job wrote
    // a key last: after the kill, the import can land a key after the
    // copy did.
    auto v = s.verify({"valkey:6379"});
    BOOST_CHECK_MESSAGE(stack::clean(v), "after the faults:" << refusals(v));
}

BOOST_AUTO_TEST_SUITE_END()
