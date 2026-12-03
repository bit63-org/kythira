// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// The replicated ACL on a running cluster (.kiro/specs/redis-general-data-types/
/// task 31, design Component 15, Requirement 33): the ACL file imported
/// into an empty catalog once, ACL SETUSER/DELUSER/LOAD/SAVE applied by
/// every node before the reply, connections that see a change at their
/// next command, ACL LOG, and the move from the file to the catalog and
/// back.

#define BOOST_TEST_MODULE redis_acl_replicated_test
#include <boost/test/unit_test.hpp>

#include "multi_raft_test_fabric.hpp"

#include <raft/console_logger.hpp>
#include <raft/future_default.hpp>
#include <raft/metrics.hpp>
#include <raft/multi_raft_impl.hpp>
#include <raft/persistence.hpp>

#include <kythira/redis/redis_catalog_group.hpp>
#include <kythira/redis/redis_gateway_impl.hpp>
#include <kythira/redis/redis_kv_state_machine.hpp>

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
#include <folly/init/Init.h>
#endif

#include <boost/asio.hpp>

#include <unistd.h>

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <memory>
#include <optional>
#include <sstream>
#include <string>
#include <thread>
#include <tuple>
#include <vector>

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
namespace {
struct folly_init_fixture {
    folly_init_fixture() {
        int argc = 1;
        char* argv_data[] = {const_cast<char*>("redis_acl_replicated_test"), nullptr};
        char** argv = argv_data;
        _init = std::make_unique<folly::Init>(&argc, &argv);
    }
    std::unique_ptr<folly::Init> _init;
};
}  // namespace
BOOST_GLOBAL_FIXTURE(folly_init_fixture);
#endif

using namespace std::chrono_literals;
namespace {

using kythira::testing::fabric_client;
using kythira::testing::fabric_server;
using kythira::testing::message_fabric;

using key_type = std::string;
using group_id_type = std::uint64_t;
using node_id_t = std::uint64_t;

struct host_types {
    using future_type = kythira::future_default<std::vector<std::byte>>;
    using promise_type = kythira::promise_default<std::vector<std::byte>>;
    using try_type = kythira::try_default<std::vector<std::byte>>;
    using node_id_type = std::uint64_t;
    using term_id_type = std::uint64_t;
    using log_index_type = std::uint64_t;
    using group_id_type = std::uint64_t;
    using serialized_data_type = std::vector<std::byte>;
    using serializer_type = kythira::json_rpc_serializer<serialized_data_type>;
    using network_client_type = fabric_client;
    using network_server_type = fabric_server;
    using persistence_engine_type =
        kythira::memory_persistence_engine<node_id_type, term_id_type, log_index_type>;
    using logger_type = kythira::console_logger;
    using metrics_type = kythira::noop_metrics;
    using membership_manager_type = kythira::default_membership_manager<node_id_type>;
    using state_machine_type = kythira::redis_kv_state_machine<log_index_type>;
    using configuration_type = kythira::raft_configuration;
    using log_entry_type = kythira::log_entry<term_id_type, log_index_type>;
    using cluster_configuration_type = kythira::cluster_configuration<node_id_type>;
    using snapshot_type = kythira::snapshot<node_id_type, term_id_type, log_index_type>;
    using request_vote_request_type =
        kythira::request_vote_request<node_id_type, term_id_type, log_index_type, group_id_type>;
    using request_vote_response_type = kythira::request_vote_response<term_id_type, group_id_type>;
    using append_entries_request_type =
        kythira::append_entries_request<node_id_type, term_id_type, log_index_type, log_entry_type,
                                        group_id_type>;
    using append_entries_response_type =
        kythira::append_entries_response<term_id_type, log_index_type, group_id_type>;
    using install_snapshot_request_type =
        kythira::install_snapshot_request<node_id_type, term_id_type, log_index_type,
                                          group_id_type>;
    using install_snapshot_response_type =
        kythira::install_snapshot_response<term_id_type, group_id_type>;
};

using host_type = kythira::multi_raft<host_types, key_type, group_id_type>;
using config_type = kythira::multi_raft_config<host_types, key_type, group_id_type>;
using descriptor_type = kythira::shard_descriptor<group_id_type, key_type, node_id_t>;
using gateway_type =
    kythira::redis_gateway<host_type, kythira::console_logger, kythira::noop_metrics>;

namespace cat = kythira::redis_catalog;
using catalog_types =
    cat::group_types<node_id_t, fabric_client, fabric_server, host_types::persistence_engine_type>;
using catalog_type = cat::catalog_group_impl<catalog_types>;
constexpr group_id_type k_catalog_group = 999;

constexpr std::uint32_t k_kdf_iters = 1000;
constexpr node_id_t k_nodes = 3;

auto user_line(const std::string& name, const std::string& rest) -> std::string {
    return "user " + name + " " + kythira::redis_acl::hash_secret(name + "-secret", k_kdf_iters) +
           " " + rest + "\n";
}

/// `chat` reaches only `chat:*` channels; `quiet` may not use @pubsub.
/// The internal user, which each daemon makes from its secret.
auto internal_line() -> std::string {
    return "user kythira-internal " +
           kythira::redis_acl::hash_secret("internal-secret", k_kdf_iters) + " read_write *\n";
}

/// `ops` administers; `chat` reads and reaches only `chat:*` channels.
auto acl_text() -> std::string {
    return user_line("ops", "admin * allchannels") + user_line("farm", "read_write * allchannels") +
           user_line("chat", "read_only * &chat:*") + internal_line();
}

auto encode(const std::vector<std::string>& argv) -> std::string {
    std::string out = "*" + std::to_string(argv.size()) + "\r\n";
    for (const auto& a : argv) {
        out += "$" + std::to_string(a.size()) + "\r\n" + a + "\r\n";
    }
    return out;
}

class resp_client {
public:
    explicit resp_client(std::uint16_t port) : _socket(_io) {
        _socket.connect({boost::asio::ip::make_address("127.0.0.1"), port});
        _socket.non_blocking(true);
    }

    auto send(const std::vector<std::string>& argv) -> void {
        _socket.non_blocking(false);
        boost::asio::write(_socket, boost::asio::buffer(encode(argv)));
        _socket.non_blocking(true);
    }

    /// The next reply or push, or nullopt after `wait`; throws once the
    /// server has closed the connection.
    auto read(std::chrono::milliseconds wait = 5s) -> std::optional<std::string> {
        const auto deadline = std::chrono::steady_clock::now() + wait;
        std::size_t len = 0;
        while ((len = kythira::resp_reply_length(_buffer)) == 0) {
            std::array<char, 65536> chunk{};
            boost::system::error_code ec;
            const auto n = _socket.read_some(boost::asio::buffer(chunk), ec);
            if (ec == boost::asio::error::would_block) {
                if (std::chrono::steady_clock::now() >= deadline) {
                    return std::nullopt;
                }
                std::this_thread::sleep_for(5ms);
                continue;
            }
            if (ec) {
                throw std::runtime_error("connection closed: " + ec.message());
            }
            _buffer.append(chunk.data(), n);
        }
        auto reply = _buffer.substr(0, len);
        _buffer.erase(0, len);
        return reply;
    }

    auto call(const std::vector<std::string>& argv) -> std::string {
        send(argv);
        auto r = read(10s);
        if (!r) {
            throw std::runtime_error("no reply to " + argv.front());
        }
        return *r;
    }

    /// Whether the server closes the connection within `wait`.
    auto closed_within(std::chrono::milliseconds wait) -> bool {
        const auto deadline = std::chrono::steady_clock::now() + wait;
        while (std::chrono::steady_clock::now() < deadline) {
            try {
                (void)read(100ms);
            } catch (const std::runtime_error&) {
                return true;
            }
        }
        return false;
    }

private:
    boost::asio::io_context _io;
    boost::asio::ip::tcp::socket _socket;
    std::string _buffer;
};

auto bulk(const std::string& s) -> std::string {
    return "$" + std::to_string(s.size()) + "\r\n" + s + "\r\n";
}

auto arr(std::initializer_list<std::string> elems) -> std::string {
    std::string out = "*" + std::to_string(elems.size()) + "\r\n";
    for (const auto& e : elems) {
        out += e;
    }
    return out;
}

/// A file in the temp directory, removed at the end of the test.
class temp_file {
public:
    explicit temp_file(const std::string& text) {
        static std::atomic<int> counter{0};
        _path = (std::filesystem::temp_directory_path() /
                 ("kythira-acl-" + std::to_string(::getpid()) + "-" +
                  std::to_string(counter.fetch_add(1)) + ".acl"))
                    .string();
        write(text);
    }
    ~temp_file() {
        std::error_code ec;
        std::filesystem::remove(_path, ec);
    }
    temp_file(const temp_file&) = delete;
    auto operator=(const temp_file&) -> temp_file& = delete;

    void write(const std::string& text) const {
        std::ofstream out(_path, std::ios::binary | std::ios::trunc);
        out << text;
    }
    [[nodiscard]] auto read() const -> std::string {
        std::ifstream in(_path, std::ios::binary);
        std::ostringstream text;
        text << in.rdbuf();
        return text.str();
    }
    [[nodiscard]] auto path() const -> const std::string& { return _path; }

private:
    std::string _path;
};

struct options {
    /// The users come from the catalog (KYTHIRA_REDIS_ACL_MODE=catalog);
    /// false is file mode, the ACL file the table.
    bool replicated_acl = true;
    std::string acl_file;
    /// The table each node starts with, the internal user added; empty is
    /// acl_text().
    std::string table;
};

/// Three data nodes with co-located gateways, two data groups and a
/// catalog replica on each node. Every gateway has its own ACL table,
/// loaded from the same text, as each daemon reads its own copy of the
/// file.
class cluster {
public:
    explicit cluster(const options& opt) {
        for (node_id_t id = 1; id <= k_nodes; ++id) {
            _acls.push_back(std::make_unique<kythira::redis_acl>());
            _acls.back()->reload(opt.table.empty() ? acl_text() : opt.table + internal_line());
        }
        for (node_id_t id = 1; id <= k_nodes; ++id) {
            _hosts.push_back(std::make_unique<host_type>(make_config(id)));
            for (const auto& d : founding_groups()) {
                _hosts.back()->create_group(d);
            }
        }
        for (auto& h : _hosts) {
            h->start();
        }
        for (node_id_t id = 1; id <= k_nodes; ++id) {
            cat::group_options o;
            o._election_timeout_min = 300ms;
            o._election_timeout_max = 600ms;
            o._heartbeat_interval = 50ms;
            o._log_level = kythira::log_level::warning;
            _catalogs.push_back(std::make_shared<catalog_type>(
                id, k_catalog_group, fabric_client{_catalog_fabric, id},
                fabric_server{_catalog_fabric, id},
                [](std::uint64_t) { return host_types::persistence_engine_type{}; },
                [](std::uint64_t) -> std::optional<descriptor_type> { return std::nullopt; }, o));
            _catalogs.back()->start();
        }
        for (node_id_t id = 1; id <= k_nodes; ++id) {
            kythira::redis_gateway_config cfg;
            cfg._listen = "127.0.0.1:0";
            cfg._internal_secret = "internal-secret";
            cfg._io_threads = 1;
            cfg._worker_threads = 4;
            cfg._command_timeout = 2000ms;
            cfg._allow_plaintext_forwarding = true;
            cfg._immutable_values = false;
            cfg._pubsub = true;
            cfg._replicated_acl = opt.replicated_acl;
            cfg._acl_file = opt.acl_file;
            cfg._acl_hash_iterations = k_kdf_iters;
            {
                cfg._catalog = _catalogs[id - 1];
                cfg._catalog_peers = [this, id] {
                    std::vector<std::string> out;
                    for (node_id_t other = 1; other <= k_nodes; ++other) {
                        if (other != id) {
                            out.push_back("127.0.0.1:" + std::to_string(port(other)));
                        }
                    }
                    return out;
                };
            }
            _gateways.push_back(std::make_unique<gateway_type>(
                *_hosts[id - 1], *_acls[id - 1], _logger, _metrics, cfg,
                [this](const node_id_t& to) -> std::optional<std::string> {
                    if (to < 1 || to > _gateways.size() || !_gateways[to - 1]) {
                        return std::nullopt;
                    }
                    return "127.0.0.1:" + std::to_string(_gateways[to - 1]->port());
                }));
        }
        for (auto& g : _gateways) {
            g->start();
        }
        _running = true;
        for (std::size_t i = 0; i < _hosts.size(); ++i) {
            _drivers.emplace_back([this, p = _hosts[i].get(),
                                   c = i < _catalogs.size() ? _catalogs[i].get() : nullptr] {
                while (_running.load()) {
                    p->tick();
                    if (c != nullptr) {
                        c->tick();
                    }
                    std::this_thread::sleep_for(5ms);
                }
            });
        }
        BOOST_REQUIRE(await([&] { return leader_of(1) != 0 && leader_of(2) != 0; }, 20s));
        {
            auto ops = client(1, "ops");
            std::string r;
            for (int attempt = 0; attempt < 50 && r != "+OK\r\n"; ++attempt) {
                r = ops->call({"KYTHIRA.FORMAT", "UPGRADE",
                               std::to_string(kythira::redis_catalog::k_redis_catalog_level)});
                if (r != "+OK\r\n") {
                    std::this_thread::sleep_for(100ms);
                }
            }
            BOOST_REQUIRE_EQUAL(r, "+OK\r\n");
        }
    }

    ~cluster() {
        _running = false;
        for (auto& t : _drivers) {
            t.join();
        }
        for (auto& g : _gateways) {
            g->stop();
        }
        for (auto& c : _catalogs) {
            c->stop();
        }
        for (auto& h : _hosts) {
            h->stop();
        }
    }

    cluster(const cluster&) = delete;
    auto operator=(const cluster&) -> cluster& = delete;

    [[nodiscard]] auto port(node_id_t id) -> std::uint16_t { return _gateways.at(id - 1)->port(); }

    [[nodiscard]] auto leader_of(group_id_type g) -> node_id_t {
        for (node_id_t id = 1; id <= k_nodes; ++id) {
            auto* n = _hosts[id - 1]->group_node(g);
            if (n != nullptr && n->is_leader()) {
                return id;
            }
        }
        return 0;
    }

    auto await(const std::function<bool()>& f, std::chrono::milliseconds budget) -> bool {
        const auto deadline = std::chrono::steady_clock::now() + budget;
        while (std::chrono::steady_clock::now() < deadline) {
            if (f()) {
                return true;
            }
            std::this_thread::sleep_for(20ms);
        }
        return f();
    }

    auto client(node_id_t id, const std::string& user = "farm") -> std::unique_ptr<resp_client> {
        auto c = std::make_unique<resp_client>(port(id));
        BOOST_REQUIRE_EQUAL(c->call({"AUTH", user, user + "-secret"}), "+OK\r\n");
        return c;
    }

    auto info(node_id_t id, const std::string& field) -> long {
        auto ops = client(id, "ops");
        const auto text = ops->call({"INFO"});
        const auto at = text.find(field + ":");
        if (at == std::string::npos) {
            return -1;
        }
        return std::stol(text.substr(at + field.size() + 1));
    }

    /// Node `id`'s own table.
    auto acl(node_id_t id) -> kythira::redis_acl& { return *_acls.at(id - 1); }

    /// Waits until every node's catalog says the first start's import ran.
    auto await_import() -> bool {
        return await(
            [&] {
                for (node_id_t id = 1; id <= k_nodes; ++id) {
                    maintain();
                    auto ops = client(id, "ops");
                    if (ops->call({"KYTHIRA.CATALOG", "GET", "kythira-acl-imported"}) !=
                        bulk("1")) {
                        return false;
                    }
                }
                return true;
            },
            20s);
    }

    /// Runs every gateway's expiry and eviction pass now.
    void maintain() {
        for (auto& g : _gateways) {
            (void)g->run_maintenance();
        }
    }

private:
    static auto founding_groups() -> std::vector<descriptor_type> {
        const std::vector<node_id_t> voters{1, 2, 3};
        return {
            descriptor_type{._group_id = 1,
                            ._range = kythira::shard_range<key_type>{._start = std::nullopt,
                                                                     ._end = key_type{"m"}},
                            ._epoch = kythira::shard_epoch{},
                            ._voters = voters},
            descriptor_type{._group_id = 2,
                            ._range = kythira::shard_range<key_type>{._start = key_type{"m"},
                                                                     ._end = std::nullopt},
                            ._epoch = kythira::shard_epoch{},
                            ._voters = voters},
        };
    }

    auto make_config(node_id_t id) -> config_type {
        config_type cfg{
            .node_id = id,
            .network_client = fabric_client{_fabric, id},
            .network_server = fabric_server{_fabric, id},
            .store_factory =
                [](const group_id_type&) { return host_types::persistence_engine_type{}; },
        };
        cfg.config._election_timeout_min = 300ms;
        cfg.config._election_timeout_max = 600ms;
        cfg.config._heartbeat_interval = 50ms;
        cfg.hibernation = kythira::hibernation_mode::off;
        cfg.executor_stripes = 2;
        cfg.automatic_split_merge_enabled = false;
        cfg.partitioner = kythira::make_partitioner<key_type>(kythira::redis_kv_partitioner{});
        cfg.logger_factory = [](const group_id_type&) {
            return kythira::console_logger{kythira::log_level::warning};
        };
        return cfg;
    }

    message_fabric _fabric{8};
    message_fabric _catalog_fabric{4};
    std::vector<std::shared_ptr<catalog_type>> _catalogs;
    std::vector<std::unique_ptr<kythira::redis_acl>> _acls;
    kythira::console_logger _logger{kythira::log_level::warning};
    kythira::noop_metrics _metrics;
    std::vector<std::unique_ptr<host_type>> _hosts;
    std::vector<std::unique_ptr<gateway_type>> _gateways;
    std::vector<std::thread> _drivers;
    std::atomic<bool> _running{false};
};

auto starts(const std::string& reply, std::string_view prefix) -> bool {
    return reply.starts_with(prefix);
}

auto has(const std::string& reply, std::string_view part) -> bool {
    return reply.find(part) != std::string::npos;
}

/// Whether `user` logs in with `password` on node `id`.
auto logs_in(cluster& c, node_id_t id, const std::string& user, const std::string& password)
    -> bool {
    resp_client cl(c.port(id));
    return cl.call({"AUTH", user, password}) == "+OK\r\n";
}

}  // namespace

BOOST_AUTO_TEST_CASE(acl_changes_reach_every_node_before_the_reply,
                     *boost::unit_test::timeout(180)) {
    const temp_file file(acl_text());
    cluster c(options{.replicated_acl = true, .acl_file = file.path()});
    // The first start imports the file into the empty catalog.
    BOOST_REQUIRE(c.await_import());
    auto ops = c.client(1, "ops");
    auto farm2 = c.client(2, "farm");

    // SETUSER on node 1 is in force on every node when it replies.
    BOOST_CHECK_EQUAL(ops->call({"ACL", "SETUSER", "app", "on", ">pw", "~app:*", "+@all"}),
                      "+OK\r\n");
    for (node_id_t id = 1; id <= k_nodes; ++id) {
        resp_client app(c.port(id));
        BOOST_REQUIRE_EQUAL(app.call({"AUTH", "app", "pw"}), "+OK\r\n");
        BOOST_CHECK_EQUAL(app.call({"SET", "app:1", "v"}), "+OK\r\n");
        BOOST_CHECK(starts(app.call({"SET", "other", "v"}), "-NOPERM"));
    }
    auto ops3 = c.client(3, "ops");
    BOOST_CHECK_EQUAL(ops3->call({"ACL", "USERS"}),
                      arr({bulk("app"), bulk("chat"), bulk("farm"), bulk("ops")}));
    const auto getuser = ops3->call({"ACL", "GETUSER", "app"});
    BOOST_CHECK(has(getuser, "~app:*"));
    BOOST_CHECK(has(getuser, "+@all"));
    BOOST_CHECK(has(ops3->call({"ACL", "LIST"}), "user app "));
    // RESP3 gets GETUSER and ACL LOG as maps.
    BOOST_REQUIRE(starts(ops3->call({"HELLO", "3"}), "%"));
    BOOST_CHECK(starts(ops3->call({"ACL", "GETUSER", "app"}), "%6\r\n$5\r\nflags\r\n"));
    BOOST_REQUIRE(starts(ops3->call({"HELLO", "2"}), "*"));

    // A connection authenticated before the change sees it at its next
    // command: disabled, it must log in again; enabled, the password still
    // works.
    BOOST_CHECK_EQUAL(ops->call({"ACL", "SETUSER", "farm", "off"}), "+OK\r\n");
    BOOST_CHECK(starts(farm2->call({"GET", "k"}), "-NOAUTH"));
    BOOST_CHECK(!logs_in(c, 3, "farm", "farm-secret"));
    BOOST_CHECK_EQUAL(ops->call({"ACL", "SETUSER", "farm", "on"}), "+OK\r\n");
    BOOST_CHECK(logs_in(c, 2, "farm", "farm-secret"));

    // DELUSER, and the failed login is in node 3's ACL LOG.
    BOOST_CHECK_EQUAL(ops->call({"ACL", "DELUSER", "app", "nosuch"}), ":1\r\n");
    BOOST_CHECK(!logs_in(c, 3, "app", "pw"));
    const auto log = ops3->call({"ACL", "LOG", "1"});
    BOOST_CHECK(has(log, bulk("auth")));
    BOOST_CHECK(has(log, bulk("app")));
    BOOST_CHECK_EQUAL(ops3->call({"ACL", "LOG", "RESET"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(ops3->call({"ACL", "LOG"}), "*0\r\n");

    // A changed file alone changes nothing: the catalog is the table.
    file.write(acl_text() + user_line("late", "read_only *"));
    c.maintain();
    BOOST_CHECK(!logs_in(c, 1, "late", "late-secret"));
    // ACL LOAD replaces the catalog's users with the file's.
    BOOST_CHECK_EQUAL(ops->call({"ACL", "SETUSER", "gone", "on", ">gpw", "~*", "+@all"}),
                      "+OK\r\n");
    BOOST_CHECK_EQUAL(ops->call({"ACL", "LOAD"}), "+OK\r\n");
    BOOST_CHECK(logs_in(c, 2, "late", "late-secret"));
    BOOST_CHECK(!logs_in(c, 2, "gone", "gpw"));
    BOOST_CHECK_EQUAL(ops3->call({"ACL", "USERS"}),
                      arr({bulk("chat"), bulk("farm"), bulk("late"), bulk("ops")}));

    // ACL SAVE writes the catalog's users, not the internal one, as a file
    // that parses back.
    BOOST_CHECK_EQUAL(ops->call({"ACL", "SETUSER", "app2", "on", ">pw2", "~*", "+@all"}),
                      "+OK\r\n");
    BOOST_CHECK_EQUAL(ops3->call({"ACL", "SAVE"}), "+OK\r\n");
    const auto saved = kythira::redis_acl::parse(file.read());
    BOOST_CHECK_EQUAL(saved.size(), 5U);
    for (const auto& u : saved) {
        BOOST_CHECK_NE(u._name, "kythira-internal");
        if (u._name == "app2") {
            BOOST_CHECK(kythira::redis_acl::verify_secret(u._secret, "pw2"));
        }
    }

    // What a non-admin may and may not do.
    auto farm = c.client(1, "farm");
    BOOST_CHECK_EQUAL(farm->call({"ACL", "WHOAMI"}), bulk("farm"));
    BOOST_CHECK_EQUAL(farm->call({"ACL", "GENPASS", "8"}).size(),
                      std::string("$2\r\nab\r\n").size());
    BOOST_CHECK(starts(farm->call({"ACL", "USERS"}), "-NOPERM"));
    BOOST_CHECK(starts(farm->call({"ACL", "SETUSER", "x", "on"}), "-NOPERM"));
    // The refusals.
    BOOST_CHECK(has(ops->call({"ACL", "SETUSER", "kythira-internal", "on"}), "cannot be changed"));
    BOOST_CHECK(starts(ops->call({"ACL", "GETUSER", "kythira-internal"}), "$-1"));
    BOOST_CHECK(
        has(ops->call({"ACL", "SETUSER", "y",
                       "#30c952fab122c3f9759f02a6d95c3758b246b4fee239957b2d4fee46e26170c4"}),
            "weaker"));
    BOOST_CHECK(has(ops->call({"ACL", "SETUSER", "y", "(~x +get)"}), "selectors"));
    // DRYRUN answers as the user would be answered.
    BOOST_CHECK_EQUAL(ops->call({"ACL", "DRYRUN", "chat", "SET", "k", "v"}),
                      bulk("User chat has no permissions to run the 'set' command"));
    BOOST_CHECK_EQUAL(ops->call({"ACL", "DRYRUN", "farm", "GET", "k"}), "+OK\r\n");
}

BOOST_AUTO_TEST_CASE(a_saved_catalog_runs_a_file_mode_cluster, *boost::unit_test::timeout(180)) {
    const temp_file file(acl_text());
    {
        cluster c(options{.replicated_acl = true, .acl_file = file.path()});
        BOOST_REQUIRE(c.await_import());
        auto ops = c.client(1, "ops");
        BOOST_REQUIRE_EQUAL(ops->call({"ACL", "SETUSER", "app", "on", ">pw", "~*", "+@all"}),
                            "+OK\r\n");
        BOOST_REQUIRE_EQUAL(ops->call({"ACL", "SAVE"}), "+OK\r\n");
    }
    // The way back: each node reads the saved file, and the changes that
    // need the catalog are refused.
    cluster c(options{.replicated_acl = false, .acl_file = file.path(), .table = file.read()});
    BOOST_CHECK(logs_in(c, 2, "app", "pw"));
    auto ops = c.client(1, "ops");
    BOOST_CHECK(has(ops->call({"ACL", "SETUSER", "x", "on"}), "needs the replicated ACL"));
    BOOST_CHECK(has(ops->call({"ACL", "DELUSER", "app"}), "needs the replicated ACL"));
    BOOST_CHECK_EQUAL(ops->call({"ACL", "USERS"}),
                      arr({bulk("app"), bulk("chat"), bulk("farm"), bulk("ops")}));
    // File mode's ACL LOAD reads the node's own file again; the other
    // nodes keep theirs until they load it too.
    file.write(file.read() + user_line("late", "read_only *"));
    BOOST_CHECK_EQUAL(ops->call({"ACL", "LOAD"}), "+OK\r\n");
    BOOST_CHECK(logs_in(c, 1, "late", "late-secret"));
    BOOST_CHECK(!logs_in(c, 2, "late", "late-secret"));
    BOOST_CHECK(c.client(1, "ops") != nullptr);  // the internal user and ops survive the reload
}
