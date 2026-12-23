// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The metal module as whole in-process nodes (.kiro/specs/metal-host-
// lifecycle/ task 4b, Requirements 1.5, 2.1, 5.1 and 16.3): kythira_node's
// Beast Raft transport and host, the module stand-alone (metal_node's
// shape), real sockets and real SigV4, and simulated hosts driven to
// service by the leader's workflow engine. Task 5b-2: a boot node apart
// from the data layer over the mutual-TLS boot uplink, its power steps,
// its boot surface, and its sealed last copy across a restart while the
// data layer is down.

#define BOOST_TEST_MODULE metal_module_test
#include <boost/test/unit_test.hpp>

#include "metal_module.hpp"

#include <kythira/metal/metal_signer.hpp>

#include <raft/kythira_node_host.hpp>
#include <raft/node_core.hpp>

#include <boost/asio.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>
#include <boost/json.hpp>

#include "metal_test_pki.hpp"
#include "test_ports.hpp"

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <chrono>
#include <cstdio>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <set>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include <unistd.h>

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
#include <folly/init/Init.h>
#endif

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
namespace {
// The node host runs folly futures, whose singletons abort unless
// folly::Init has completed registration first.
struct folly_init_fixture {
    folly_init_fixture() {
        int argc = 1;
        char* argv_data[] = {const_cast<char*>("metal_module_test"), nullptr};
        char** argv = argv_data;
        init_ = std::make_unique<folly::Init>(&argc, &argv);
    }
    std::unique_ptr<folly::Init> init_;
};
}  // namespace
BOOST_GLOBAL_FIXTURE(folly_init_fixture);
#endif

namespace {

namespace sn = kythira::service_node;
namespace m = kythira::metal;
namespace http = boost::beast::http;
namespace json = boost::json;

using host_type = sn::kythira_node_host;
using module_type = kythira::metal_node::metal_module<host_type>;
using env_map = std::map<std::string, std::string, std::less<>>;

constexpr std::string_view k_key = "AKIAMETALADMIN";
constexpr std::string_view k_secret = "metal-admin-secret";

struct temp_dir {
    std::filesystem::path path;
    temp_dir() {
        path = std::filesystem::temp_directory_path() /
               ("metal_module_test_" + std::to_string(::getpid()) + "_" +
                std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        std::filesystem::create_directories(path);
        std::ofstream(path / "keys") << k_key << " " << k_secret << " 111122223333 admin admin\n";
    }
    ~temp_dir() {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
    temp_dir(const temp_dir&) = delete;
    auto operator=(const temp_dir&) -> temp_dir& = delete;
    temp_dir(temp_dir&&) = delete;
    auto operator=(temp_dir&&) -> temp_dir& = delete;
};

struct reply {
    unsigned status = 0;
    json::object body;
    std::string raw;
};

/// One signed call to `port`, without following a redirect.
auto call_once(std::uint16_t port, std::string_view op, const json::object& in) -> reply {
    const auto host = "127.0.0.1:" + std::to_string(port);
    const auto s = m::sign_api_request(
        op, json::serialize(in),
        {.access_key_id = std::string(k_key), .secret_access_key = std::string(k_secret)},
        "us-east-1", host, std::chrono::system_clock::now());
    boost::asio::io_context io;
    boost::beast::tcp_stream stream(io);
    stream.expires_after(std::chrono::seconds(20));
    boost::system::error_code ec;
    stream.connect(boost::asio::ip::tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), port),
                   ec);
    if (ec) {
        return {};
    }
    http::request<http::string_body> req{http::verb::post, "/", 11};
    for (const auto& [k, v] : s.headers) {
        req.set(k, v);
    }
    req.body() = s.body;
    req.prepare_payload();
    boost::beast::flat_buffer buf;
    http::response<http::string_body> res;
    try {
        http::write(stream, req);
        http::read(stream, buf, res);
    } catch (const boost::system::system_error&) {
        return {};
    }
    (void)stream.socket().shutdown(boost::asio::ip::tcp::socket::shutdown_both, ec);
    reply r;
    r.status = res.result_int();
    r.raw = res.body();
    auto v = json::parse(r.raw, ec);
    if (!ec && v.is_object()) {
        r.body = v.as_object();
    }
    return r;
}

/// The port of "http://127.0.0.1:<port>".
auto port_of(std::string_view url) -> std::uint16_t {
    return static_cast<std::uint16_t>(std::stoi(std::string(url.substr(url.rfind(':') + 1))));
}

/// `call_once`, following redirects to the leader and retrying while no
/// leader is known, until 200 or a client error, or `deadline` passes.
auto call(std::uint16_t port, std::string_view op, const json::object& in,
          std::chrono::seconds deadline = std::chrono::seconds(30)) -> reply {
    const auto end = std::chrono::steady_clock::now() + deadline;
    for (;;) {
        auto r = call_once(port, op, in);
        if (r.status == 307 && r.body.contains("LeaderEndpoint")) {
            r = call_once(port_of(r.body.at("LeaderEndpoint").as_string()), op, in);
        }
        const bool retry = r.status == 0 || r.status == 307 || r.status == 503;
        if (!retry || std::chrono::steady_clock::now() > end) {
            return r;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
}

/// One whole node: transport, host and the module, stand-alone
/// (metal_node's shape).
class node {
public:
    explicit node(env_map env) : _env(std::move(env)) { start(); }
    ~node() { stop(); }
    node(const node&) = delete;
    auto operator=(const node&) -> node& = delete;
    node(node&&) = delete;
    auto operator=(node&&) -> node& = delete;

    void start() {
        const auto lookup = env_fn();
        auto parsed = sn::node_config_from_env(lookup);
        if (const auto* refused = std::get_if<std::string>(&parsed)) {
            BOOST_FAIL(*refused);
        }
        _config = std::get<sn::node_config>(parsed);
        _stack = std::make_unique<sn::kythira_node_stack>(_config);
        _host =
            std::make_unique<host_type>(_config, sn::kythira_node_stack::parse_id(_config.node_id),
                                        _stack->client(), _stack->server());
        sn::module_plan<host_type> plan;
        auto mod = std::make_unique<module_type>(true);
        _module = mod.get();
        plan.modules.push_back(std::move(mod));
        plan.spaces.push_back(sn::group_space::standalone(sn::module_numbers::metal));
        _runner = std::make_unique<sn::node_runner<host_type>>(std::move(plan), _config);
        _runner->start(*_host, lookup);
    }

    void stop() {
        if (_runner) {
            _runner->stop([this] { _stack->shutdown(); });
            _runner.reset();
        }
        _module = nullptr;
        _host.reset();
        _stack.reset();
    }

    [[nodiscard]] auto running() const -> bool { return _module != nullptr; }
    [[nodiscard]] auto port() const -> std::uint16_t { return _module->api_port(); }
    [[nodiscard]] auto module() const -> module_type& { return *_module; }

private:
    env_map _env;
    sn::node_config _config;
    std::unique_ptr<sn::kythira_node_stack> _stack;
    std::unique_ptr<host_type> _host;
    std::unique_ptr<sn::node_runner<host_type>> _runner;
    module_type* _module = nullptr;

    [[nodiscard]] auto env_fn() const -> sn::env_lookup {
        return [this](std::string_view name) -> std::optional<std::string> {
            const auto it = _env.find(name);
            return it == _env.end() ? std::nullopt : std::optional<std::string>(it->second);
        };
    }
};

auto base_env(const temp_dir& dir, const std::string& id, std::uint16_t raft_port,
              std::uint16_t api_port) -> env_map {
    std::filesystem::create_directories(dir.path / id);
    return {
        {"KYTHIRA_NODE_ID", id},
        {"KYTHIRA_NODE_DATA_DIR", (dir.path / id).string()},
        {"KYTHIRA_NODE_RAFT_BIND", "127.0.0.1"},
        {"KYTHIRA_NODE_RAFT_PORT", std::to_string(raft_port)},
        {"KYTHIRA_NODE_INSECURE_PLAINTEXT", "1"},
        {"KYTHIRA_METAL_API_BIND", "127.0.0.1"},
        {"KYTHIRA_METAL_API_PORT", std::to_string(api_port)},
        {"KYTHIRA_METAL_STATIC_KEYS_FILE", (dir.path / "keys").string()},
        {"KYTHIRA_METAL_SIMULATED_HOSTS", "1"},
        {"KYTHIRA_METAL_BOOT_NODE_ID", "bn-1"},
        {"KYTHIRA_METAL_WORKFLOW_INTERVAL_MS", "50"},
        {"KYTHIRA_ELECTION_TIMEOUT_MIN_MS", "150"},
        {"KYTHIRA_ELECTION_TIMEOUT_MAX_MS", "300"},
        {"KYTHIRA_HEARTBEAT_INTERVAL_MS", "40"},
        {"KYTHIRA_LOG_LEVEL", "warning"},
    };
}

/// A three-member cluster on fresh ports; every member is a boot node
/// named bn-1, and whichever leads drives the simulated hosts.
struct cluster {
    temp_dir dir;
    std::vector<std::unique_ptr<node>> nodes;

    explicit cluster(std::size_t n) {
        const auto raft = kythira::testing::free_port_block(static_cast<std::uint16_t>(n));
        const auto api = kythira::testing::free_port_block(static_cast<std::uint16_t>(n));
        std::string peers;
        std::string urls;
        for (std::size_t i = 0; i < n; ++i) {
            const auto id = std::to_string(i + 1);
            peers += (i == 0 ? "" : ",") + id + "=127.0.0.1:" + std::to_string(raft + i);
            urls += (i == 0 ? "" : ",") + id + "=http://127.0.0.1:" + std::to_string(api + i);
        }
        for (std::size_t i = 0; i < n; ++i) {
            auto env = base_env(dir, std::to_string(i + 1), static_cast<std::uint16_t>(raft + i),
                                static_cast<std::uint16_t>(api + i));
            if (n > 1) {
                env["KYTHIRA_NODE_PEERS"] = peers;
                env["KYTHIRA_METAL_PEER_URLS"] = urls;
            }
            nodes.push_back(std::make_unique<node>(std::move(env)));
        }
    }

    /// The member that leads, waiting for one.
    auto leader(std::chrono::seconds deadline = std::chrono::seconds(20)) -> node& {
        const auto end = std::chrono::steady_clock::now() + deadline;
        while (std::chrono::steady_clock::now() < end) {
            for (auto& n : nodes) {
                if (n->running() && n->module().leads()) {
                    return *n;
                }
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        BOOST_FAIL("no registry leader");
        return *nodes.front();
    }

    /// A running member that does not lead, once it has heard from the
    /// leader: until its first heartbeat arrives a fresh follower knows no
    /// leader and answers 503 rather than redirecting.
    auto follower(std::chrono::seconds deadline = std::chrono::seconds(20)) -> node& {
        auto& l = leader();
        const auto end = std::chrono::steady_clock::now() + deadline;
        while (std::chrono::steady_clock::now() < end) {
            for (auto& n : nodes) {
                if (n->running() && n.get() != &l && n->module().knows_leader()) {
                    return *n;
                }
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        BOOST_FAIL("no follower heard from the leader");
        return l;
    }
};

/// The catalog a host needs, then one simulated khold host provisioned.
auto provision_host(std::uint16_t port, std::uint64_t machine) -> std::uint64_t {
    if (machine == 1) {
        auto r = call(port, "PutBootNode",
                      {{"BootNodeId", "bn-1"},
                       {"CertificateFingerprint", std::string(64, 'a')},
                       {"Address", "127.0.0.1"}});
        BOOST_TEST_REQUIRE(r.status == 200U, r.raw);
        r = call(port, "PutImage",
                 {{"Name", "khold-1"},
                  {"Role", "khold"},
                  {"S3Bucket", "images"},
                  {"S3Key", "khold/khold-1.efi"},
                  {"Digest", std::string(64, 'b')},
                  {"Pcr11", std::string(64, 'c')}});
        BOOST_TEST_REQUIRE(r.status == 200U, r.raw);
    }
    auto r = call(port, "RegisterHost",
                  {{"Class", "storage"},
                   {"Role", "khold"},
                   {"Identity",
                    {{"Macs", json::array{"02:00:00:00:01:0" + std::to_string(machine)}},
                     {"Serial", "SIM-" + std::to_string(machine)}}},
                   {"Power", {{"Driver", "simulated"}}},
                   {"ImageId", 1},
                   {"BootNode", "bn-1"},
                   {"ClientToken", "register-" + std::to_string(machine)}});
    BOOST_TEST_REQUIRE(r.status == 200U, r.raw);
    const auto id = r.body.at("HostId").to_number<std::uint64_t>();
    r = call(port, "ProvisionHost", {{"HostId", id}});
    BOOST_TEST_REQUIRE(r.status == 200U, r.raw);
    return id;
}

auto state_of(std::uint16_t port, std::uint64_t id) -> std::string {
    const auto r = call(port, "DescribeHosts", {{"HostIds", json::array{id}}});
    if (r.status != 200U || r.body.at("Hosts").as_array().empty()) {
        return "";
    }
    return std::string(r.body.at("Hosts").as_array().front().at("State").as_string());
}

/// Waits for host `id` to reach `want`, asking through `port` (any member).
auto wait_for(const std::function<std::uint16_t()>& port, std::uint64_t id, std::string_view want,
              std::chrono::seconds deadline = std::chrono::seconds(60)) -> std::string {
    const auto end = std::chrono::steady_clock::now() + deadline;
    std::string last;
    while (std::chrono::steady_clock::now() < end) {
        last = state_of(port(), id);
        if (last == want) {
            return last;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    return last;
}

}  // namespace

BOOST_AUTO_TEST_CASE(one_member_drives_a_simulated_host_to_service_and_keeps_it) {
    cluster c(1);
    auto& n = *c.nodes.front();
    const auto id = provision_host(n.port(), 1);
    BOOST_TEST(wait_for([&] { return n.port(); }, id, "in_service") == "in_service");

    // A retry of the registration with its token answers the first result.
    auto r = call(n.port(), "RegisterHost",
                  {{"Class", "storage"},
                   {"Role", "khold"},
                   {"Identity", {{"Macs", json::array{"02:00:00:00:01:01"}}, {"Serial", "SIM-1"}}},
                   {"Power", {{"Driver", "simulated"}}},
                   {"ImageId", 1},
                   {"BootNode", "bn-1"},
                   {"ClientToken", "register-1"}});
    BOOST_TEST(r.status == 200U, r.raw);
    BOOST_TEST(r.body.at("HostId").to_number<std::uint64_t>() == id);

    // The registry is durable: a restart finds the host where it was.
    n.stop();
    n.start();
    BOOST_TEST(wait_for([&] { return n.port(); }, id, "in_service", std::chrono::seconds(20)) ==
               "in_service");
}

BOOST_AUTO_TEST_CASE(a_follower_redirects_and_a_new_leader_finishes_the_workflow) {
    cluster c(3);
    auto& f = c.follower();
    // A member that does not lead answers 307 with the leader's endpoint.
    const auto direct = call_once(f.port(), "DescribeHosts", {});
    BOOST_TEST_REQUIRE(direct.status == 307U, direct.raw);
    BOOST_TEST(direct.body.at("__type").as_string() == "NotLeaderException");
    BOOST_TEST(port_of(direct.body.at("LeaderEndpoint").as_string()) == c.leader().port());

    const auto first = provision_host(f.port(), 1);
    BOOST_TEST(wait_for([&] { return c.leader().port(); }, first, "in_service") == "in_service");

    // Stop the leader with a second host on its way; whoever leads next
    // picks the workflow up from the committed steps.
    const auto second = provision_host(f.port(), 2);
    c.leader().stop();
    BOOST_TEST(wait_for([&] { return c.leader().port(); }, second, "in_service") == "in_service");
    BOOST_TEST(state_of(c.leader().port(), first) == "in_service");
}

BOOST_AUTO_TEST_CASE(settings_a_member_refuses) {
    temp_dir dir;
    const auto port = kythira::testing::free_port();
    const auto refused = [&](env_map env) -> std::string {
        module_type mod(true);
        const auto r = mod.configure([&](std::string_view name) -> std::optional<std::string> {
            const auto it = env.find(name);
            return it == env.end() ? std::nullopt : std::optional<std::string>(it->second);
        });
        return r.value_or("");
    };
    auto env = base_env(dir, "1", port, port);
    BOOST_TEST(refused(env).empty());

    auto boot_only = env;
    boot_only["KYTHIRA_METAL_ROLES"] = "boot";
    BOOST_TEST(refused(boot_only).find("KYTHIRA_METAL_UPLINK_URLS") != std::string::npos);
    boot_only["KYTHIRA_METAL_UPLINK_URLS"] = "https://127.0.0.1:1";
    BOOST_TEST(refused(boot_only).find("mutual TLS") != std::string::npos);

    auto gateway_apart = env;
    gateway_apart["KYTHIRA_METAL_ROLES"] = "gateway,front_end";
    BOOST_TEST(refused(gateway_apart).find("beside data") != std::string::npos);

    auto uplink_in_the_clear = env;
    uplink_in_the_clear["KYTHIRA_METAL_UPLINK_PORT"] = std::to_string(port);
    BOOST_TEST(refused(uplink_in_the_clear).find("client certificates") != std::string::npos);

    auto no_keys = env;
    no_keys.erase("KYTHIRA_METAL_STATIC_KEYS_FILE");
    BOOST_TEST(refused(no_keys).find("KYTHIRA_METAL_STATIC_KEYS_FILE") != std::string::npos);

    auto simulated_without_boot = env;
    simulated_without_boot["KYTHIRA_METAL_ROLES"] = "gateway,front_end,data";
    BOOST_TEST(refused(simulated_without_boot).find("boot role") != std::string::npos);

    auto bad_interval = env;
    bad_interval["KYTHIRA_METAL_WORKFLOW_INTERVAL_MS"] = "fast";
    BOOST_TEST(refused(bad_interval).find("KYTHIRA_METAL_WORKFLOW_INTERVAL_MS") !=
               std::string::npos);
}

namespace {

/// SHA-256 of a certificate's SubjectPublicKeyInfo: what PutBootNode
/// registers and the uplink listener matches.
auto key_fingerprint(const std::string& cert_path) -> std::string {
    std::unique_ptr<FILE, decltype(&std::fclose)> f(std::fopen(cert_path.c_str(), "rb"),
                                                    &std::fclose);
    BOOST_TEST_REQUIRE(f != nullptr);
    std::unique_ptr<X509, decltype(&X509_free)> cert(
        PEM_read_X509(f.get(), nullptr, nullptr, nullptr), &X509_free);
    BOOST_TEST_REQUIRE(cert != nullptr);
    unsigned char* der = nullptr;
    const int len = i2d_PUBKEY(X509_get0_pubkey(cert.get()), &der);
    BOOST_TEST_REQUIRE(len > 0);
    m::bytes md(32);
    unsigned int n = 0;
    EVP_Digest(der, static_cast<std::size_t>(len), md.data(), &n, EVP_sha256(), nullptr);
    OPENSSL_free(der);
    return m::api_detail::hex(md);
}

/// One plain GET on the boot surface.
auto boot_get(std::uint16_t port, const std::string& target) -> std::pair<unsigned, std::string> {
    boost::asio::io_context io;
    boost::beast::tcp_stream stream(io);
    stream.expires_after(std::chrono::seconds(10));
    boost::system::error_code ec;
    stream.connect(boost::asio::ip::tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), port),
                   ec);
    if (ec) {
        return {0, ""};
    }
    http::request<http::string_body> req{http::verb::get, target, 11};
    req.set(http::field::host, "127.0.0.1");
    boost::beast::flat_buffer buf;
    http::response<http::string_body> res;
    try {
        http::write(stream, req);
        http::read(stream, buf, res);
    } catch (const boost::system::system_error&) {
        return {0, ""};
    }
    return {res.result_int(), res.body()};
}

}  // namespace

BOOST_AUTO_TEST_CASE(a_boot_node_apart_drives_a_host_over_the_uplink_and_keeps_its_last_copy) {
    temp_dir dir;
    kythira::metal::test::test_pki pki;
    const auto data_tls = pki.issue("data", "DNS:localhost,IP:127.0.0.1");
    const auto boot_tls = pki.issue("boot", "DNS:boot.lan");
    std::ofstream(dir.path / "cache.key") << std::string(64, '7') << "\n";

    const auto ports = kythira::testing::free_port_block(5);
    const auto uplink_port = static_cast<std::uint16_t>(ports + 2);
    const auto boot_port = static_cast<std::uint16_t>(ports + 4);
    // The data layer and the gateway, with no boot role: no power steps
    // of its own, and the uplink served on a mutual-TLS listener.
    auto data_env = base_env(dir, "1", ports, static_cast<std::uint16_t>(ports + 1));
    data_env["KYTHIRA_METAL_ROLES"] = "gateway,front_end,data";
    data_env.erase("KYTHIRA_METAL_SIMULATED_HOSTS");
    data_env["KYTHIRA_METAL_UPLINK_BIND"] = "127.0.0.1";
    data_env["KYTHIRA_METAL_UPLINK_PORT"] = std::to_string(uplink_port);
    data_env["KYTHIRA_METAL_UPLINK_TLS_CERT"] = data_tls.cert;
    data_env["KYTHIRA_METAL_UPLINK_TLS_KEY"] = data_tls.key;
    data_env["KYTHIRA_METAL_UPLINK_TLS_CA"] = pki.ca_path();
    // The boot node: roles boot alone, the simulated power driver, the
    // uplink dialled with its own certificate.
    auto boot_env = base_env(dir, "2", static_cast<std::uint16_t>(ports + 3), 1);
    boot_env["KYTHIRA_METAL_ROLES"] = "boot";
    boot_env.erase("KYTHIRA_METAL_STATIC_KEYS_FILE");
    boot_env.erase("KYTHIRA_METAL_API_PORT");
    boot_env["KYTHIRA_METAL_UPLINK_URLS"] = "https://127.0.0.1:" + std::to_string(uplink_port);
    boot_env["KYTHIRA_METAL_UPLINK_TLS_CERT"] = boot_tls.cert;
    boot_env["KYTHIRA_METAL_UPLINK_TLS_KEY"] = boot_tls.key;
    boot_env["KYTHIRA_METAL_UPLINK_TLS_CA"] = pki.ca_path();
    boot_env["KYTHIRA_METAL_BOOT_BIND"] = "127.0.0.1";
    boot_env["KYTHIRA_METAL_BOOT_PORT"] = std::to_string(boot_port);
    boot_env["KYTHIRA_METAL_BOOT_CACHE_KEY_FILE"] = (dir.path / "cache.key").string();
    boot_env["KYTHIRA_METAL_BOOT_REFRESH_MS"] = "100";

    auto data = std::make_unique<node>(data_env);
    auto boot = std::make_unique<node>(boot_env);
    BOOST_TEST(data->module().uplink_port() == uplink_port);
    BOOST_TEST(boot->module().boot_port() == boot_port);
    BOOST_TEST(!boot->module().leads());

    const auto api = data->port();
    auto r = call(api, "PutBootNode",
                  {{"BootNodeId", "bn-1"},
                   {"CertificateFingerprint", key_fingerprint(boot_tls.cert)},
                   {"Address", "127.0.0.1:" + std::to_string(boot_port)}});
    BOOST_TEST_REQUIRE(r.status == 200U, r.raw);
    r = call(api, "PutImage",
             {{"Name", "khold-1"},
              {"Role", "khold"},
              {"S3Bucket", "images"},
              {"S3Key", "khold/khold-1.efi"},
              {"Digest", std::string(64, 'b')},
              {"Pcr11", std::string(64, 'c')}});
    BOOST_TEST_REQUIRE(r.status == 200U, r.raw);
    r = call(api, "RegisterHost",
             {{"Class", "storage"},
              {"Role", "khold"},
              {"Identity", {{"Macs", json::array{"02:00:00:00:05:01"}}, {"Serial", "SIM-APART"}}},
              {"Power", {{"Driver", "simulated"}}},
              {"ImageId", 1},
              {"BootNode", "bn-1"}});
    BOOST_TEST_REQUIRE(r.status == 200U, r.raw);
    const auto id = r.body.at("HostId").to_number<std::uint64_t>();
    r = call(api, "ProvisionHost", {{"HostId", id}});
    BOOST_TEST_REQUIRE(r.status == 200U, r.raw);

    // The hosts' side: each power step the boot node finishes is a network
    // boot of the machine, played against the data layer's registry. The
    // boot node's own fleet is only read once it has stopped.
    m::simulated_fleet machines;
    m::simulated_environment hosts(machines, data->module().registry());
    std::set<std::uint64_t> booted_seqs;
    const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(60);
    std::string state;
    while (std::chrono::steady_clock::now() < end && state != "in_service") {
        std::optional<m::host_record> h;
        (void)data->module().registry().read([&](const m::registry_state_machine<>& sm) {
            if (const auto* p = sm.host(id)) {
                h = *p;
            }
        });
        if (h && m::needs_power(h->step.kind) && h->step.powered &&
            booted_seqs.insert(h->step.seq).second) {
            auto& mach = machines.add(id);
            mach.power = m::power_state::on;
            ++mach.network_boots;
        }
        (void)hosts.tick(std::chrono::duration_cast<std::chrono::milliseconds>(
                             std::chrono::system_clock::now().time_since_epoch())
                             .count());
        state = h ? std::string(m::to_string(h->state)) : "";
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    BOOST_TEST_REQUIRE(state == "in_service");
    BOOST_TEST(!booted_seqs.empty());

    // The boot surface answers the host from the snapshot it took.
    const auto end2 = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    std::pair<unsigned, std::string> script;
    while (std::chrono::steady_clock::now() < end2) {
        script = boot_get(boot_port, "/v1/boot?mac=02:00:00:00:05:01");
        if (script.first == 200U && script.second.find("in_service") != std::string::npos) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    BOOST_TEST(script.first == 200U, script.second);
    BOOST_TEST(script.second.starts_with("#!ipxe"), script.second);
    // A machine no host claims is not told the host's script.
    const auto stranger = boot_get(boot_port, "/v1/boot?mac=02:00:00:00:09:09");
    BOOST_TEST(stranger.second != script.second);

    // The boot node acted once per power step, and never twice. (The host
    // is in service: no step is left for its agent to touch the fleet.)
    auto* fleet = boot->module().fleet();
    BOOST_TEST_REQUIRE(fleet != nullptr);
    BOOST_TEST_REQUIRE(fleet->machine(id) != nullptr);
    BOOST_TEST(fleet->machine(id)->power_actions == booted_seqs.size());
    boot->stop();

    // The data layer goes away; a boot node started now serves its last
    // copy, sealed on disk, and changes nothing.
    data->stop();
    boot->start();
    BOOST_TEST(boot->module().boot_server() != nullptr);
    const auto copy = boot->module().boot_server()->current();
    BOOST_TEST_REQUIRE(copy != nullptr);
    BOOST_TEST(copy->hosts.size() == 1U);
    BOOST_TEST(boot_get(boot_port, "/v1/boot?mac=02:00:00:00:05:01").first == 200U);
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    BOOST_TEST(!boot->module().boot_server()->connected());
    BOOST_TEST(boot->module().boot_server()->current()->applied == copy->applied);
    boot->stop();
}
