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
#include <atomic>
#include <csignal>
#include <fstream>
#include <functional>
#include <iterator>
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
namespace sigv4 = kythira::sigv4;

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

auto sha256_hex(std::string_view data) -> std::string {
    return sigv4::detail::sha256_hex(data);
}

auto read_text(const std::filesystem::path& p) -> std::string {
    std::ifstream in(p, std::ios::binary);
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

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

    explicit cluster(std::size_t n, const std::function<void(std::size_t, env_map&)>& tweak = {}) {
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
            if (tweak) {
                tweak(i, env);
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

#if defined(KYTHIRA_METAL_HAS_HOST_CA) && KYTHIRA_METAL_HAS_HOST_CA
// With the hosts' CA key the member serves enrollment, and its simulated
// hosts enroll through it with TPMs their serials seed (task 8b-4): one
// registered with that TPM's EK hash reaches service with a certificate
// the CA issued; one registered without an EK never leaves enrolling.
BOOST_AUTO_TEST_CASE(a_member_with_the_hosts_ca_enrolls_its_simulated_hosts) {
    m::test::test_pki pki;
    temp_dir dir;
    const auto raft = kythira::testing::free_port_block(1);
    const auto api = kythira::testing::free_port_block(1);
    auto env = base_env(dir, "1", raft, api);
    env["KYTHIRA_METAL_HOST_CA"] = pki.ca_path();
    env["KYTHIRA_METAL_HOST_CA_KEY"] = pki.ca_key_path();
    env["KYTHIRA_METAL_SIMULATED_RENEW_MS"] = "300";
    node n(std::move(env));
    const auto without_ek = provision_host(n.port(), 1);
    auto r = call(n.port(), "RegisterHost",
                  {{"Class", "storage"},
                   {"Role", "khold"},
                   {"Identity",
                    {{"Macs", json::array{"02:00:00:00:01:02"}},
                     {"Serial", "SIM-2"},
                     {"EkHash", m::api_detail::hex(m::simulated_ek_hash("SIM-2"))}}},
                   {"Power", {{"Driver", "simulated"}}},
                   {"ImageId", 1},
                   {"BootNode", "bn-1"}});
    BOOST_TEST_REQUIRE(r.status == 200U, r.raw);
    const auto id = r.body.at("HostId").to_number<std::uint64_t>();
    BOOST_TEST_REQUIRE(call(n.port(), "ProvisionHost", {{"HostId", id}}).status == 200U);
    BOOST_TEST(wait_for([&] { return n.port(); }, id, "in_service") == "in_service");
    r = call(n.port(), "DescribeHosts", {{"HostIds", json::array{id, without_ek}}});
    BOOST_TEST_REQUIRE(r.status == 200U, r.raw);
    for (const auto& v : r.body.at("Hosts").as_array()) {
        const auto& h = v.as_object();
        const auto* cs = h.if_contains("CertificateSerial");
        const auto serial = cs != nullptr ? std::string(cs->as_string()) : std::string();
        if (h.at("HostId").to_number<std::uint64_t>() == id) {
            BOOST_TEST(!serial.empty());
        } else {
            BOOST_TEST(std::string(h.at("State").as_string()) == "enrolling");
            BOOST_TEST(serial.empty());
        }
    }

    // The host renews on its schedule (task 14a-2): a new serial, still
    // from this CA, which VerifyRegionCutover counts as on it.
    const auto serial_of = [&] {
        const auto d = call(n.port(), "DescribeHosts", {{"HostIds", json::array{id}}});
        const auto& h = d.body.at("Hosts").as_array().at(0).as_object();
        const auto* cs = h.if_contains("CertificateSerial");
        return cs != nullptr ? std::string(cs->as_string()) : std::string();
    };
    const auto first = serial_of();
    std::string renewed = first;
    for (int i = 0; i < 100 && renewed == first; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        renewed = serial_of();
    }
    BOOST_TEST(renewed != first);
    BOOST_TEST(state_of(n.port(), id) == "in_service");
    std::ifstream in(pki.ca_path());
    const std::string ca_pem((std::istreambuf_iterator<char>(in)), {});
    const auto ca_key = m::detail::key_sha256_of(ca_pem);
    BOOST_TEST_REQUIRE(ca_key.has_value());
    r = call(n.port(), "VerifyRegionCutover", {{"IssuerKeySha256", m::api_detail::hex(*ca_key)}});
    BOOST_TEST_REQUIRE(r.status == 200U, r.raw);
    BOOST_TEST(!r.body.at("Ready").as_bool());
    const auto& not_ready = r.body.at("HostsNotReady").as_array();
    BOOST_TEST_REQUIRE(not_ready.size() == 1U, r.raw);
    BOOST_TEST(not_ready.at(0).at("HostId").to_number<std::uint64_t>() == without_ek);
}
#endif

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

// Task 14a, Requirement 14.2: the data layer moves from a seed's members
// onto an AZ's own. Three of six members vote when the registry is made;
// the other three wait as learners until AddRegistryMember promotes them,
// RemoveRegistryMember then takes the seed out (its leader handing the
// lead on first), and with the seed stopped the registry is whole and
// takes new work on its own members.
BOOST_AUTO_TEST_CASE(the_data_layer_moves_from_a_seed_onto_its_own_members) {
    cluster c(6, [](std::size_t, env_map& env) { env["KYTHIRA_METAL_VOTERS"] = "1,2,3"; });
    const auto seed = c.nodes[0]->port();
    const auto members = [&](std::uint16_t port) {
        const auto r = call(port, "DescribeRegistryMembers", {});
        BOOST_TEST_REQUIRE(r.status == 200U, r.raw);
        std::set<std::string> voters;
        for (const auto& m : r.body.at("Members").as_array()) {
            if (m.at("Voter").as_bool()) {
                voters.insert(std::string(m.at("NodeId").as_string()));
            }
        }
        return std::pair{voters, std::string(r.body.at("Leader").as_string())};
    };
    BOOST_TEST((members(seed).first == std::set<std::string>{"1", "2", "3"}));
    for (std::size_t i = 3; i < 6; ++i) {
        BOOST_TEST(!c.nodes[i]->module().leads());
    }
    const auto first = provision_host(seed, 1);
    BOOST_TEST(wait_for([&] { return seed; }, first, "in_service") == "in_service");

    for (const std::string id : {"4", "5", "6"}) {
        const auto r = call(seed, "AddRegistryMember", {{"NodeId", id}}, std::chrono::seconds(90));
        BOOST_TEST_REQUIRE(r.status == 200U, r.raw);
    }
    // Done twice is done.
    BOOST_TEST(call(seed, "AddRegistryMember", {{"NodeId", "4"}}).status == 200U);
    BOOST_TEST(members(seed).first.size() == 6U);

    const auto own = c.nodes[3]->port();
    for (const std::string id : {"1", "2", "3"}) {
        const auto r =
            call(own, "RemoveRegistryMember", {{"NodeId", id}}, std::chrono::seconds(90));
        BOOST_TEST_REQUIRE(r.status == 200U, r.raw);
    }
    BOOST_TEST(call(own, "RemoveRegistryMember", {{"NodeId", "1"}}).status == 200U);
    const auto [voters, leader] = members(own);
    BOOST_TEST((voters == std::set<std::string>{"4", "5", "6"}));
    BOOST_TEST(voters.contains(leader), leader);

    // The seed goes; its registry stays, and new work runs on the AZ's own
    // members (the new leader is boot node bn-1 too).
    for (std::size_t i = 0; i < 3; ++i) {
        c.nodes[i]->stop();
    }
    BOOST_TEST(state_of(own, first) == "in_service");
    const auto second = provision_host(own, 2);
    BOOST_TEST(wait_for([&] { return own; }, second, "in_service") == "in_service");

    // A name that is no node id is refused.
    BOOST_TEST(call(own, "RemoveRegistryMember", {{"NodeId", "not a node"}}).status == 409U);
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

    // The gateway and front end apart (task 14) need the uplink too.
    auto gateway_apart = env;
    gateway_apart["KYTHIRA_METAL_ROLES"] = "gateway,front_end";
    BOOST_TEST(refused(gateway_apart).find("KYTHIRA_METAL_UPLINK_URLS") != std::string::npos);
    auto front_end_alone = env;
    front_end_alone["KYTHIRA_METAL_ROLES"] = "front_end";
    BOOST_TEST(!refused(front_end_alone).empty());
    auto keys_without_uplink = env;
    keys_without_uplink["KYTHIRA_METAL_FRONT_END_KEYS"] = std::string(64, 'a');
    BOOST_TEST(refused(keys_without_uplink).find("KYTHIRA_METAL_UPLINK_PORT") != std::string::npos);
    keys_without_uplink["KYTHIRA_METAL_FRONT_END_KEYS"] = "abc";
    BOOST_TEST(refused(keys_without_uplink).find("64 hex digits") != std::string::npos);

    auto chain_without_key = env;
    chain_without_key["KYTHIRA_METAL_HOST_CA_CHAIN"] = "/nonexistent/chain.pem";
    BOOST_TEST(refused(chain_without_key).find("KYTHIRA_METAL_HOST_CA_KEY") != std::string::npos);

    auto uplink_in_the_clear = env;
    uplink_in_the_clear["KYTHIRA_METAL_UPLINK_PORT"] = std::to_string(port);
    BOOST_TEST(refused(uplink_in_the_clear).find("client certificates") != std::string::npos);

    auto no_keys = env;
    no_keys.erase("KYTHIRA_METAL_STATIC_KEYS_FILE");
    BOOST_TEST(refused(no_keys).find("KYTHIRA_METAL_STATIC_KEYS_FILE") != std::string::npos);

    // Simulated hosts on a data member without the boot role: the hosts'
    // side alone, for a boot node apart that powers them.
    auto simulated_without_boot = env;
    simulated_without_boot["KYTHIRA_METAL_ROLES"] = "gateway,front_end,data";
    BOOST_TEST(refused(simulated_without_boot).empty());

    // dnsmasq runs only beside the boot surface, with a subnet and iPXE.
    auto dnsmasq_no_surface = env;
    dnsmasq_no_surface["KYTHIRA_METAL_DNSMASQ"] = "/usr/sbin/dnsmasq";
    BOOST_TEST(refused(dnsmasq_no_surface).find("boot surface") != std::string::npos);
    auto dnsmasq_no_subnet = dnsmasq_no_surface;
    dnsmasq_no_subnet["KYTHIRA_METAL_BOOT_PORT"] = std::to_string(port);
    BOOST_TEST(refused(dnsmasq_no_subnet).find("proxy subnet") != std::string::npos);
    auto dnsmasq_no_ipxe = dnsmasq_no_subnet;
    dnsmasq_no_ipxe["KYTHIRA_METAL_DNSMASQ_SUBNET"] = "10.0.0.0";
    BOOST_TEST(refused(dnsmasq_no_ipxe).find("iPXE") != std::string::npos);
    dnsmasq_no_ipxe["KYTHIRA_METAL_IPXE_BINARY"] = "/opt/ipxe/snponly.efi";
    BOOST_TEST(refused(dnsmasq_no_ipxe).empty());

    // The boot node's own images are named by digest, optionally with an
    // S3 location.
    auto bad_image = env;
    bad_image["KYTHIRA_METAL_DISCOVERY_IMAGE"] = "abc";
    BOOST_TEST(refused(bad_image).find("KYTHIRA_METAL_DISCOVERY_IMAGE: the image's SHA-256") !=
               std::string::npos);
    bad_image["KYTHIRA_METAL_DISCOVERY_IMAGE"] = std::string(64, 'a') + " images";
    BOOST_TEST(refused(bad_image).find("<bucket>/<key>") != std::string::npos);
    bad_image["KYTHIRA_METAL_DISCOVERY_IMAGE"] = std::string(64, 'a') + " images/discovery.efi";
    bad_image["KYTHIRA_METAL_WIPE_IMAGE"] = std::string(63, 'b');
    BOOST_TEST(refused(bad_image).find("KYTHIRA_METAL_WIPE_IMAGE") != std::string::npos);
    bad_image.erase("KYTHIRA_METAL_WIPE_IMAGE");
    BOOST_TEST(refused(bad_image).empty());

    // S3 images: only beside the boot surface, signed, over HTTPS unless
    // the node runs in the clear.
    auto s3_no_surface = env;
    s3_no_surface["KYTHIRA_METAL_IMAGE_S3_ENDPOINT"] = "https://s3.lan:9000";
    BOOST_TEST(refused(s3_no_surface).find("KYTHIRA_METAL_IMAGE_S3_KEY_FILE") != std::string::npos);
    {
        std::ofstream out(dir.path / "s3.key");
        out << "AKID secret\n";
    }
    s3_no_surface["KYTHIRA_METAL_IMAGE_S3_KEY_FILE"] = (dir.path / "s3.key").string();
    BOOST_TEST(refused(s3_no_surface).find("boot surface") != std::string::npos);
    auto s3_bad_url = s3_no_surface;
    s3_bad_url["KYTHIRA_METAL_BOOT_PORT"] = std::to_string(port);
    s3_bad_url["KYTHIRA_METAL_IMAGE_S3_ENDPOINT"] = "s3.lan:9000";
    BOOST_TEST(refused(s3_bad_url).find("expected https://") != std::string::npos);
    s3_bad_url["KYTHIRA_METAL_IMAGE_S3_ENDPOINT"] = "http://s3.lan:9000";
    BOOST_TEST(refused(s3_bad_url).empty());  // the node runs in the clear
    {
        std::ofstream out(dir.path / "s3-bad.key");
        out << "AKID-only\n";
    }
    s3_bad_url["KYTHIRA_METAL_IMAGE_S3_KEY_FILE"] = (dir.path / "s3-bad.key").string();
    BOOST_TEST(refused(s3_bad_url).find("<access key id> <secret>") != std::string::npos);

    auto bad_voters = env;
    bad_voters["KYTHIRA_METAL_VOTERS"] = "1,7";
    BOOST_TEST(refused(bad_voters).find("not in KYTHIRA_NODE_PEERS") != std::string::npos);

    auto bad_interval = env;
    bad_interval["KYTHIRA_METAL_WORKFLOW_INTERVAL_MS"] = "fast";
    BOOST_TEST(refused(bad_interval).find("KYTHIRA_METAL_WORKFLOW_INTERVAL_MS") !=
               std::string::npos);

    // Task 10d: the principal a boot node unseals BMC logins as is an IAM
    // ARN with its account.
    for (const auto* bad : {"root", "arn:aws:iam::12345:user/boot", "arn:aws:s3:::bucket",
                            "arn:aws:iam::123456789012:", "arn:aws:iam:us-east-1:123456789012:x"}) {
        auto bad_unseal = env;
        bad_unseal["KYTHIRA_METAL_BMC_UNSEAL_ARN"] = bad;
        BOOST_TEST(refused(bad_unseal).find("KYTHIRA_METAL_BMC_UNSEAL_ARN") != std::string::npos,
                   bad);
    }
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

// Task 14, Requirement 15.3: the gateway and front end apart from data.
// The admin API on a node with no registry proposes and reads over the
// data member's uplink, and drives a host to service exactly as beside
// data, reading its own writes; a front end whose key the data member does
// not list is refused, and the data member's own API still answers.
BOOST_AUTO_TEST_CASE(the_api_apart_from_data_drives_a_host_over_the_uplink) {
    temp_dir dir;
    kythira::metal::test::test_pki pki;
    const auto data_tls = pki.issue("data", "DNS:localhost,IP:127.0.0.1");
    const auto fe_tls = pki.issue("front-end", "DNS:fe.lan");
    const auto stranger_tls = pki.issue("stranger", "DNS:other.lan");

    const auto ports = kythira::testing::free_port_block(6);
    const auto uplink_port = static_cast<std::uint16_t>(ports + 2);
    auto data_env = base_env(dir, "1", ports, static_cast<std::uint16_t>(ports + 1));
    data_env["KYTHIRA_METAL_UPLINK_BIND"] = "127.0.0.1";
    data_env["KYTHIRA_METAL_UPLINK_PORT"] = std::to_string(uplink_port);
    data_env["KYTHIRA_METAL_UPLINK_TLS_CERT"] = data_tls.cert;
    data_env["KYTHIRA_METAL_UPLINK_TLS_KEY"] = data_tls.key;
    data_env["KYTHIRA_METAL_UPLINK_TLS_CA"] = pki.ca_path();
    data_env["KYTHIRA_METAL_FRONT_END_KEYS"] = key_fingerprint(fe_tls.cert);
    const auto apart_env = [&](const std::string& id, std::uint16_t raft, std::uint16_t api,
                               const auto& tls) {
        auto e = base_env(dir, id, raft, api);
        e["KYTHIRA_METAL_ROLES"] = "gateway,front_end";
        e.erase("KYTHIRA_METAL_SIMULATED_HOSTS");
        e["KYTHIRA_METAL_UPLINK_URLS"] = "https://127.0.0.1:" + std::to_string(uplink_port);
        e["KYTHIRA_METAL_UPLINK_TLS_CERT"] = tls.cert;
        e["KYTHIRA_METAL_UPLINK_TLS_KEY"] = tls.key;
        e["KYTHIRA_METAL_UPLINK_TLS_CA"] = pki.ca_path();
        return e;
    };
    auto data = std::make_unique<node>(data_env);
    auto fe = std::make_unique<node>(apart_env("2", static_cast<std::uint16_t>(ports + 3),
                                               static_cast<std::uint16_t>(ports + 4), fe_tls));
    auto stranger =
        std::make_unique<node>(apart_env("3", static_cast<std::uint16_t>(ports + 5),
                                         static_cast<std::uint16_t>(ports + 6), stranger_tls));
    BOOST_TEST(!fe->module().leads());

    // Everything through the front end apart.
    const auto id = provision_host(fe->port(), 1);
    BOOST_TEST(wait_for([&] { return fe->port(); }, id, "in_service") == "in_service");
    // The same registry beside data, and its own writes read back at once.
    BOOST_TEST(state_of(data->port(), id) == "in_service");
    auto r = call(fe->port(), "UpdateHost", {{"HostId", id}, {"Rack", ""}});
    BOOST_TEST(r.status == 200U, r.raw);
    r = call(fe->port(), "CordonHost", {{"HostId", id}});
    BOOST_TEST_REQUIRE(r.status == 200U, r.raw);
    BOOST_TEST(state_of(fe->port(), id) == "cordoned");
    // A retried registration with its token answers the first result over
    // the link as well.
    r = call(fe->port(), "RegisterHost",
             {{"Class", "storage"},
              {"Role", "khold"},
              {"Identity", {{"Macs", json::array{"02:00:00:00:01:09"}}, {"Serial", "SIM-9"}}},
              {"Power", {{"Driver", "simulated"}}},
              {"BootNode", "bn-1"},
              {"ClientToken", "apart-9"}});
    BOOST_TEST_REQUIRE(r.status == 200U, r.raw);
    const auto again =
        call(fe->port(), "RegisterHost",
             {{"Class", "storage"},
              {"Role", "khold"},
              {"Identity", {{"Macs", json::array{"02:00:00:00:01:09"}}, {"Serial", "SIM-9"}}},
              {"Power", {{"Driver", "simulated"}}},
              {"BootNode", "bn-1"},
              {"ClientToken", "apart-9"}});
    BOOST_TEST(again.body.at("HostId") == r.body.at("HostId"));

    // A front end the data member does not list gets nothing.
    const auto refused = call_once(stranger->port(), "DescribeHosts", {});
    BOOST_TEST(refused.status != 200U, refused.raw);
}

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
    // Its dnsmasq: a stand-in that records each start and waits.
    const auto fake_dnsmasq = dir.path / "dnsmasq";
    const auto dnsmasq_starts = dir.path / "dnsmasq-starts";
    {
        std::ofstream out(fake_dnsmasq);
        out << "#!/bin/sh\necho \"$@\" >> " << dnsmasq_starts.string() << "\nexec sleep 60\n";
    }
    std::filesystem::permissions(fake_dnsmasq, std::filesystem::perms::owner_all);
    {
        std::ofstream out(dir.path / "snponly.efi", std::ios::binary);
        out << "ipxe";
    }
    // Its images come from S3: a stand-in that checks each request's
    // SigV4 signature and serves one object.
    const std::string image_bytes = "a khold role image";
    std::atomic<int> s3_gets{0};
    std::atomic<int> s3_bad{0};
    kythira::https::server_config s3c;
    s3c.bind_address = "127.0.0.1";
    s3c.insecure_plaintext = true;
    kythira::https::server s3(
        s3c,
        [&](const kythira::https::request& req, const kythira::https::request_context&) {
            ++s3_gets;
            std::vector<std::pair<std::string, std::string>> headers;
            for (const auto& f : req.base()) {
                headers.emplace_back(std::string(f.name_string()), std::string(f.value()));
            }
            sigv4::service_rules rules;
            rules.service = "s3";
            rules.s3_path_rules = true;
            rules.protocol = sigv4::error_protocol::s3;
            const std::string target(req.target());
            const auto parsed = sigv4::parse(
                sigv4::request{"GET", target, "", headers, std::nullopt}, rules,
                std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now()));
            const bool ok =
                parsed && parsed->access_key_id == "AKIDBOOT" &&
                sigv4::verify(*parsed, sigv4::derive_signing_key("boot-secret", parsed->scope));
            kythira::https::response res{http::status::ok, req.version()};
            if (!ok) {
                ++s3_bad;
                res.result(http::status::forbidden);
            } else if (target != "/images/khold/khold-1.efi") {
                res.result(http::status::not_found);
            } else {
                res.body() = image_bytes;
            }
            res.prepare_payload();
            return res;
        },
        [](bool, std::string_view) {});
    s3.start();
    {
        std::ofstream out(dir.path / "s3.key");
        out << "AKIDBOOT boot-secret\n";
    }
    boot_env["KYTHIRA_METAL_IMAGE_S3_ENDPOINT"] = "http://127.0.0.1:" + std::to_string(s3.port());
    boot_env["KYTHIRA_METAL_IMAGE_S3_KEY_FILE"] = (dir.path / "s3.key").string();
    boot_env["KYTHIRA_METAL_DNSMASQ"] = fake_dnsmasq.string();
    boot_env["KYTHIRA_METAL_DNSMASQ_SUBNET"] = "127.0.0.0";
    boot_env["KYTHIRA_METAL_IPXE_BINARY"] = (dir.path / "snponly.efi").string();
    const std::string discovery_digest(64, 'd');
    boot_env["KYTHIRA_METAL_DISCOVERY_IMAGE"] = discovery_digest + " images/discovery.efi";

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
              {"Digest", sha256_hex(image_bytes)},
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

    // The hosts' side: the data member's simulated hosts (no boot role, so
    // no driver of its own) play the boot of each power step the boot node
    // finishes, which they never saw (simulated_environment::tick). The
    // boot node's own fleet is only read once no power step is left.
    const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(60);
    std::optional<m::host_record> h;
    while (std::chrono::steady_clock::now() < end) {
        h.reset();
        (void)data->module().registry().read([&](const m::registry_state_machine<>& sm) {
            if (const auto* p = sm.host(id)) {
                h = *p;
            }
        });
        if (h && h->state == m::host_state::in_service) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    BOOST_TEST_REQUIRE(h.has_value());
    BOOST_TEST_REQUIRE((h->state == m::host_state::in_service), m::to_string(h->state));
    BOOST_TEST(data->module().fleet() != nullptr);
    std::size_t powered_steps = 0;
    for (const auto& e : h->events) {
        if (e.kind == m::event_kind::step && e.detail.ends_with("powered on for network boot")) {
            ++powered_steps;
        }
    }
    BOOST_TEST(powered_steps >= 1U);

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
    // It is told the discovery image the boot node was given.
    BOOST_TEST(stranger.first == 200U);
    BOOST_TEST(stranger.second.find("/v1/images/" + discovery_digest + ".efi") != std::string::npos,
               stranger.second);

    // The boot node acted once per power step, and never twice. (The host
    // is in service: no step is left for its agent to touch the fleet.)
    auto* fleet = boot->module().fleet();
    BOOST_TEST_REQUIRE(fleet != nullptr);
    BOOST_TEST_REQUIRE(fleet->machine(id) != nullptr);
    BOOST_TEST(fleet->machine(id)->power_actions == powered_steps);

    // dnsmasq runs with the host's MAC tagged as this boot node's, started
    // once per configuration that changed what it serves.
    auto* dnsmasq = boot->module().dnsmasq();
    BOOST_TEST_REQUIRE(dnsmasq != nullptr);
    BOOST_TEST(dnsmasq->child().running());
    BOOST_TEST(dnsmasq->written().find("dhcp-host=02:00:00:00:05:01,set:mine\n") !=
               std::string::npos);
    BOOST_TEST(dnsmasq->child().starts() == dnsmasq->writes());
    BOOST_TEST(dnsmasq->last_error().empty(), dnsmasq->last_error());
    const auto dnsmasq_pid = dnsmasq->child().pid();

    // The role image: fetched from S3 on the first miss with a signature
    // S3 accepts, kept by digest, and served from the cache after that.
    auto* images = boot->module().images();
    BOOST_TEST_REQUIRE(images != nullptr);
    m::boot_image_ref ref{.image_id = 1,
                          .name = "khold-1",
                          .s3_bucket = "images",
                          .s3_key = "khold/khold-1.efi",
                          .digest = *m::api_detail::unhex(sha256_hex(image_bytes))};
    const auto gets_before = s3_gets.load();
    const auto cached = images->find(ref);
    BOOST_TEST_REQUIRE(cached.has_value());
    BOOST_TEST(read_text(*cached) == image_bytes);
    BOOST_TEST(images->find(ref).has_value());
    BOOST_TEST(s3_gets.load() - gets_before <= 1);
    BOOST_TEST(s3_bad.load() == 0);
    // An object whose bytes are not the record's is never kept.
    auto wrong = ref;
    wrong.digest = m::bytes(32, 7);
    BOOST_TEST(!images->find(wrong).has_value());
    boot->stop();
    BOOST_TEST(::kill(dnsmasq_pid, 0) == -1);  // stopped with the node
    s3.stop();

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
    // dnsmasq serves the last copy too.
    BOOST_TEST_REQUIRE(boot->module().dnsmasq() != nullptr);
    BOOST_TEST(boot->module().dnsmasq()->child().running());
    BOOST_TEST(boot->module().dnsmasq()->written().find("02:00:00:00:05:01,set:mine") !=
               std::string::npos);
    BOOST_TEST(!boot->module().boot_server()->connected());
    BOOST_TEST(boot->module().boot_server()->current()->applied == copy->applied);
    boot->stop();
}
