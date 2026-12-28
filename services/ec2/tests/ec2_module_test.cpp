// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The EC2 data layer as whole in-process members
// (`.kiro/specs/ec2-compatible-api/` task 12a-1, Requirement 15.6):
// kythira_node's Beast Raft transport and host, the module stand-alone
// (ec2_node's shape), real sockets and real SigV4.
//
// - Writes on every member, whichever leads each group, are forwarded to
//   the leader and read back on the member that took them and on the
//   others; a page token from one member pages on another.
// - A leader stopped: the others elect, and writes go on.
// - Every member stopped and started again from its data directory keeps
//   every acknowledged write.
// - The settings a member refuses.

#define BOOST_TEST_MODULE ec2_module_test
#include <boost/test/unit_test.hpp>

#include "ec2_module.hpp"

#include <raft/kythira_node_host.hpp>
#include <raft/node_core.hpp>
#include <raft/sigv4_verifier.hpp>

#include <boost/asio.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>

#include "test_ports.hpp"

#include <chrono>
#include <cstdint>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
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
        char* argv_data[] = {const_cast<char*>("ec2_module_test"), nullptr};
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
namespace e = kythira::ec2;
namespace sv4 = kythira::sigv4;
namespace http = boost::beast::http;

using host_type = sn::kythira_node_host;
using module_type = kythira::ec2_node::ec2_module<host_type>;
using env_map = std::map<std::string, std::string, std::less<>>;

constexpr std::string_view k_key = "AKIAEC2DATA";
constexpr std::string_view k_secret = "ec2-data-layer-secret";
constexpr std::string_view k_forward_secret = "forward-secret-0123456789";

struct temp_dir {
    std::filesystem::path path;
    temp_dir() {
        path = std::filesystem::temp_directory_path() /
               ("ec2_module_test_" + std::to_string(::getpid()) + "_" +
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

auto amz_date(std::chrono::system_clock::time_point t) -> std::string {
    const auto tt = std::chrono::system_clock::to_time_t(t);
    std::tm tm{};
    gmtime_r(&tt, &tm);
    std::array<char, 32> buf{};
    (void)std::strftime(buf.data(), buf.size(), "%Y%m%dT%H%M%SZ", &tm);
    return {buf.data()};
}

/// One signed EC2 query call to `port`: the status and body, status 0 when
/// the exchange failed.
auto call_once(std::uint16_t port, const std::string& body) -> std::pair<unsigned, std::string> {
    const std::string host = "127.0.0.1:" + std::to_string(port);
    const auto now = std::chrono::system_clock::now();
    const auto date = amz_date(now);
    std::vector<std::pair<std::string, std::string>> headers{
        {"Host", host},
        {"Content-Type", "application/x-www-form-urlencoded; charset=utf-8"},
        {"X-Amz-Date", date}};
    sv4::service_rules rules;
    rules.service = "ec2";
    rules.protocol = sv4::error_protocol::query;
    const sv4::credential_scope scope{date.substr(0, 8), "us-east-1", "ec2"};
    headers.emplace_back(
        "Authorization",
        "AWS4-HMAC-SHA256 Credential=" + std::string(k_key) + "/" + scope.text() +
            ", SignedHeaders=content-type;host;x-amz-date, Signature=" + std::string(64, '0'));
    const auto parsed = sv4::parse(sv4::request{"POST", "/", "", headers, body}, rules,
                                   sv4::detail::parse_amz_date(date).value());
    if (!parsed) {
        return {};
    }
    const auto sig = sv4::compute_signature(*parsed, sv4::derive_signing_key(k_secret, scope));
    headers.back().second.replace(headers.back().second.size() - 64, 64, sig);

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
    for (const auto& [k, v] : headers) {
        req.set(k, v);
    }
    req.body() = body;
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
    return {res.result_int(), res.body()};
}

auto element(const std::string& xml, std::string_view tag) -> std::string {
    const auto open = "<" + std::string(tag) + ">";
    const auto close = "</" + std::string(tag) + ">";
    const auto a = xml.find(open);
    if (a == std::string::npos) {
        return {};
    }
    const auto b = xml.find(close, a);
    return b == std::string::npos ? std::string()
                                  : xml.substr(a + open.size(), b - a - open.size());
}

auto elements(const std::string& xml, std::string_view tag) -> std::set<std::string> {
    std::set<std::string> out;
    const auto open = "<" + std::string(tag) + ">";
    const auto close = "</" + std::string(tag) + ">";
    for (auto a = xml.find(open); a != std::string::npos; a = xml.find(open, a + 1)) {
        const auto b = xml.find(close, a);
        if (b == std::string::npos) {
            break;
        }
        out.insert(xml.substr(a + open.size(), b - a - open.size()));
    }
    return out;
}

/// `call_once`, retrying while nothing answers or a group has no leader
/// yet (5xx), until 200 or a client error, or `deadline` passes.
auto call(std::uint16_t port, const std::string& body,
          std::chrono::seconds deadline = std::chrono::seconds(30))
    -> std::pair<unsigned, std::string> {
    const auto end = std::chrono::steady_clock::now() + deadline;
    for (;;) {
        auto r = call_once(port, body + "&Version=2016-11-15");
        const bool retry = r.first == 0 || r.first >= 500;
        if (!retry || std::chrono::steady_clock::now() > end) {
            return r;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
}

/// The call's body, which must succeed.
auto ok(std::uint16_t port, const std::string& body) -> std::string {
    const auto r = call(port, body);
    BOOST_TEST_INFO(body << " -> " << r.second);
    BOOST_TEST(r.first == 200U);
    return r.second;
}

/// One whole member: transport, host and the module, stand-alone
/// (ec2_node's shape).
class member {
public:
    explicit member(env_map env) : _env(std::move(env)) { start(); }
    ~member() { stop(); }
    member(const member&) = delete;
    auto operator=(const member&) -> member& = delete;
    member(member&&) = delete;
    auto operator=(member&&) -> member& = delete;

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
        auto mod = std::make_unique<module_type>();
        _module = mod.get();
        plan.modules.push_back(std::move(mod));
        plan.spaces.push_back(sn::group_space::standalone(sn::module_numbers::ec2));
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
        {"EC2_LISTEN", "127.0.0.1:" + std::to_string(api_port)},
        {"EC2_ALLOW_PLAINTEXT", "on"},
        {"EC2_STATIC_KEYS_FILE", (dir.path / "keys").string()},
        {"KYTHIRA_ELECTION_TIMEOUT_MIN_MS", "150"},
        {"KYTHIRA_ELECTION_TIMEOUT_MAX_MS", "300"},
        {"KYTHIRA_HEARTBEAT_INTERVAL_MS", "40"},
        {"KYTHIRA_LOG_LEVEL", "error"},
    };
}

/// Members on fresh ports, every one voting in every group.
struct cluster {
    temp_dir dir;
    std::vector<std::unique_ptr<member>> members;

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
                env["EC2_PEER_URLS"] = urls;
                env["EC2_FORWARD_SECRET"] = std::string(k_forward_secret);
            }
            members.push_back(std::make_unique<member>(std::move(env)));
        }
    }

    /// Until every group has a leader every running member knows.
    void settle(std::chrono::seconds deadline = std::chrono::seconds(30)) {
        const auto end = std::chrono::steady_clock::now() + deadline;
        while (std::chrono::steady_clock::now() < end) {
            bool all = true;
            for (const auto& m : members) {
                if (!m->running()) {
                    continue;
                }
                for (const auto k : e::k_data_group_kinds) {
                    all = all && m->module().group(k).leader().has_value();
                }
            }
            if (all) {
                return;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        BOOST_FAIL("a data group has no leader every member knows");
    }

    /// The running member that leads `k`.
    auto leader_of(e::group_kind k) -> member* {
        for (auto& m : members) {
            if (m->running() && m->module().group(k).leads()) {
                return m.get();
            }
        }
        return nullptr;
    }
};

auto vpc_cidrs(std::uint16_t port) -> std::set<std::string> {
    return elements(ok(port, "Action=DescribeVpcs"), "cidrBlock");
}

}  // namespace

BOOST_AUTO_TEST_CASE(writes_on_any_member_reach_every_member) {
    cluster c(3);
    c.settle();
    std::string first_vpc;
    // One VPC, key pair and setting per member, whichever member leads
    // each group: two of the three writes go through a forward.
    for (std::size_t i = 0; i < c.members.size(); ++i) {
        const auto port = c.members[i]->port();
        const auto cidr = "10." + std::to_string(i + 1) + ".0.0/16";
        const auto vpc = element(ok(port, "Action=CreateVpc&CidrBlock=" + cidr), "vpcId");
        BOOST_TEST(vpc.starts_with("vpc-"));
        if (i == 0) {
            first_vpc = vpc;
        }
        // Read back on the member that took it, straight away.
        BOOST_TEST(vpc_cidrs(port).contains(cidr));
        ok(port, "Action=CreateKeyPair&KeyName=key-" + std::to_string(i));
        BOOST_TEST(elements(ok(port, "Action=DescribeKeyPairs"), "keyName")
                       .contains("key-" + std::to_string(i)));
    }
    std::uint64_t forwarded = 0;
    for (const auto& m : c.members) {
        for (const auto k : e::k_data_group_kinds) {
            forwarded += m->module().group(k).forwarded();
        }
    }
    BOOST_TEST(forwarded > 0U);

    // Every member's replica holds every write (eventually: describes read
    // the local replica).
    const std::set<std::string> want{"10.1.0.0/16", "10.2.0.0/16", "10.3.0.0/16"};
    for (const auto& m : c.members) {
        const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(10);
        std::set<std::string> seen;
        std::size_t keys = 0;
        // The account group (key pairs) and the network group (VPCs)
        // replicate on their own: wait for both.
        while (std::chrono::steady_clock::now() < end) {
            seen = vpc_cidrs(m->port());
            keys = elements(ok(m->port(), "Action=DescribeKeyPairs"), "keyName").size();
            if (keys == 3U && std::includes(seen.begin(), seen.end(), want.begin(), want.end())) {
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        BOOST_TEST(std::includes(seen.begin(), seen.end(), want.begin(), want.end()));
        BOOST_TEST(keys == 3U);
    }

    // A page token one member gave pages on another: every member seals
    // them with the key it derives from the shared secret.
    const auto& vpc = first_vpc;
    for (int i = 0; i < 7; ++i) {
        ok(c.members[1]->port(),
           "Action=CreateSubnet&VpcId=" + vpc + "&CidrBlock=10.1." + std::to_string(i) + ".0/24");
    }
    // The writer's own replica has them all; wait until the two readers'
    // replicas hold the same set.
    const auto all = elements(ok(c.members[1]->port(), "Action=DescribeSubnets"), "subnetId");
    for (const auto i : {0U, 2U}) {
        const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(10);
        while (std::chrono::steady_clock::now() < end &&
               elements(ok(c.members[i]->port(), "Action=DescribeSubnets"), "subnetId") != all) {
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
    }
    const auto page1 = ok(c.members[0]->port(), "Action=DescribeSubnets&MaxResults=5");
    const auto token = element(page1, "nextToken");
    BOOST_REQUIRE(!token.empty());
    const auto page2 =
        ok(c.members[2]->port(), "Action=DescribeSubnets&MaxResults=5&NextToken=" + token);
    auto seen = elements(page1, "subnetId");
    seen.merge(elements(page2, "subnetId"));
    BOOST_TEST(all.size() >= 7U);
    BOOST_TEST((seen == all));
}

BOOST_AUTO_TEST_CASE(a_stopped_leader_hands_over) {
    cluster c(3);
    c.settle();
    ok(c.members[0]->port(), "Action=CreateVpc&CidrBlock=10.10.0.0/16");
    auto* old = c.leader_of(e::group_kind::network);
    BOOST_REQUIRE(old != nullptr);
    old->stop();
    c.settle();
    member* other = nullptr;
    for (auto& m : c.members) {
        if (m->running()) {
            other = m.get();
            break;
        }
    }
    BOOST_REQUIRE(other != nullptr);
    ok(other->port(), "Action=CreateVpc&CidrBlock=10.11.0.0/16");
    const auto cidrs = vpc_cidrs(other->port());
    BOOST_TEST(cidrs.contains("10.10.0.0/16"));
    BOOST_TEST(cidrs.contains("10.11.0.0/16"));
}

BOOST_AUTO_TEST_CASE(every_member_restarted_keeps_every_write) {
    cluster c(3);
    c.settle();
    ok(c.members[2]->port(), "Action=CreateVpc&CidrBlock=10.20.0.0/16");
    ok(c.members[1]->port(), "Action=CreateKeyPair&KeyName=kept");
    ok(c.members[0]->port(), "Action=EnableEbsEncryptionByDefault");
    for (auto& m : c.members) {
        m->stop();
    }
    for (auto& m : c.members) {
        m->start();
    }
    c.settle();
    // A restarted follower replays the log once its leader tells it the
    // commit index, so its local reads catch up a moment after election.
    const auto port = c.members[0]->port();
    const auto caught_up = [&] {
        return vpc_cidrs(port).contains("10.20.0.0/16") &&
               elements(ok(port, "Action=DescribeKeyPairs"), "keyName").contains("kept") &&
               element(ok(port, "Action=GetEbsEncryptionByDefault"), "ebsEncryptionByDefault") ==
                   "true";
    };
    const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (std::chrono::steady_clock::now() < end && !caught_up()) {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    BOOST_TEST(vpc_cidrs(port).contains("10.20.0.0/16"));
    BOOST_TEST(elements(ok(port, "Action=DescribeKeyPairs"), "keyName").contains("kept"));
    BOOST_TEST(element(ok(port, "Action=GetEbsEncryptionByDefault"), "ebsEncryptionByDefault") ==
               "true");
    // IDs never go back after a restart.
    const auto vpc = element(ok(port, "Action=CreateVpc&CidrBlock=10.21.0.0/16"), "vpcId");
    BOOST_TEST(vpc > std::string("vpc-00000000000000002"));
}

BOOST_AUTO_TEST_CASE(a_single_member_needs_no_secret) {
    cluster c(1);
    c.settle();
    ok(c.members[0]->port(), "Action=CreateVpc&CidrBlock=10.30.0.0/16");
    BOOST_TEST(vpc_cidrs(c.members[0]->port()).contains("10.30.0.0/16"));
}

BOOST_AUTO_TEST_CASE(refused_settings) {
    temp_dir dir;
    const auto refusal = [&](const std::function<void(env_map&)>& tweak) -> std::string {
        auto env = base_env(dir, "1", 1, 2);
        env["KYTHIRA_NODE_PEERS"] = "1=127.0.0.1:1,2=127.0.0.1:3";
        env["EC2_FORWARD_SECRET"] = std::string(k_forward_secret);
        tweak(env);
        module_type m;
        const auto r = m.configure([&](std::string_view name) -> std::optional<std::string> {
            const auto it = env.find(name);
            return it == env.end() ? std::nullopt : std::optional<std::string>(it->second);
        });
        return r.value_or("");
    };
    BOOST_TEST(refusal([](env_map&) {}).empty());
    BOOST_TEST(refusal([](env_map& env) {
                   env.erase("EC2_FORWARD_SECRET");
               }).find("EC2_FORWARD_SECRET") != std::string::npos);
    BOOST_TEST(refusal([](env_map& env) {
                   env["EC2_FORWARD_SECRET"] = "short";
               }).find("EC2_FORWARD_SECRET") != std::string::npos);
    BOOST_TEST(refusal([](env_map& env) {
                   env["EC2_PEER_URLS"] = "1=ftp://x";
               }).find("EC2_PEER_URLS") != std::string::npos);
    BOOST_TEST(refusal([](env_map& env) {
                   env["EC2_PROPOSE_TIMEOUT_MS"] = "5";
               }).find("EC2_PROPOSE_TIMEOUT_MS") != std::string::npos);
    BOOST_TEST(refusal([](env_map& env) {
                   env["KYTHIRA_LOG_LEVEL"] = "loud";
               }).find("KYTHIRA_LOG_LEVEL") != std::string::npos);
    BOOST_TEST(refusal([](env_map& env) {
                   env.erase("EC2_STATIC_KEYS_FILE");
               }).find("EC2_STATIC_KEYS_FILE") != std::string::npos);
    BOOST_TEST(refusal([](env_map& env) {
                   env["EC2_STATIC_KEYS_FILE"] = "/nonexistent";
               }).find("EC2_STATIC_KEYS_FILE") != std::string::npos);
}
