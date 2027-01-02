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

#include <kythira/ec2/ec2_fleet_layer.hpp>

#include <raft/certificate_authority.hpp>
#include <raft/mtls_https_client.hpp>
#include <raft/pkcs11_module.hpp>

#include "helm/mailbox.hpp"
#include "proto/link.hpp"
#include "proto/report.hpp"
#include "proto/server_identity.hpp"

#include <boost/asio/ssl.hpp>
#include <boost/json.hpp>

#include <raft/kythira_node_host.hpp>
#include <raft/node_core.hpp>
#include <raft/sigv4_verifier.hpp>

#include <boost/asio.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>

#include "test_ports.hpp"

#include <array>
#include <chrono>
#include <cstdint>
#include <cstdlib>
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

    using env_hook = std::function<void(std::size_t, env_map&)>;

    explicit cluster(std::size_t n, const env_hook& extra = {}) {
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
            if (extra) {
                extra(i, env);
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
    // The fleet layer's settings.
    BOOST_TEST(refusal([](env_map& env) { env["EC2_LINK_PORT"] = "7443"; }).find("EC2_LINK_CA") !=
               std::string::npos);
    BOOST_TEST(refusal([](env_map& env) {
                   env["EC2_LINK_PORT"] = "99999";
               }).find("EC2_LINK_PORT") != std::string::npos);
    BOOST_TEST(refusal([](env_map& env) {
                   env["EC2_ADMIN_PORT"] = "7444";
               }).find("EC2_ADMIN_CLIENTS") != std::string::npos);
    BOOST_TEST(refusal([](env_map& env) {
                   env["EC2_HELM_CLIENTS"] = "urn:kythira:node:metal";
               }).find("EC2_ADMIN_PORT") != std::string::npos);
    BOOST_TEST(refusal([](env_map& env) {
                   env["EC2_STORAGE_CA_CERT"] = "/x";
               }).find("EC2_STORAGE_CA_KEY") != std::string::npos);
    BOOST_TEST(refusal([](env_map& env) {
                   env["EC2_SIGNER_PKCS11_URI"] = "pkcs11:token=ec2";
               }).find("module-path") != std::string::npos);
    // The volume operations' KMS.
    BOOST_TEST(refusal([](env_map& env) {
                   env["EC2_KMS_ENDPOINT"] = "kms.internal:4443";
               }).find("EC2_KMS_SERVICE_ARN") != std::string::npos);
    BOOST_TEST(refusal([](env_map& env) {
                   env["EC2_KMS_ENDPOINT"] = "kms.internal:4443";
                   env["EC2_KMS_SERVICE_ARN"] = "arn:aws:iam::999999999999:role/ec2";
               }).find("AWS_ACCESS_KEY_ID") != std::string::npos);
    BOOST_TEST(refusal([](env_map& env) {
                   env["EC2_VOLUME_INTERVAL_MS"] = "1";
               }).find("EC2_VOLUME_INTERVAL_MS") != std::string::npos);
    // The image store (task 12): ID=PATH, a file khold's client can open.
    for (const auto* bad : {"store.conf", "0=/x", "x=/x", "2="}) {
        BOOST_TEST(refusal([&](env_map& env) {
                       env["EC2_IMAGE_STORE"] = bad;
                   }).find("EC2_IMAGE_STORE") != std::string::npos);
    }
    BOOST_TEST(refusal([](env_map& env) {
                   env["EC2_IMAGE_STORE"] = "2=/nonexistent/store.conf";
               }).find("EC2_IMAGE_STORE") != std::string::npos);
    // A heartbeat too slow to renew the groups' leader lease.
    BOOST_TEST(refusal([](env_map& env) {
                   env["KYTHIRA_HEARTBEAT_INTERVAL_MS"] = "100";
               }).find("KYTHIRA_HEARTBEAT_INTERVAL_MS") != std::string::npos);
    // A khold class needs khold's controller in the build (task 12a-3d).
    const auto khold = refusal([](env_map& env) { env["EC2_VOLUME_BACKENDS"] = "general=khold"; });
#if KYTHIRA_EC2_KHOLD
    BOOST_TEST(khold.empty());
#else
    BOOST_TEST(khold.find("khold") != std::string::npos);
#endif
}

BOOST_AUTO_TEST_CASE(the_volume_master_runs_on_the_volume_groups_leader) {
    cluster c(3);
    c.settle();
    const auto master_on = [&]() -> member* {
        member* found = nullptr;
        const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(15);
        while (std::chrono::steady_clock::now() < end) {
            auto* l = c.leader_of(e::group_kind::volume);
            if (l != nullptr && l->module().volume_host().leading()) {
                found = l;
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        return found;
    };
    auto* leader = master_on();
    BOOST_REQUIRE(leader != nullptr);
    // Only the leader holds a master.
    for (const auto& m : c.members) {
        if (m.get() != leader) {
            BOOST_TEST(!m->module().volume_host().leading());
        }
    }

    // From a member that does not lead, a call reaches the leader's
    // master: no storage server is registered, so nothing can be placed.
    const e::volume_spec spec{._id = 0x77,
                              ._lineage = 0x77,
                              ._capacity_blocks = 1U << 21U,
                              ._iops = 3000,
                              ._mib_per_s = 125};
    member* follower = nullptr;
    for (auto& m : c.members) {
        if (m.get() != leader) {
            follower = m.get();
            break;
        }
    }
    BOOST_REQUIRE(follower != nullptr);
    BOOST_TEST(
        (follower->module().volume_backend().create(spec) == e::volume_refusal::no_placement));
    BOOST_TEST((follower->module().volume_backend().destroy(0x77) == e::volume_refusal::unknown));
    BOOST_TEST(!follower->module().volume_backend().condition(0x77).has_value());
    BOOST_TEST((leader->module().volume_backend().create(spec) == e::volume_refusal::no_placement));
    const auto metric = [](member& m, std::string_view name) {
        for (const auto& x : m.module().metrics()) {
            if (x.name == name) {
                return x.value;
            }
        }
        return -1.0;
    };
    BOOST_TEST(metric(*follower, "volume_calls_forwarded") >= 3.0);
    BOOST_TEST(metric(*leader, "volume_calls_served") >= 3.0);

    // Without EC2_KMS_ENDPOINT the volume operations are not served, nor
    // the snapshots and images served with them (task 12).
    for (const auto* action :
         {"Action=DescribeVolumes", "Action=DescribeSnapshots", "Action=DescribeImages"}) {
        const auto [status, body] = call(follower->port(), action);
        BOOST_TEST(status == 400U);
        BOOST_TEST(body.find("<Code>UnsupportedOperation</Code>") != std::string::npos);
    }

    // The images part rides the catalog group: written through one member,
    // read on every other.
    e::image_record image;
    image._id = 0x51;
    image._account = "111122223333";
    image._name = "base";
    image._root_device = "/dev/xvda";
    image._mappings.push_back({._device = "/dev/xvda", ._snapshot = 9, ._ebs = true});
    e::replicated_image_store images(follower->module().group(e::group_kind::catalog));
    BOOST_TEST((images.submit(e::put_image_command{image}) == e::image_status::ok));
    for (auto& m : c.members) {
        bool seen = false;
        const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(10);
        while (!seen && std::chrono::steady_clock::now() < end) {
            m->module().group(e::group_kind::catalog).read([&](const e::data_state_machine& sm) {
                seen = sm.images().find(0x51) != nullptr;
            });
            if (!seen) {
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
            }
        }
        BOOST_TEST(seen);
    }

    // The leader stops: the next one rebuilds the master and answers.
    leader->stop();
    c.settle();
    auto* next = master_on();
    BOOST_REQUIRE(next != nullptr);
    BOOST_TEST(next != leader);
    for (auto& m : c.members) {
        if (m->running() && m.get() != next) {
            BOOST_TEST(
                (m->module().volume_backend().create(spec) == e::volume_refusal::no_placement));
        }
    }
}

#if KYTHIRA_EC2_KHOLD
BOOST_AUTO_TEST_CASE(khold_runs_beside_the_volume_master) {
    // gp3 (general) on khold, io2 (provisioned) on hold.
    cluster c(3, [](std::size_t, env_map& env) { env["EC2_VOLUME_BACKENDS"] = "general=khold"; });
    c.settle();
    const auto metric = [](member& m, std::string_view name) {
        for (const auto& x : m.module().metrics()) {
            if (x.name == name) {
                return x.value;
            }
        }
        return -1.0;
    };
    const auto controllers_on = [&]() -> member* {
        const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(15);
        while (std::chrono::steady_clock::now() < end) {
            auto* l = c.leader_of(e::group_kind::volume);
            if (l != nullptr && l->module().volume_host().leading() &&
                l->module().volume_host().khold_leading()) {
                return l;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        return nullptr;
    };
    auto* leader = controllers_on();
    BOOST_REQUIRE(leader != nullptr);
    BOOST_TEST(metric(*leader, "khold_controller_leading") == 1.0);
    member* follower = nullptr;
    for (auto& m : c.members) {
        if (m.get() != leader) {
            BOOST_TEST(!m->module().volume_host().khold_leading());
            BOOST_TEST(metric(*m, "khold_controller_leading") == 0.0);
            follower = m.get();
        }
    }
    BOOST_REQUIRE(follower != nullptr);

    constexpr std::uint64_t gib = std::uint64_t{1} << 30U;
    const auto storage = [](std::uint64_t id) {
        e::ak_master::StorageServer s{.server_id = id,
                                      .port = 7000,
                                      .rack = static_cast<std::uint32_t>(id),
                                      .power = 0,
                                      .capacity_bytes = 0};
        s.endpoint[0] = std::byte{0xfd};
        s.endpoint[15] = static_cast<std::byte>(id);
        return s;
    };
    // Six khold nodes register, half of them through a follower, which
    // forwards to the leader's controller; each then reports its drive.
    std::uint64_t seq = 0;
    for (std::uint64_t id = 1; id <= 6; ++id) {
        auto& via = id % 2 == 0 ? *follower : *leader;
        const auto a =
            via.module().register_storage_server(storage(id), e::volume_backend_kind::khold);
        BOOST_TEST((a._outcome == e::storage_server_outcome::added),
                   "server " << id << ": " << a._reason);
        ak::proto::Report r;
        r.server_id = id;
        r.report_seq = ++seq;
        ak::proto::Capacity cap;
        cap.link_mbps = 25'000;
        cap.drives.push_back({.drive = 0,
                              .capacity_bytes = 4096 * gib,
                              .read_iops = 400'000,
                              .write_iops = 200'000});
        r.body = cap;
        const auto bytes = ak::proto::encode_report(r);
        BOOST_REQUIRE(bytes.has_value());
        BOOST_TEST(leader->module().volume_host().on_reports(id, {*bytes}));
    }
    // The hold master has no servers: io2 cannot be placed.
    const e::volume_spec io2{._id = 0x78,
                             ._lineage = 0x78,
                             ._capacity_blocks = 1U << 21U,
                             ._provisioned = true,
                             ._iops = 3000,
                             ._mib_per_s = 125};
    BOOST_TEST(
        (follower->module().volume_backend().create(io2) == e::volume_refusal::no_placement));
    // A hold server registers with the hold master, not with khold.
    auto hold9 = storage(9);
    hold9.capacity_bytes = 1024 * gib;
    BOOST_TEST(
        (follower->module().register_storage_server(hold9, e::volume_backend_kind::hold)._outcome ==
         e::storage_server_outcome::added));

    // gp3 is placed by khold: its layouts go out through the link sink.
    const e::volume_spec gp3{._id = 0x77,
                             ._lineage = 0x1077,
                             ._capacity_blocks = std::uint64_t{10} * (gib / 512),
                             ._iops = 3000,
                             ._mib_per_s = 125};
    BOOST_TEST((follower->module().volume_backend().create(gp3) == e::volume_refusal::none));
    BOOST_TEST(metric(*leader, "khold_layouts_sent") > 0.0);
    const auto cond = follower->module().volume_backend().condition(0x77);
    BOOST_REQUIRE(cond.has_value());
    BOOST_TEST(cond->_capacity_blocks == gp3._capacity_blocks);

    // The leader stops: the next one rebuilds khold's controller from the
    // committed records, and knows the volume.
    leader->stop();
    c.settle();
    auto* next = controllers_on();
    BOOST_REQUIRE(next != nullptr);
    BOOST_TEST(next != leader);
    BOOST_TEST(next->module().volume_backend().condition(0x77).has_value());
    BOOST_TEST((next->module().volume_backend().create(gp3) == e::volume_refusal::none));
}
#endif

namespace {

/// The certificates the fleet test uses: one CA issues the members' node
/// certificate, the admin client's, another client's and helm's.
struct fleet_pki {
    raft::testing::certificate_authority ca;
    std::filesystem::path dir;

    explicit fleet_pki(const std::filesystem::path& d) : dir(d / "pki") {
        std::filesystem::create_directories(dir);
        std::ofstream(dir / "ca.pem") << ca.root_certificate_pem();
        write("node", leaf("node", {"urn:kythira:node:ops"}, true));
        write("other", leaf("other", {"urn:kythira:node:other"}, false));
        write("metal", leaf("metal", {"urn:kythira:node:metal"}, false));
    }

    auto leaf(const std::string& cn, std::vector<std::string> uris, bool server)
        -> raft::testing::pem_material {
        raft::testing::leaf_certificate_options o;
        o.subject.common_name = cn;
        o.uri_names = std::move(uris);
        if (server) {
            o.ip_addresses = {"127.0.0.1"};
        }
        o.server_auth = server;
        o.client_auth = true;
        return ca.issue(o);
    }

    auto write(const std::string& name, const raft::testing::pem_material& m) -> void {
        std::ofstream(dir / (name + ".pem")) << m.chain_pem;
        std::ofstream(dir / (name + ".key")) << m.private_key_pem;
    }

    [[nodiscard]] auto path(const std::string& file) const -> std::string {
        return (dir / file).string();
    }
};

/// One call to `port`'s `path` (the admin calls by default) as the client
/// `name` names.
auto admin_call(const fleet_pki& pki, const std::string& name, std::uint16_t port,
                const std::string& body, std::string_view path = e::k_admin_path)
    -> std::pair<unsigned, std::string> {
    kythira::mtls::client_config cc;
    cc.cert_path = pki.path(name + ".pem");
    cc.key_path = pki.path(name + ".key");
    cc.ca_path = pki.path("ca.pem");
    cc.pooled_per_endpoint = 0;
    const kythira::mtls::client client(cc);
    const auto r = client.request("POST", "https://127.0.0.1:" + std::to_string(port),
                                  std::string(path), body, "application/json", "ec2_module_test");
    if (!r) {
        return {0, {}};
    }
    return *r;
}

/// A blocking TLS client standing in for helm.
struct helm_link {
    boost::asio::io_context io;
    boost::asio::ssl::context ctx{boost::asio::ssl::context::tls_client};
    std::unique_ptr<boost::asio::ssl::stream<boost::asio::ip::tcp::socket>> stream;
    ak::proto::RecordDecoder decoder;

    helm_link(const raft::testing::pem_material& cert, const std::string& ca_pem,
              std::uint16_t port) {
        SSL_CTX_set_min_proto_version(ctx.native_handle(), TLS1_3_VERSION);
        ctx.use_certificate_chain(boost::asio::buffer(cert.chain_pem));
        ctx.use_private_key(boost::asio::buffer(cert.private_key_pem),
                            boost::asio::ssl::context::pem);
        ctx.add_certificate_authority(boost::asio::buffer(ca_pem));
        ctx.set_verify_mode(boost::asio::ssl::verify_peer);
        stream = std::make_unique<boost::asio::ssl::stream<boost::asio::ip::tcp::socket>>(io, ctx);
        stream->lowest_layer().connect({boost::asio::ip::make_address("127.0.0.1"), port});
        stream->handshake(boost::asio::ssl::stream_base::client);
    }

    auto send(ak::proto::RecordType type, const std::vector<std::byte>& payload) -> void {
        const auto framed = ak::proto::encode_record(type, payload);
        BOOST_REQUIRE(framed.has_value());
        boost::asio::write(*stream, boost::asio::buffer(framed->data(), framed->size()));
    }

    /// The next record, or nullopt once the listener closed.
    auto next() -> std::optional<ak::proto::Record> {
        for (;;) {
            auto r = decoder.next();
            if (r && r->has_value()) {
                return **r;
            }
            std::array<char, 4096> buf{};
            boost::system::error_code ec;
            const auto n = stream->read_some(boost::asio::buffer(buf), ec);
            if (ec) {
                return std::nullopt;
            }
            decoder.feed(
                std::span<const std::byte>{reinterpret_cast<const std::byte*>(buf.data()), n});
        }
    }
};

/// The servers DescribeServers lists on `port`, as JSON.
auto described(const fleet_pki& pki, std::uint16_t port) -> boost::json::array {
    const auto r = admin_call(pki, "node", port, R"({"Op":"DescribeServers"})");
    if (r.first != 200U) {
        return {};
    }
    return boost::json::parse(r.second).as_object().at("Servers").as_array();
}

template<typename Pred> auto eventually(Pred pred) -> bool {
    const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(15);
    while (std::chrono::steady_clock::now() < end) {
        if (pred()) {
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    return pred();
}

}  // namespace

BOOST_AUTO_TEST_CASE(the_fleet_layer_registers_links_and_signs) {
    temp_dir certs;
    fleet_pki pki(certs.path);
    constexpr std::uint64_t s7 = 7;
    constexpr std::uint64_t boot = 0x5151;
#if defined(KYTHIRA_SOFTHSM2_LIBRARY) && defined(KYTHIRA_SOFTHSM2_UTIL)
    // Every member signs with the same token key, as members do with one HSM.
    const auto token_dir = certs.path / "softhsm";
    std::filesystem::create_directories(token_dir / "tokens");
    std::ofstream(token_dir / "softhsm2.conf")
        << "directories.tokendir = " << (token_dir / "tokens").string() << "\n"
        << "objectstore.backend = file\nlog.level = ERROR\n";
    ::setenv("SOFTHSM2_CONF", (token_dir / "softhsm2.conf").c_str(), 1);  // NOLINT
    BOOST_REQUIRE(std::system((std::string(KYTHIRA_SOFTHSM2_UTIL) +       // NOLINT
                               " --init-token --free --label ec2 --so-pin 5678 --pin 1234"
                               " > /dev/null")
                                  .c_str()) == 0);
    const std::string signer_uri =
        std::string("pkcs11:token=ec2?module-path=") + KYTHIRA_SOFTHSM2_LIBRARY + "&pin-value=1234";
    std::string public_hex;
    {
        namespace p11 = kythira::pkcs11;
        auto s = p11::module::load(KYTHIRA_SOFTHSM2_LIBRARY).open(p11::uri::parse(signer_uri));
        const std::array<std::uint8_t, 1> id{1};
        const auto [pub, priv] = s.generate_ed25519_key_pair("controller-1", id);
        std::vector<std::byte> point;
        for (const auto b : s.ed25519_public_key(pub)) {
            point.push_back(static_cast<std::byte>(b));
        }
        public_hex = e::admin_detail::hex(point);
    }
    const bool can_sign = true;
#else
    const std::string signer_uri;
    const std::string public_hex(64, '1');
    const bool can_sign = false;
#endif
    cluster c(3, [&](std::size_t, env_map& env) {
        env["KYTHIRA_NODE_TLS_CERT"] = pki.path("node.pem");
        env["KYTHIRA_NODE_TLS_KEY"] = pki.path("node.key");
        env["KYTHIRA_NODE_TLS_CA"] = pki.path("ca.pem");
        env["EC2_LINK_PORT"] = "0";
        env["EC2_LINK_CA"] = pki.path("ca.pem");
        env["EC2_ADMIN_PORT"] = "0";
        env["EC2_ADMIN_CLIENTS"] = "urn:kythira:node:ops";
        env["EC2_HELM_CLIENTS"] = "urn:kythira:node:metal";
        env["EC2_FLEET_INTERVAL_MS"] = "50";
        if (!signer_uri.empty()) {
            env["EC2_SIGNER_PKCS11_URI"] = signer_uri;
        }
    });
    c.settle();
    auto& m0 = c.members[0]->module();
    auto& m1 = c.members[1]->module();
    auto& m2 = c.members[2]->module();

    // Only a listed client identity may call.
    BOOST_TEST(admin_call(pki, "other", m0.admin_port(), R"({"Op":"DescribeServers"})").first ==
               403U);
    // And each list opens its own path only: metal may not register
    // servers, nor an admin client order host power.
    BOOST_TEST(admin_call(pki, "metal", m0.admin_port(), R"({"Op":"DescribeServers"})").first ==
               403U);
    BOOST_TEST(admin_call(pki, "node", m0.admin_port(), R"({"Op":"Status","Server":7})",
                          e::k_helm_relay_path)
                   .first == 403U);

    // Registered on one member, seen on another.
    const auto reg =
        admin_call(pki, "node", m0.admin_port(),
                   R"({"Op":"RegisterServer","Server":7,"Cell":1,"Spine":1,"Rack":1})");
    BOOST_TEST_INFO(reg.second);
    BOOST_TEST(reg.first == 200U);
    BOOST_TEST(eventually([&] { return described(pki, m2.admin_port()).size() == 1U; }));

    // helm connects to a third member and reports: the ack comes once the
    // report committed, and every member sees the link.
    helm_link helm(pki.leaf("helm", {ak::proto::server_uri(s7)}, false),
                   pki.ca.root_certificate_pem(), m1.link_port());
    helm.send(ak::proto::RecordType::hello,
              *ak::proto::encode_hello({.server_id = s7, .boot_id = boot}));
    ak::proto::Inventory inv;
    inv.boot_id = boot;
    inv.cores_total = 8;
    inv.cores_free = 8;
    helm.send(ak::proto::RecordType::report,
              *ak::proto::encode_report({.server_id = s7, .report_seq = 1, .body = inv}));
    const auto ack = helm.next();
    BOOST_REQUIRE(ack.has_value());
    BOOST_TEST((ack->type == ak::proto::RecordType::report_ack));
    BOOST_TEST(eventually([&] {
        const auto list = described(pki, m0.admin_port());
        return list.size() == 1U && list[0].at("Connected").as_bool() &&
               list[0].at("BootId").to_number<std::uint64_t>() == boot;
    }));

    // metal's helm relay, on another member's admin listener: the link as
    // helm reported it, and an unknown server refused.
    const auto relay = [&](std::uint16_t port, const std::string& body) {
        return admin_call(pki, "metal", port, body, e::k_helm_relay_path);
    };
    BOOST_TEST(eventually([&] {
        const auto st = relay(m2.admin_port(), R"({"Op":"Status","Server":7})");
        if (st.first != 200U) {
            return false;
        }
        const auto o = boost::json::parse(st.second).as_object();
        return o.at("Connected").as_bool() && o.at("BootId").to_number<std::uint64_t>() == boot;
    }));
    BOOST_TEST(relay(m2.admin_port(),
                     R"({"Op":"Power","Server":99,"Action":"on","Origin":"metal:host:99"})")
                   .first == 404U);

    // The controller key: added on one member, made the signing key on
    // another, which signs a probe through its own signer first.
    const auto add = admin_call(
        pki, "node", m2.admin_port(),
        R"({"Op":"AddSigningKey","KeyId":1,"Backend":"hsm","Ref":"controller-1","PublicKey":")" +
            public_hex + R"("})");
    BOOST_TEST_INFO(add.second);
    BOOST_TEST(add.first == 200U);
    const auto use =
        admin_call(pki, "node", m1.admin_port(), R"({"Op":"UseSigningKey","KeyId":1})");
    BOOST_TEST_INFO(use.second);
    if (!can_sign) {
        BOOST_TEST(use.first == 409U);
        BOOST_TEST(use.second.find("KeyCannotSign") != std::string::npos);
        return;
    }
    BOOST_TEST(use.first == 200U);

    // A command recorded for server 7 is signed by the server group's
    // leader and reaches helm over its link, whichever member it is on.
    const auto rec =
        m0.group(e::group_kind::server)
            .propose(e::part_command(
                e::data_part::server_group,
                e::encode_command(e::record_command_command{
                    ._server_id = s7,
                    ._type = static_cast<std::uint16_t>(ak::helm::mailbox::Type::create_vm),
                    ._body = ak::helm::mailbox::encode_body(
                        ak::helm::mailbox::CreateVm{.vm_id = 100, .vcpus = 1, .memory_mib = 256}),
                    ._origin = "test/100"})));
    BOOST_REQUIRE(rec.has_value());
    std::optional<ak::proto::Record> envelope;
    while (auto r = helm.next()) {
        if (r->type == ak::proto::RecordType::envelope) {
            envelope = std::move(r);
            break;
        }
    }
    BOOST_REQUIRE(envelope.has_value());
    BOOST_TEST(eventually([&] {
        const auto list = described(pki, m2.admin_port());
        return list.size() == 1U && list[0].at("UnsignedCommands").to_number<std::uint64_t>() == 0U;
    }));

    // metal orders host power through the relay on a member that may not
    // lead: the order is recorded once whatever the retries, signed, and
    // sent to helm after the command before it.
    const std::string power =
        R"({"Op":"Power","Server":7,"Action":"cycle","Force":false,"Origin":"metal:host:7:step:1:cycle"})";
    const auto first = relay(m1.admin_port(), power);
    BOOST_TEST_INFO(first.second);
    BOOST_REQUIRE(first.first == 200U);
    const auto ordered = boost::json::parse(first.second).as_object();
    BOOST_TEST(ordered.at("Signed").as_bool());
    const auto again = relay(m2.admin_port(), power);
    BOOST_TEST_INFO(again.second);
    BOOST_REQUIRE(again.first == 200U);
    BOOST_TEST(boost::json::parse(again.second).as_object().at("Seq").to_number<std::uint64_t>() ==
               ordered.at("Seq").to_number<std::uint64_t>());
    // host_power is helm's own record, not a mailbox envelope.
    std::optional<ak::proto::Record> order;
    while (auto r = helm.next()) {
        if (r->type == ak::proto::RecordType::host_power) {
            order = std::move(r);
            break;
        }
    }
    BOOST_TEST(order.has_value());
    BOOST_TEST(eventually([&] {
        const auto st =
            relay(m0.admin_port(), R"({"Op":"Status","Server":7,"OriginPrefix":"metal:host:7:"})");
        if (st.first != 200U) {
            return false;
        }
        const auto o = boost::json::parse(st.second).as_object();
        return o.at("Pending").as_array().size() == 1U;
    }));
}
