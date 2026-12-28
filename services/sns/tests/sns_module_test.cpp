// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The SNS module on multi_raft (`.kiro/specs/sns-compatible-notifications/`
// task 9): whole nodes, each a Beast Raft transport, a node host and the
// module, with real sockets and real SigV4. One node keeps its topics and
// keeps publishing across restarts (the Raft log replays over the publish
// log it wrote before); in three nodes every node answers every request, a
// follower forwards to the leader, a subscription made on one node is
// confirmed by its link on another, and a notification published on any
// node is delivered once; every layer apart (KYTHIRA_SNS_ROLES): a
// gateway, an API node with no replica and a delivery node over three data
// nodes; the publish log moved to a segment node and back in place and the
// data role moved to a node that joins and back (task 10); and the settings
// a cluster refuses.

#define BOOST_TEST_MODULE sns_module_test
#include <boost/test/unit_test.hpp>

#include "sns_module.hpp"

#include <raft/kythira_node_host.hpp>
#include <raft/node_core.hpp>
#include <raft/sigv4_verifier.hpp>

#include <boost/asio.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>
#include <boost/json.hpp>

#include "test_ports.hpp"

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
#include <folly/init/Init.h>
#endif

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include <unistd.h>

namespace sn = kythira::service_node;
namespace sv4 = kythira::sigv4;
namespace http = boost::beast::http;
namespace json = boost::json;

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
namespace {
// The Folly backend's futures time out through folly::Timekeeper, which
// aborts the process unless folly::Init ran first.
struct folly_init_fixture {
    folly_init_fixture() {
        int argc = 1;
        char* argv_data[] = {const_cast<char*>("sns_module_test"), nullptr};
        char** argv = argv_data;
        _init = std::make_unique<folly::Init>(&argc, &argv);
    }
    std::unique_ptr<folly::Init> _init;
};
}  // namespace
BOOST_GLOBAL_FIXTURE(folly_init_fixture);
#endif

namespace {

using host_type = sn::kythira_node_host;
using module_type = kythira::sns_node::sns_module<host_type>;

constexpr std::string_view k_secret = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";

struct temp_dir {
    std::filesystem::path path;
    temp_dir() {
        path = std::filesystem::temp_directory_path() /
               ("sns_module_test_" + std::to_string(::getpid()) + "_" +
                std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        std::filesystem::create_directories(path);
        std::ofstream(path / "keys") << "AKIDADMIN " << k_secret << " 111122223333 admin admin\n";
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

auto form_escape(std::string_view v) -> std::string {
    static constexpr std::string_view hex = "0123456789ABCDEF";
    std::string out;
    for (const char c : v) {
        const auto u = static_cast<unsigned char>(c);
        if (std::isalnum(u) != 0 || c == '-' || c == '_' || c == '.' || c == '~') {
            out.push_back(c);
        } else {
            out.push_back('%');
            out.push_back(hex[u >> 4U]);
            out.push_back(hex[u & 0xFU]);
        }
    }
    return out;
}

auto element(const std::string& xml, std::string_view tag) -> std::string {
    const auto open = "<" + std::string(tag) + ">";
    const auto close = "</" + std::string(tag) + ">";
    const auto a = xml.find(open);
    const auto b = xml.find(close, a);
    if (a == std::string::npos || b == std::string::npos) {
        return {};
    }
    return xml.substr(a + open.size(), b - a - open.size());
}

auto send(std::uint16_t port, http::verb verb, const std::string& target,
          const std::vector<std::pair<std::string, std::string>>& headers, const std::string& body)
    -> http::response<http::string_body> {
    boost::asio::io_context io;
    boost::beast::tcp_stream stream(io);
    stream.expires_after(std::chrono::seconds(20));
    stream.connect(
        boost::asio::ip::tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), port));
    http::request<http::string_body> req{verb, target, 11};
    for (const auto& [k, v] : headers) {
        req.set(k, v);
    }
    req.body() = body;
    req.prepare_payload();
    http::write(stream, req);
    boost::beast::flat_buffer buf;
    // Read through a parser and release its message: clang-analyzer's Move
    // checker loses track of the message beast's read(stream, buf, res)
    // moves out of its own internal parser, and calls `res` moved-from.
    http::response_parser<http::string_body> parser;
    http::read(stream, buf, parser);
    boost::system::error_code ec;
    (void)stream.socket().shutdown(boost::asio::ip::tcp::socket::shutdown_both, ec);
    return parser.release();
}

/// An HTTP endpoint on a free loopback port that keeps every POST body.
class subscriber {
public:
    subscriber() : _acceptor(_io, {boost::asio::ip::make_address("127.0.0.1"), 0}) {
        _thread = std::thread([this] { serve(); });
    }
    ~subscriber() {
        _stop = true;
        boost::system::error_code ec;
        // Wake the blocking accept with a connection of our own.
        try {
            boost::asio::io_context io;
            boost::asio::ip::tcp::socket s(io);
            s.connect({boost::asio::ip::make_address("127.0.0.1"), port()});
        } catch (const std::exception&) {
        }
        _thread.join();
        (void)_acceptor.close(ec);
    }
    subscriber(const subscriber&) = delete;
    auto operator=(const subscriber&) -> subscriber& = delete;
    subscriber(subscriber&&) = delete;
    auto operator=(subscriber&&) -> subscriber& = delete;

    [[nodiscard]] auto port() const -> std::uint16_t { return _acceptor.local_endpoint().port(); }
    [[nodiscard]] auto url() const -> std::string {
        return "http://127.0.0.1:" + std::to_string(port()) + "/hook";
    }

    /// The bodies received so far, waiting up to 20 seconds for `count`.
    auto wait(std::size_t count) -> std::vector<json::object> {
        return wait_until([count](const auto& bodies) { return bodies.size() >= count; });
    }

    /// The bodies received so far, waiting up to 20 seconds for `done` to
    /// hold of them.
    template<typename Done> auto wait_until(Done done) -> std::vector<json::object> {
        std::unique_lock lock(_mu);
        _cv.wait_for(lock, std::chrono::seconds(20), [&] { return done(_bodies); });
        return _bodies;
    }

private:
    boost::asio::io_context _io;
    boost::asio::ip::tcp::acceptor _acceptor;
    std::thread _thread;
    std::atomic<bool> _stop{false};
    std::mutex _mu;
    std::condition_variable _cv;
    std::vector<json::object> _bodies;

    void serve() {
        while (!_stop) {
            boost::asio::ip::tcp::socket s(_io);
            boost::system::error_code ec;
            (void)_acceptor.accept(s, ec);
            if (ec || _stop) {
                continue;
            }
            try {
                boost::beast::flat_buffer buf;
                for (;;) {
                    http::request<http::string_body> req;
                    http::read(s, buf, req);
                    {
                        const std::scoped_lock lock(_mu);
                        _bodies.push_back(json::parse(req.body()).as_object());
                    }
                    _cv.notify_all();
                    http::response<http::string_body> res{http::status::ok, req.version()};
                    res.keep_alive(req.keep_alive());
                    res.prepare_payload();
                    http::write(s, res);
                    if (!req.keep_alive()) {
                        break;
                    }
                }
            } catch (const std::exception&) {
            }
        }
    }
};

using env_map = std::map<std::string, std::string, std::less<>>;

constexpr std::string_view k_forward_secret = "forwarding-secret-0123456789";

/// One whole node: transport, host and the module, stand-alone (sns_node's
/// durable shape).
class node {
public:
    explicit node(env_map env) : _env(std::move(env)) {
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
        auto m = std::make_unique<module_type>(true);
        _module = m.get();
        plan.modules.push_back(std::move(m));
        plan.spaces.push_back(sn::group_space::standalone(sn::module_numbers::sns));
        _runner = std::make_unique<sn::node_runner<host_type>>(std::move(plan), _config);
        _runner->start(*_host, lookup);
    }
    ~node() { stop(); }
    node(const node&) = delete;
    auto operator=(const node&) -> node& = delete;
    node(node&&) = delete;
    auto operator=(node&&) -> node& = delete;

    void stop() {
        if (_runner) {
            _runner->stop([this] { _stack->shutdown(); });
            _runner.reset();
        }
        _host.reset();
        _stack.reset();
    }

    [[nodiscard]] auto port() const -> std::uint16_t { return _module->api_port(); }
    [[nodiscard]] auto module() const -> module_type& { return *_module; }

    /// One signed query-protocol call.
    /// `action` signed with `secret` (the admin key's by default).
    auto call(std::string_view action,
              const std::vector<std::pair<std::string, std::string>>& in = {},
              std::string_view secret = k_secret) -> http::response<http::string_body> {
        std::string body = "Action=" + std::string(action) + "&Version=2010-03-31";
        for (const auto& [k, v] : in) {
            body += "&" + form_escape(k) + "=" + form_escape(v);
        }
        const auto now = std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now());
        const auto amz_date = sv4::detail::format_amz_date(now);
        const std::vector<std::pair<std::string, std::string>> headers{
            {"Content-Type", "application/x-www-form-urlencoded; charset=utf-8"},
            {"Host", "localhost"},
            {"X-Amz-Date", amz_date}};
        sv4::service_rules rules;
        rules.service = "sns";
        const sv4::credential_scope scope{amz_date.substr(0, 8), "us-east-1", "sns"};
        auto signing = headers;
        signing.emplace_back(
            "Authorization",
            "AWS4-HMAC-SHA256 Credential=AKIDADMIN/" + scope.text() +
                ", SignedHeaders=content-type;host;x-amz-date, Signature=" + std::string(64, '0'));
        const auto parsed = sv4::parse(sv4::request{"POST", "/", "", signing, body}, rules, now);
        BOOST_REQUIRE_MESSAGE(parsed.has_value(), parsed.error().message);
        auto& auth = signing.back().second;
        auth.replace(auth.size() - 64, 64,
                     sv4::compute_signature(*parsed, sv4::derive_signing_key(secret, scope)));
        return send(port(), http::verb::post, "/", signing, body);
    }

    /// `call` until it answers 200 or `deadline` passes (an election, or a
    /// follower that has not heard of its leader yet, answers retryably).
    auto call_until_ok(std::string_view action,
                       const std::vector<std::pair<std::string, std::string>>& in = {},
                       std::chrono::seconds deadline = std::chrono::seconds(20))
        -> http::response<http::string_body> {
        const auto end = std::chrono::steady_clock::now() + deadline;
        for (;;) {
            auto r = call(action, in);
            if (r.result_int() == 200U || std::chrono::steady_clock::now() > end) {
                return r;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    }

    /// An unsigned GET of a link a node minted (`http://127.0.0.1:<port>/...`).
    auto open(const std::string& url) -> http::response<http::string_body> {
        const auto path = url.find('/', url.find("//") + 2);
        BOOST_REQUIRE(path != std::string::npos);
        return send(port(), http::verb::get, url.substr(path), {{"Host", "localhost"}}, "");
    }

    /// One data-role membership call (`sns_membership.hpp`), signed with
    /// the forwarding secret as an operator's tool would.
    auto membership(std::string_view path, const std::string& body = "{}")
        -> http::response<http::string_body> {
        const auto signature = kythira::sns::forward::sign(
            k_forward_secret, kythira::sns::forward::signed_text(path, body),
            std::chrono::system_clock::now());
        return send(port(), http::verb::post, std::string(path),
                    {{"Host", "localhost"},
                     {"Content-Type", "application/json"},
                     {std::string(kythira::sns::forward::k_header), signature}},
                    body);
    }

    [[nodiscard]] auto metric(std::string_view name) const -> double {
        for (const auto& m : _module->metrics()) {
            if (m.name == name) {
                return m.value;
            }
        }
        return 0;
    }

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
        {"SNS_LISTEN", "127.0.0.1:" + std::to_string(api_port)},
        {"SNS_STATIC_KEYS_FILE", (dir.path / "keys").string()},
        {"SNS_FORWARD_SECRET", std::string(k_forward_secret)},
        {"SNS_DELIVERY_IDLE_MS", "20"},
        {"KYTHIRA_ELECTION_TIMEOUT_MIN_MS", "150"},
        {"KYTHIRA_ELECTION_TIMEOUT_MAX_MS", "300"},
        {"KYTHIRA_HEARTBEAT_INTERVAL_MS", "40"},
        {"KYTHIRA_LOG_LEVEL", "warning"},
    };
}

/// A signing key and certificate every node of a cluster shares.
void write_signing_key(const temp_dir& dir) {
    const auto now_s = std::chrono::duration_cast<std::chrono::seconds>(
                           std::chrono::system_clock::now().time_since_epoch())
                           .count();
    const auto key = kythira::sns::signing_key::generate("sns.test", now_s - 60);
    std::ofstream(dir.path / "sign.key") << key.private_key_pem();
    std::ofstream(dir.path / "sign.crt") << key.certificate_pem();
}

}  // namespace

BOOST_AUTO_TEST_SUITE(sns_module)

BOOST_AUTO_TEST_CASE(one_node_keeps_its_topics_and_publishes_across_restarts) {
    temp_dir dir;
    const auto raft_port = kythira::testing::free_port();
    const auto api_port = kythira::testing::free_port();
    auto env = base_env(dir, "1", raft_port, api_port);
    env["SNS_ENDPOINT"] = "http://127.0.0.1:" + std::to_string(api_port);
    subscriber hook;
    std::string arn;
    {
        node n(env);
        BOOST_TEST(n.module().health().healthy);
        auto r = n.call_until_ok("CreateTopic", {{"Name", "orders"}});
        BOOST_TEST_REQUIRE(r.result_int() == 200U, r.body());
        arn = element(r.body(), "TopicArn");
        BOOST_TEST(arn == "arn:aws:sns:us-east-1:111122223333:orders");
        r = n.call_until_ok("Subscribe",
                            {{"TopicArn", arn}, {"Protocol", "http"}, {"Endpoint", hook.url()}});
        BOOST_TEST_REQUIRE(r.result_int() == 200U, r.body());
        const auto confirmation = hook.wait(1);
        BOOST_TEST_REQUIRE(confirmation.size() == 1U);
        r = n.open(std::string(confirmation[0].at("SubscribeURL").as_string()));
        BOOST_TEST_REQUIRE(r.result_int() == 200U, r.body());
        for (int i = 0; i < 3; ++i) {
            r = n.call_until_ok("Publish",
                                {{"TopicArn", arn}, {"Message", "before " + std::to_string(i)}});
            BOOST_TEST_REQUIRE(r.result_int() == 200U, r.body());
        }
        BOOST_TEST_REQUIRE(hook.wait(4).size() == 4U);
    }
    // Twice: each start replays the Raft log over the publish log the run
    // before wrote, and must neither refuse those appends (which halts the
    // group's apply loop, so nothing commits) nor deliver anything again.
    for (int round = 0; round < 2; ++round) {
        node again(env);
        auto r = again.call_until_ok("ListSubscriptionsByTopic", {{"TopicArn", arn}});
        BOOST_TEST_REQUIRE(r.result_int() == 200U, r.body());
        BOOST_TEST(element(r.body(), "Endpoint") == hook.url());
        r = again.call_until_ok("Publish",
                                {{"TopicArn", arn}, {"Message", "after " + std::to_string(round)}},
                                std::chrono::seconds(10));
        BOOST_TEST_REQUIRE(r.result_int() == 200U, r.body());
        const auto got = hook.wait(5 + static_cast<std::size_t>(round));
        BOOST_TEST_REQUIRE(got.size() == 5U + static_cast<std::size_t>(round));
        BOOST_TEST(got.back().at("Message").as_string() == "after " + std::to_string(round));
    }
}

BOOST_AUTO_TEST_CASE(a_node_keeps_its_topic_group_count) {
    // Two groups: topics in both survive a restart, and a restart with
    // another SNS_TOPIC_GROUPS is refused rather than routing topics to
    // groups that do not hold them.
    temp_dir dir;
    const auto raft_port = kythira::testing::free_port();
    const auto api_port = kythira::testing::free_port();
    auto env = base_env(dir, "1", raft_port, api_port);
    env["SNS_TOPIC_GROUPS"] = "2";
    std::vector<std::string> arns;
    {
        node n(env);
        BOOST_TEST(n.metric("topic_groups") == 2);
        for (int i = 0; i < 6; ++i) {
            auto r = n.call_until_ok("CreateTopic", {{"Name", "kept-" + std::to_string(i)}});
            BOOST_TEST_REQUIRE(r.result_int() == 200U, r.body());
            arns.push_back(element(r.body(), "TopicArn"));
        }
        // Six names land in both groups (the hash is fixed), and each
        // commit needed its group's leader: this node alone.
        BOOST_TEST(n.metric("topic_groups_led") == 2);
    }
    {
        node again(env);
        for (const auto& arn : arns) {
            const auto r = again.call_until_ok("GetTopicAttributes", {{"TopicArn", arn}});
            BOOST_TEST(r.result_int() == 200U, r.body());
        }
    }
    env["SNS_TOPIC_GROUPS"] = "3";
    try {
        node refused(env);
        BOOST_FAIL("a restart with another group count started");
    } catch (const std::exception& e) {
        BOOST_TEST(std::string(e.what()).find("topic groups") != std::string::npos, e.what());
    }
}

BOOST_AUTO_TEST_CASE(a_data_node_keeps_its_publish_log_on_a_segment_node) {
    // Requirement 10.2: a data node without `segments` keeps its publish
    // log in a volume on the segment node SNS_SEGMENT_NODES places it on;
    // across a restart it replays its Raft log over that volume and goes on
    // delivering from it.
    temp_dir dir;
    const auto raft = kythira::testing::free_port_block(2);
    const auto api = kythira::testing::free_port_block(2);
    const auto segment_nodes = "9=127.0.0.1:" + std::to_string(api + 1);
    auto seg_env = base_env(dir, "9", static_cast<std::uint16_t>(raft + 1),
                            static_cast<std::uint16_t>(api + 1));
    seg_env["KYTHIRA_SNS_ROLES"] = "segments";
    seg_env["SNS_SEGMENT_NODES"] = segment_nodes;
    node segment_node(seg_env);
    // A segment node serves no clients.
    BOOST_TEST(segment_node.call("ListTopics").result_int() == 404U);

    auto env =
        base_env(dir, "1", static_cast<std::uint16_t>(raft), static_cast<std::uint16_t>(api));
    env["KYTHIRA_SNS_ROLES"] = "gateway,front_end,data,delivery";
    env["SNS_SEGMENT_NODES"] = segment_nodes;
    env["SNS_ENDPOINT"] = "http://127.0.0.1:" + std::to_string(api);
    subscriber hook;
    std::string arn;
    {
        node n(env);
        BOOST_TEST(n.metric("publish_log_on_volume") == 1);
        auto r = n.call_until_ok("CreateTopic", {{"Name", "orders"}});
        BOOST_TEST_REQUIRE(r.result_int() == 200U, r.body());
        arn = element(r.body(), "TopicArn");
        r = n.call_until_ok("Subscribe",
                            {{"TopicArn", arn}, {"Protocol", "http"}, {"Endpoint", hook.url()}});
        BOOST_TEST_REQUIRE(r.result_int() == 200U, r.body());
        const auto confirmation = hook.wait(1);
        BOOST_TEST_REQUIRE(confirmation.size() == 1U);
        r = n.open(std::string(confirmation[0].at("SubscribeURL").as_string()));
        BOOST_TEST_REQUIRE(r.result_int() == 200U, r.body());
        for (int i = 0; i < 3; ++i) {
            r = n.call_until_ok("Publish",
                                {{"TopicArn", arn}, {"Message", "before " + std::to_string(i)}});
            BOOST_TEST_REQUIRE(r.result_int() == 200U, r.body());
        }
        BOOST_TEST_REQUIRE(hook.wait(4).size() == 4U);
    }
    BOOST_TEST(segment_node.metric("segment_volumes") == 1);
    // Nothing of the log is on the data node's own disk.
    BOOST_TEST(!std::filesystem::exists(dir.path / "1" / "segments"));
    {
        node again(env);
        auto r = again.call_until_ok("Publish", {{"TopicArn", arn}, {"Message", "after"}},
                                     std::chrono::seconds(10));
        BOOST_TEST_REQUIRE(r.result_int() == 200U, r.body());
        const auto got = hook.wait(5);
        BOOST_TEST_REQUIRE(got.size() == 5U);
        BOOST_TEST(got.back().at("Message").as_string() == "after");
    }
}

BOOST_AUTO_TEST_CASE(an_sse_topic_is_sealed_in_the_log_and_delivered_in_the_clear) {
    // SNS_KMS=local: the front end seals a KmsMasterKeyId topic's messages,
    // the log holds ciphertext, and delivery opens them (Requirement 9.1).
    temp_dir dir;
    const auto raft_port = kythira::testing::free_port();
    const auto api_port = kythira::testing::free_port();
    auto env = base_env(dir, "1", raft_port, api_port);
    env["SNS_ENDPOINT"] = "http://127.0.0.1:" + std::to_string(api_port);
    std::ofstream(dir.path / "kms-passphrase") << "a passphrase for the test\n";
    env["SNS_KMS"] = "local";
    env["SNS_KMS_PASSPHRASE_FILE"] = (dir.path / "kms-passphrase").string();
    subscriber hook;
    node n(env);
    auto r = n.call_until_ok("CreateTopic", {{"Name", "secret"},
                                             {"Attributes.entry.1.key", "KmsMasterKeyId"},
                                             {"Attributes.entry.1.value", "alias/sns-test"}});
    BOOST_TEST_REQUIRE(r.result_int() == 200U, r.body());
    const auto arn = element(r.body(), "TopicArn");
    r = n.call_until_ok("Subscribe",
                        {{"TopicArn", arn}, {"Protocol", "http"}, {"Endpoint", hook.url()}});
    BOOST_TEST_REQUIRE(r.result_int() == 200U, r.body());
    const auto confirmation = hook.wait(1);
    BOOST_TEST_REQUIRE(confirmation.size() == 1U);
    r = n.open(std::string(confirmation[0].at("SubscribeURL").as_string()));
    BOOST_TEST_REQUIRE(r.result_int() == 200U, r.body());
    r = n.call_until_ok("Publish", {{"TopicArn", arn}, {"Message", "plain words in the clear"}});
    BOOST_TEST_REQUIRE(r.result_int() == 200U, r.body());
    const auto got = hook.wait(2);
    BOOST_TEST_REQUIRE(got.size() == 2U);
    BOOST_TEST(got[1].at("Message").as_string() == "plain words in the clear");
    // Nothing in the publish log on disk reads as the message.
    for (const auto& e : std::filesystem::recursive_directory_iterator(dir.path / "1")) {
        if (e.is_regular_file()) {
            std::ifstream in(e.path(), std::ios::binary);
            const std::string bytes((std::istreambuf_iterator<char>(in)),
                                    std::istreambuf_iterator<char>());
            BOOST_TEST(bytes.find("plain words in the clear") == std::string::npos,
                       e.path().string());
        }
    }
}

BOOST_AUTO_TEST_CASE(every_node_of_three_answers_and_delivers_once) {
    temp_dir dir;
    write_signing_key(dir);
    const auto raft = kythira::testing::free_port_block(3);
    const auto api = kythira::testing::free_port_block(3);
    std::string peers;
    std::string endpoints;
    for (int i = 0; i < 3; ++i) {
        const auto sep = std::string(i == 0 ? "" : ",") + std::to_string(i + 1);
        peers += sep + "=127.0.0.1:" + std::to_string(raft + i);
        endpoints += sep + "=http://127.0.0.1:" + std::to_string(api + i);
    }
    std::vector<std::unique_ptr<node>> nodes(3);
    std::vector<std::thread> starting;
    for (int i = 0; i < 3; ++i) {
        auto env = base_env(dir, std::to_string(i + 1), static_cast<std::uint16_t>(raft + i),
                            static_cast<std::uint16_t>(api + i));
        env["KYTHIRA_NODE_PEERS"] = peers;
        env["SNS_PEER_ENDPOINTS"] = endpoints;
        env["SNS_ENDPOINT"] = "http://127.0.0.1:" + std::to_string(api + i);
        env["SNS_SIGNING_KEY_FILE"] = (dir.path / "sign.key").string();
        env["SNS_SIGNING_CERT_FILE"] = (dir.path / "sign.crt").string();
        starting.emplace_back(
            [&nodes, i, env] { nodes[static_cast<std::size_t>(i)] = std::make_unique<node>(env); });
    }
    for (auto& t : starting) {
        t.join();
    }

    subscriber hook;
    auto r = nodes[0]->call_until_ok("CreateTopic", {{"Name", "orders"}});
    BOOST_TEST_REQUIRE(r.result_int() == 200U, r.body());
    const auto arn = element(r.body(), "TopicArn");
    // Read back on another node at once: a forwarded write waits for the
    // forwarding replica to apply it before answering.
    r = nodes[1]->call_until_ok(
        "Subscribe", {{"TopicArn", arn}, {"Protocol", "http"}, {"Endpoint", hook.url()}});
    BOOST_TEST_REQUIRE(r.result_int() == 200U, r.body());
    const auto confirmation = hook.wait(1);
    BOOST_TEST_REQUIRE(confirmation.size() == 1U);
    BOOST_TEST(confirmation[0].at("Type").as_string() == "SubscriptionConfirmation");
    // The link names the node that minted it; any node confirms it.
    r = nodes[2]->open(std::string(confirmation[0].at("SubscribeURL").as_string()));
    BOOST_TEST_REQUIRE(r.result_int() == 200U, r.body());

    for (int i = 0; i < 3; ++i) {
        r = nodes[static_cast<std::size_t>(i)]->call_until_ok(
            "Publish", {{"TopicArn", arn}, {"Message", "from " + std::to_string(i)}});
        BOOST_TEST_REQUIRE(r.result_int() == 200U, r.body());
    }
    auto got = hook.wait(4);
    BOOST_TEST_REQUIRE(got.size() == 4U);
    std::vector<std::string> messages;
    for (std::size_t i = 1; i < got.size(); ++i) {
        BOOST_TEST(got[i].at("Type").as_string() == "Notification");
        messages.emplace_back(got[i].at("Message").as_string());
    }
    std::sort(messages.begin(), messages.end());
    BOOST_TEST((messages == std::vector<std::string>{"from 0", "from 1", "from 2"}));

    double forwarded = 0;
    double leases = 0;
    for (const auto& n : nodes) {
        forwarded += n->metric("proposals_forwarded");
        leases += n->metric("leases_acquired");
    }
    // Two of the three nodes follow, and each forwarded at least its
    // publish; one worker holds the topic's one delivery partition.
    BOOST_TEST(forwarded >= 2);
    BOOST_TEST(leases == 1);
    // Nothing more arrives: each notification went out once.
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    BOOST_TEST(hook.wait(4).size() == 4U);
}

BOOST_AUTO_TEST_CASE(every_layer_apart_serves_clients) {
    // Three data nodes hold the group; a fourth runs the front end with no
    // replica, reaching them over SNS_DATA_ENDPOINTS; a fifth, the gateway,
    // checks each client's signature and hands the request to the front
    // end over SNS_FRONT_END_ENDPOINTS; a sixth delivers, reading the log
    // and committing leases and cursors through the data nodes, and alone
    // sends anything to a subscriber: the front end hands it Subscribe's
    // confirmation over SNS_DELIVERY_ENDPOINTS. Every link names the
    // gateway, which passes the unsigned GETs on whole. No node has a key
    // file: the front end and the delivery node share a signing key sealed
    // in the topic state.
    temp_dir dir;
    const auto raft = kythira::testing::free_port_block(6);
    const auto api = kythira::testing::free_port_block(6);
    const auto front_url = "http://127.0.0.1:" + std::to_string(api + 3);
    const auto public_url = "http://127.0.0.1:" + std::to_string(api + 4);
    const auto delivery_url = "http://127.0.0.1:" + std::to_string(api + 5);
    std::string peers;
    std::string endpoints;
    std::string data_urls;
    for (int i = 0; i < 3; ++i) {
        const auto sep = std::string(i == 0 ? "" : ",");
        const auto url = "http://127.0.0.1:" + std::to_string(api + i);
        peers += sep + std::to_string(i + 1) + "=127.0.0.1:" + std::to_string(raft + i);
        endpoints += sep + std::to_string(i + 1) + "=" + url;
        data_urls += sep + url;
    }
    const auto with_common = [&](env_map env) {
        env["SNS_ENDPOINT"] = public_url;
        return env;
    };
    std::vector<std::unique_ptr<node>> data(3);
    std::vector<std::thread> starting;
    for (int i = 0; i < 3; ++i) {
        auto env =
            with_common(base_env(dir, std::to_string(i + 1), static_cast<std::uint16_t>(raft + i),
                                 static_cast<std::uint16_t>(api + i)));
        env["KYTHIRA_SNS_ROLES"] = "data,segments";
        env["KYTHIRA_NODE_PEERS"] = peers;
        env["SNS_PEER_ENDPOINTS"] = endpoints;
        // The delivery layer's capacity loop, deciding only: the leader
        // runs it on the member list the delivery node reports to.
        env["KYTHIRA_SNS_CAPACITY"] = "delivery";
        env["KYTHIRA_SNS_CAPACITY_INTERVAL_MS"] = "100";
        // No Docker here: the manager's listings fail and are retried,
        // and a dry run calls no provider.
        env["KYTHIRA_SNS_CAPACITY_DOCKER_URL"] = "http://127.0.0.1:1";
        env["KYTHIRA_SNS_CAPACITY_DOCKER_IMAGE"] = "kythira/sns_node:test";
        env["KYTHIRA_SNS_CAPACITY_DOCKER_NETWORK"] = "sns-test";
        env["KYTHIRA_SNS_CAPACITY_DOCKER_CLUSTER"] = "sns-test";
        env["SNS_MEMBERSHIP_INTERVAL_MS"] = "100";
        starting.emplace_back(
            [&data, i, env] { data[static_cast<std::size_t>(i)] = std::make_unique<node>(env); });
    }
    for (auto& t : starting) {
        t.join();
    }
    auto api_env = with_common(base_env(dir, "4", static_cast<std::uint16_t>(raft + 3),
                                        static_cast<std::uint16_t>(api + 3)));
    api_env["KYTHIRA_SNS_ROLES"] = "front_end";
    api_env["SNS_DATA_ENDPOINTS"] = data_urls;
    api_env["SNS_DELIVERY_ENDPOINTS"] = delivery_url;
    node api_node(api_env);
    auto delivery_env = with_common(base_env(dir, "6", static_cast<std::uint16_t>(raft + 5),
                                             static_cast<std::uint16_t>(api + 5)));
    delivery_env["KYTHIRA_SNS_ROLES"] = "delivery";
    delivery_env["SNS_DATA_ENDPOINTS"] = data_urls;
    delivery_env["SNS_MEMBERSHIP_INTERVAL_MS"] = "100";
    node deliverer(delivery_env);
    auto gateway_env = with_common(base_env(dir, "5", static_cast<std::uint16_t>(raft + 4),
                                            static_cast<std::uint16_t>(api + 4)));
    gateway_env["KYTHIRA_SNS_ROLES"] = "gateway";
    gateway_env["SNS_FRONT_END_ENDPOINTS"] = front_url;
    node front(gateway_env);

    // Neither a data node nor a front end apart serves clients itself.
    BOOST_TEST(data[0]->call("ListTopics").result_int() == 404U);
    BOOST_TEST(api_node.call("ListTopics").result_int() == 404U);
    BOOST_TEST(deliverer.call("ListTopics").result_int() == 404U);
    // A bad signature stops at the gateway.
    BOOST_TEST(
        front.call("ListTopics", {}, "not-the-secret-key-0000000000000000000").result_int() ==
        403U);
    BOOST_TEST(front.metric("gateway_calls") == 0);

    subscriber hook;
    auto r = front.call_until_ok("CreateTopic", {{"Name", "orders"}});
    BOOST_TEST_REQUIRE(r.result_int() == 200U, r.body());
    const auto arn = element(r.body(), "TopicArn");
    r = front.call_until_ok("Subscribe",
                            {{"TopicArn", arn}, {"Protocol", "http"}, {"Endpoint", hook.url()}});
    BOOST_TEST_REQUIRE(r.result_int() == 200U, r.body());
    const auto confirmation = hook.wait(1);
    BOOST_TEST_REQUIRE(confirmation.size() == 1U);
    const auto link = std::string(confirmation[0].at("SubscribeURL").as_string());
    BOOST_TEST(link.starts_with(public_url));
    r = front.open(link);
    BOOST_TEST_REQUIRE(r.result_int() == 200U, r.body());
    for (int i = 0; i < 3; ++i) {
        r = front.call_until_ok("Publish",
                                {{"TopicArn", arn}, {"Message", "m" + std::to_string(i)}});
        BOOST_TEST_REQUIRE(r.result_int() == 200U, r.body());
    }
    const auto got = hook.wait(4);
    BOOST_TEST_REQUIRE(got.size() == 4U);
    // Delivered by the delivery node, signed with the shared key, its
    // certificate served by the API node: the signature verifies.
    const auto cert_url = std::string(got[1].at("SigningCertURL").as_string());
    BOOST_TEST(cert_url.starts_with(public_url));
    const auto cert = front.open(cert_url);
    BOOST_TEST_REQUIRE(cert.result_int() == 200U);
    const auto& note = got[1];
    const std::string signed_text =
        "Message\n" + std::string(note.at("Message").as_string()) + "\nMessageId\n" +
        std::string(note.at("MessageId").as_string()) + "\nTimestamp\n" +
        std::string(note.at("Timestamp").as_string()) + "\nTopicArn\n" + arn +
        "\nType\nNotification\n";
    BOOST_TEST(kythira::sns::verify_signature(cert.body(), signed_text,
                                              std::string(note.at("Signature").as_string()), "1"));
    // One of the two committed the key; the confirmation was signed with
    // it too.
    BOOST_TEST(api_node.metric("signing_keys_committed") +
                   deliverer.metric("signing_keys_committed") ==
               1);
    BOOST_TEST(confirmation[0].at("SigningCertURL").as_string() == cert_url);
    // The runner adds a pass to its totals after the pass ends.
    double delivered = 0;
    const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (delivered < 3 && std::chrono::steady_clock::now() < end) {
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        delivered = 0;
        for (const auto& n : data) {
            delivered += n->metric("delivered");
        }
    }
    BOOST_TEST(delivered == 0);
    BOOST_TEST(api_node.metric("delivered") == 0);
    BOOST_TEST(deliverer.metric("delivered") == 3);
    BOOST_TEST(deliverer.metric("leases_acquired") == 1);
    BOOST_TEST(api_node.metric("confirmations_handed") == 1);
    BOOST_TEST(api_node.metric("confirmations_dropped") == 0);
    // The delivery node's commits went to the data layer too, and it
    // reports its load to the member list there (Requirement 10.4).
    BOOST_TEST(deliverer.metric("remote_commits") >= 2);
    BOOST_TEST(deliverer.metric("delivery_latency_samples") == 3);
    const auto reported = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (deliverer.metric("membership_reports") < 1 &&
           std::chrono::steady_clock::now() < reported) {
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    BOOST_TEST(deliverer.metric("membership_reports") >= 1);
    // Only the topic group's leader runs capacity rounds.
    double rounds = 0;
    for (const auto& n : data) {
        rounds += n->metric("capacity_rounds");
    }
    BOOST_TEST(rounds >= 1);
    BOOST_TEST(deliverer.metric("capacity_rounds") == 0);
    // Create, subscribe, confirm and three publishes: every commit went to
    // the data layer, every request through the gateway.
    BOOST_TEST(api_node.metric("remote_commits") >= 6);
    BOOST_TEST(front.metric("gateway_calls") >= 7);
    BOOST_TEST(front.metric("gateway_failures") == 0);
}

BOOST_AUTO_TEST_CASE(topics_spread_over_three_groups_with_every_layer_apart) {
    // SNS_TOPIC_GROUPS=3 on every node: three data nodes form three topic
    // groups, and a front end and a delivery node apart route each topic's
    // commits and reads to its group. Leadership spreads over the data
    // nodes, every topic's messages are delivered once, ListTopics merges
    // the groups, and a front end routing over another count is refused
    // by the data nodes rather than answered from the wrong group.
    temp_dir dir;
    const auto raft = kythira::testing::free_port_block(6);
    const auto api = kythira::testing::free_port_block(6);
    const auto delivery_url = "http://127.0.0.1:" + std::to_string(api + 4);
    std::string peers;
    std::string endpoints;
    std::string data_urls;
    for (int i = 0; i < 3; ++i) {
        const auto sep = std::string(i == 0 ? "" : ",");
        const auto url = "http://127.0.0.1:" + std::to_string(api + i);
        peers += sep + std::to_string(i + 1) + "=127.0.0.1:" + std::to_string(raft + i);
        endpoints += sep + std::to_string(i + 1) + "=" + url;
        data_urls += sep + url;
    }
    std::vector<std::unique_ptr<node>> data(3);
    std::vector<std::thread> starting;
    for (int i = 0; i < 3; ++i) {
        auto env = base_env(dir, std::to_string(i + 1), static_cast<std::uint16_t>(raft + i),
                            static_cast<std::uint16_t>(api + i));
        env["KYTHIRA_SNS_ROLES"] = "data,segments";
        env["KYTHIRA_NODE_PEERS"] = peers;
        env["SNS_PEER_ENDPOINTS"] = endpoints;
        env["SNS_TOPIC_GROUPS"] = "3";
        starting.emplace_back(
            [&data, i, env] { data[static_cast<std::size_t>(i)] = std::make_unique<node>(env); });
    }
    for (auto& t : starting) {
        t.join();
    }
    auto api_env = base_env(dir, "4", static_cast<std::uint16_t>(raft + 3),
                            static_cast<std::uint16_t>(api + 3));
    api_env["KYTHIRA_SNS_ROLES"] = "gateway,front_end";
    api_env["SNS_DATA_ENDPOINTS"] = data_urls;
    api_env["SNS_DELIVERY_ENDPOINTS"] = delivery_url;
    api_env["SNS_TOPIC_GROUPS"] = "3";
    node front(api_env);
    auto delivery_env = base_env(dir, "5", static_cast<std::uint16_t>(raft + 4),
                                 static_cast<std::uint16_t>(api + 4));
    delivery_env["KYTHIRA_SNS_ROLES"] = "delivery";
    delivery_env["SNS_DATA_ENDPOINTS"] = data_urls;
    delivery_env["SNS_TOPIC_GROUPS"] = "3";
    node deliverer(delivery_env);

    for (const auto& n : data) {
        BOOST_TEST(n->metric("topic_groups") == 3);
    }
    subscriber hook;
    constexpr int k_topics = 6;
    std::vector<std::string> arns;
    for (int i = 0; i < k_topics; ++i) {
        auto r = front.call_until_ok("CreateTopic", {{"Name", "spread-" + std::to_string(i)}});
        BOOST_TEST_REQUIRE(r.result_int() == 200U, r.body());
        arns.push_back(element(r.body(), "TopicArn"));
        r = front.call_until_ok(
            "Subscribe",
            {{"TopicArn", arns.back()}, {"Protocol", "http"}, {"Endpoint", hook.url()}});
        BOOST_TEST_REQUIRE(r.result_int() == 200U, r.body());
    }
    const auto confirmations = hook.wait(k_topics);
    BOOST_TEST_REQUIRE(confirmations.size() == static_cast<std::size_t>(k_topics));
    for (const auto& c : confirmations) {
        const auto r = front.open(std::string(c.at("SubscribeURL").as_string()));
        BOOST_TEST_REQUIRE(r.result_int() == 200U, r.body());
    }
    for (int i = 0; i < k_topics; ++i) {
        const auto r =
            front.call_until_ok("Publish", {{"TopicArn", arns[static_cast<std::size_t>(i)]},
                                            {"Message", "m" + std::to_string(i)}});
        BOOST_TEST_REQUIRE(r.result_int() == 200U, r.body());
    }
    const auto got = hook.wait(2 * k_topics);
    BOOST_TEST_REQUIRE(got.size() == static_cast<std::size_t>(2 * k_topics));
    std::vector<std::string> messages;
    for (std::size_t i = k_topics; i < got.size(); ++i) {
        messages.emplace_back(got[i].at("Message").as_string());
    }
    std::sort(messages.begin(), messages.end());
    BOOST_TEST((messages == std::vector<std::string>{"m0", "m1", "m2", "m3", "m4", "m5"}));
    // One lease per topic's one delivery partition, taken in its group.
    BOOST_TEST(deliverer.metric("leases_acquired") == k_topics);

    // Each group has one leader among the data nodes.
    double led = 0;
    for (const auto& n : data) {
        led += n->metric("topic_groups_led");
    }
    BOOST_TEST(led == 3);
    // ListTopics merges the groups in name order.
    const auto list = front.call_until_ok("ListTopics");
    std::vector<std::string> listed;
    for (std::size_t at = list.body().find("<TopicArn>"); at != std::string::npos;
         at = list.body().find("<TopicArn>", at + 1)) {
        listed.push_back(element(list.body().substr(at), "TopicArn"));
    }
    BOOST_TEST(listed == arns);

    // A front end routing over one group: its reads are refused, so the
    // topics are not found rather than looked for in the wrong group.
    auto wrong_env = base_env(dir, "6", static_cast<std::uint16_t>(raft + 5),
                              static_cast<std::uint16_t>(api + 5));
    wrong_env["KYTHIRA_SNS_ROLES"] = "gateway,front_end";
    wrong_env["SNS_DATA_ENDPOINTS"] = data_urls;
    wrong_env["SNS_DELIVERY_ENDPOINTS"] = delivery_url;
    node wrong(wrong_env);
    static_cast<void>(wrong.call("ListTopics"));
    double refused = 0;
    for (const auto& n : data) {
        refused += n->metric("topic_group_count_refusals");
    }
    BOOST_TEST(refused >= 1);
}

BOOST_AUTO_TEST_CASE(the_publish_log_moves_to_a_segment_node_and_back_in_place) {
    // Task 10, Requirement 11.2: the in-place store move. A data node's
    // publish log goes from its own disk to a volume on a segment node
    // while publishing goes on, without replacing the replica; a restart
    // reopens it where the move put it; and it moves back the same way.
    // Every notification reaches the subscriber once.
    namespace ms = kythira::sns::membership;
    temp_dir dir;
    const auto raft = kythira::testing::free_port_block(2);
    const auto api = kythira::testing::free_port_block(2);
    const auto segment_nodes = "9=127.0.0.1:" + std::to_string(api + 1);
    auto seg_env = base_env(dir, "9", static_cast<std::uint16_t>(raft + 1),
                            static_cast<std::uint16_t>(api + 1));
    seg_env["KYTHIRA_SNS_ROLES"] = "segments";
    seg_env["SNS_SEGMENT_NODES"] = segment_nodes;
    node segment_node(seg_env);

    auto env =
        base_env(dir, "1", static_cast<std::uint16_t>(raft), static_cast<std::uint16_t>(api));
    env["SNS_SEGMENT_NODES"] = segment_nodes;
    env["SNS_ENDPOINT"] = "http://127.0.0.1:" + std::to_string(api);
    auto n = std::make_unique<node>(env);
    BOOST_TEST(n->metric("publish_log_on_volume") == 0);

    subscriber hook;
    auto r = n->call_until_ok("CreateTopic", {{"Name", "orders"}});
    BOOST_TEST_REQUIRE(r.result_int() == 200U, r.body());
    const auto arn = element(r.body(), "TopicArn");
    r = n->call_until_ok("Subscribe",
                         {{"TopicArn", arn}, {"Protocol", "http"}, {"Endpoint", hook.url()}});
    BOOST_TEST_REQUIRE(r.result_int() == 200U, r.body());
    const auto confirmation = hook.wait(1);
    BOOST_TEST_REQUIRE(confirmation.size() == 1U);
    r = n->open(std::string(confirmation[0].at("SubscribeURL").as_string()));
    BOOST_TEST_REQUIRE(r.result_int() == 200U, r.body());

    std::vector<std::string> sent;
    const auto publish = [&](const std::string& message) {
        const auto out = n->call_until_ok("Publish", {{"TopicArn", arn}, {"Message", message}});
        BOOST_TEST_REQUIRE(out.result_int() == 200U, out.body());
        sent.push_back(message);
    };
    // Starts a move and publishes until it is done.
    const auto move = [&](const std::string& body, std::string_view tag) {
        const auto started = n->membership(ms::k_store_path, body);
        BOOST_TEST_REQUIRE(started.result_int() == 202U, started.body());
        const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(30);
        for (int i = 0;; ++i) {
            publish(std::string(tag) + " " + std::to_string(i));
            const auto st = n->membership(ms::k_store_status_path);
            BOOST_TEST_REQUIRE(st.result_int() == 200U, st.body());
            const auto state = json::parse(st.body()).as_object().at("state").as_string();
            BOOST_TEST_REQUIRE(state != "refused", st.body());
            if (state == "done") {
                break;
            }
            BOOST_TEST_REQUIRE((std::chrono::steady_clock::now() < end), st.body());
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
    };
    const auto delivered_once = [&] {
        const auto got = hook.wait(sent.size() + 1);
        std::vector<std::string> messages;
        for (std::size_t i = 1; i < got.size(); ++i) {
            messages.emplace_back(got[i].at("Message").as_string());
        }
        auto expected = sent;
        std::sort(messages.begin(), messages.end());
        std::sort(expected.begin(), expected.end());
        BOOST_TEST(messages == expected, boost::test_tools::per_element());
    };

    for (int i = 0; i < 3; ++i) {
        publish("before " + std::to_string(i));
    }
    // A bad body is refused before anything starts.
    BOOST_TEST(n->membership(ms::k_store_path, R"({"to":"elsewhere"})").result_int() == 400U);
    move(R"({"to":"volume","segment_node":"9"})", "moving out");
    BOOST_TEST(n->metric("publish_log_on_volume") == 1);
    BOOST_TEST(segment_node.metric("segment_volumes") == 1);
    publish("on the volume");
    delivered_once();

    // A restart reopens the volume the move chose, not the node's disk.
    n.reset();
    n = std::make_unique<node>(env);
    BOOST_TEST(n->metric("publish_log_on_volume") == 1);
    publish("after a restart");
    delivered_once();

    move(R"({"to":"local"})", "moving back");
    BOOST_TEST(n->metric("publish_log_on_volume") == 0);
    n.reset();
    n = std::make_unique<node>(env);
    BOOST_TEST(n->metric("publish_log_on_volume") == 0);
    publish("home");
    delivered_once();
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    BOOST_TEST(hook.wait(sent.size() + 1).size() == sent.size() + 1);
}

BOOST_AUTO_TEST_CASE(the_data_role_moves_to_a_joining_node_and_back) {
    // Task 10, Requirement 11.1: three data nodes form the group
    // (SNS_DATA_VOTERS); a fourth, in KYTHIRA_NODE_PEERS, starts with no
    // replica and joins only when node 1's replica is evacuated onto it.
    // Publishing goes on throughout; every notification reaches the
    // subscriber once. Node 1 is released and stopped, then restarts with
    // the data role: it discards its old replica and joins, and the move is
    // made back the other way.
    namespace ms = kythira::sns::membership;
    temp_dir dir;
    write_signing_key(dir);
    const auto raft = kythira::testing::free_port_block(4);
    const auto api = kythira::testing::free_port_block(4);
    std::string peers;
    std::string endpoints;
    for (int i = 0; i < 4; ++i) {
        const auto sep = std::string(i == 0 ? "" : ",") + std::to_string(i + 1);
        peers += sep + "=127.0.0.1:" + std::to_string(raft + i);
        endpoints += sep + "=http://127.0.0.1:" + std::to_string(api + i);
    }
    const auto env_of = [&](int i) {
        auto env = base_env(dir, std::to_string(i + 1), static_cast<std::uint16_t>(raft + i),
                            static_cast<std::uint16_t>(api + i));
        env["KYTHIRA_NODE_PEERS"] = peers;
        env["SNS_DATA_VOTERS"] = "1,2,3";
        env["SNS_PEER_ENDPOINTS"] = endpoints;
        env["SNS_ENDPOINT"] = "http://127.0.0.1:" + std::to_string(api + i);
        env["SNS_SIGNING_KEY_FILE"] = (dir.path / "sign.key").string();
        env["SNS_SIGNING_CERT_FILE"] = (dir.path / "sign.crt").string();
        return env;
    };
    std::vector<std::unique_ptr<node>> nodes(4);
    {
        std::vector<std::thread> starting;
        for (int i = 0; i < 4; ++i) {
            starting.emplace_back([&nodes, i, env = env_of(i)] {
                nodes[static_cast<std::size_t>(i)] = std::make_unique<node>(env);
            });
        }
        for (auto& t : starting) {
            t.join();
        }
    }
    const auto status_of = [&](std::size_t i) {
        const auto r = nodes[i]->membership(ms::k_status_path);
        BOOST_TEST_REQUIRE(r.result_int() == 200U, r.body());
        const auto st = ms::parse_status(r.body());
        BOOST_TEST_REQUIRE(static_cast<bool>(st), st.error);
        return *st;
    };
    const auto has = [](const std::vector<kythira::host_node_id>& v, std::string_view id) {
        return std::any_of(v.begin(), v.end(),
                           [&](const auto& n) { return kythira::host_node_id_text(n) == id; });
    };
    // The joining node holds nothing yet.
    BOOST_TEST(status_of(3).voters.empty());

    subscriber hook;
    auto r = nodes[1]->call_until_ok("CreateTopic", {{"Name", "orders"}});
    BOOST_TEST_REQUIRE(r.result_int() == 200U, r.body());
    const auto arn = element(r.body(), "TopicArn");
    r = nodes[1]->call_until_ok(
        "Subscribe", {{"TopicArn", arn}, {"Protocol", "http"}, {"Endpoint", hook.url()}});
    BOOST_TEST_REQUIRE(r.result_int() == 200U, r.body());
    const auto confirmation = hook.wait(1);
    BOOST_TEST_REQUIRE(confirmation.size() == 1U);
    r = nodes[1]->open(std::string(confirmation[0].at("SubscribeURL").as_string()));
    BOOST_TEST_REQUIRE(r.result_int() == 200U, r.body());

    std::vector<std::string> sent;
    const auto publish = [&](std::size_t via, const std::string& message) {
        const auto out =
            nodes[via]->call_until_ok("Publish", {{"TopicArn", arn}, {"Message", message}});
        BOOST_TEST_REQUIRE(out.result_int() == 200U, out.body());
        sent.push_back(message);
    };
    // Moves `from` onto `to` through node `via`, publishing through `pub`
    // until the group's leader says the move is done.
    const auto move = [&](std::string_view from, std::string_view to, std::size_t via,
                          std::size_t pub, std::string_view tag) {
        const auto body = "{\"node\":\"" + std::string(from) + "\",\"targets\":[\"" +
                          std::string(to) + "\"],\"replicas\":3}";
        const auto started = nodes[via]->membership(ms::k_evacuate_path, body);
        BOOST_TEST_REQUIRE(started.result_int() == 200U, started.body());
        const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(60);
        for (int n = 0;; ++n) {
            publish(pub, std::string(tag) + " " + std::to_string(n));
            bool done = false;
            for (std::size_t i = 0; i < nodes.size(); ++i) {
                if (!nodes[i]) {
                    continue;
                }
                const auto st = status_of(i);
                if (st.leader && st.done && has(st.voters, to) && !has(st.voters, from)) {
                    done = true;
                }
            }
            if (done) {
                break;
            }
            BOOST_TEST_REQUIRE((std::chrono::steady_clock::now() < end),
                               "the move of " << from << " onto " << to << " did not finish");
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    };
    const auto delivered_once = [&] {
        const auto got = hook.wait(sent.size() + 1);
        std::vector<std::string> messages;
        for (std::size_t i = 1; i < got.size(); ++i) {
            messages.emplace_back(got[i].at("Message").as_string());
        }
        auto expected = sent;
        std::sort(messages.begin(), messages.end());
        std::sort(expected.begin(), expected.end());
        BOOST_TEST(messages == expected, boost::test_tools::per_element());
    };

    publish(1, "before");
    move("1", "4", 1, 1, "moving out");
    // Node 1 is out of the group: the evacuated node takes the release, a
    // member that leads would not.
    for (std::size_t i = 1; i < 4; ++i) {
        if (status_of(i).leader) {
            BOOST_TEST(nodes[i]->membership(ms::k_release_path).result_int() == 409U);
        }
    }
    r = nodes[0]->membership(ms::k_release_path);
    BOOST_TEST_REQUIRE(r.result_int() == 200U, r.body());
    nodes[0].reset();
    publish(3, "after");
    delivered_once();

    // Back: node 1 starts again with the data role, discards the released
    // replica and joins; node 4's replica moves onto it.
    nodes[0] = std::make_unique<node>(env_of(0));
    BOOST_TEST(ms::read_marker(dir.path / "1").value_or("") == ms::k_marker_left);
    move("4", "1", 2, 2, "moving back");
    BOOST_TEST_REQUIRE(nodes[3]->membership(ms::k_release_path).result_int() == 200U);
    nodes[3].reset();
    publish(0, "home");
    delivered_once();
    // Nothing more arrives: each notification went out once.
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    BOOST_TEST(hook.wait(sent.size() + 1).size() == sent.size() + 1);
}

BOOST_AUTO_TEST_CASE(groups_placed_apart_serve_every_topic_and_move_off_a_node) {
    // Task 9k: three founding data nodes, three topic groups of two
    // replicas each (SNS_GROUP_REPLICAS=2), so every node holds two groups
    // and reaches the third at the others. A fourth data node joins when
    // node 1's replicas are evacuated onto it; every topic keeps being
    // served and delivered once throughout.
    namespace ms = kythira::sns::membership;
    temp_dir dir;
    write_signing_key(dir);
    const auto raft = kythira::testing::free_port_block(4);
    const auto api = kythira::testing::free_port_block(4);
    std::string peers;
    std::string endpoints;
    for (int i = 0; i < 4; ++i) {
        const auto sep = std::string(i == 0 ? "" : ",") + std::to_string(i + 1);
        peers += sep + "=127.0.0.1:" + std::to_string(raft + i);
        endpoints += sep + "=http://127.0.0.1:" + std::to_string(api + i);
    }
    const auto env_of = [&](int i) {
        auto env = base_env(dir, std::to_string(i + 1), static_cast<std::uint16_t>(raft + i),
                            static_cast<std::uint16_t>(api + i));
        env["KYTHIRA_NODE_PEERS"] = peers;
        env["SNS_DATA_VOTERS"] = "1,2,3";
        env["SNS_TOPIC_GROUPS"] = "3";
        env["SNS_GROUP_REPLICAS"] = "2";
        env["SNS_PEER_ENDPOINTS"] = endpoints;
        env["SNS_ENDPOINT"] = "http://127.0.0.1:" + std::to_string(api + i);
        env["SNS_SIGNING_KEY_FILE"] = (dir.path / "sign.key").string();
        env["SNS_SIGNING_CERT_FILE"] = (dir.path / "sign.crt").string();
        return env;
    };
    std::vector<std::unique_ptr<node>> nodes(4);
    {
        std::vector<std::thread> starting;
        for (int i = 0; i < 4; ++i) {
            starting.emplace_back([&nodes, i, env = env_of(i)] {
                nodes[static_cast<std::size_t>(i)] = std::make_unique<node>(env);
            });
        }
        for (auto& t : starting) {
            t.join();
        }
    }
    const auto served = [&](std::size_t i) {
        // A replica serves once it has heard its group's configuration.
        const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(20);
        double n = 0;
        do {
            n = nodes[i]->metric("topic_groups_served");
            if (n == 2) {
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        } while (std::chrono::steady_clock::now() < end);
        return n;
    };
    for (std::size_t i = 0; i < 3; ++i) {
        BOOST_TEST(served(i) == 2, "node " << i + 1);
    }
    BOOST_TEST(nodes[3]->metric("topic_groups_served") == 0);

    // Six topics: every group gets some, so every node writes some to a
    // group it holds no replica of.
    subscriber hook;
    std::vector<std::string> arns;
    for (int t = 0; t < 6; ++t) {
        const auto via = static_cast<std::size_t>(t % 3);
        auto r = nodes[via]->call_until_ok("CreateTopic", {{"Name", "apart-" + std::to_string(t)}});
        BOOST_TEST_REQUIRE(r.result_int() == 200U, r.body());
        arns.push_back(element(r.body(), "TopicArn"));
        r = nodes[via]->call_until_ok(
            "Subscribe",
            {{"TopicArn", arns.back()}, {"Protocol", "http"}, {"Endpoint", hook.url()}});
        BOOST_TEST_REQUIRE(r.result_int() == 200U, r.body());
    }
    const auto confirmations = hook.wait(6);
    BOOST_TEST_REQUIRE(confirmations.size() == 6U);
    for (std::size_t i = 0; i < confirmations.size(); ++i) {
        const auto r =
            nodes[i % 3]->open(std::string(confirmations[i].at("SubscribeURL").as_string()));
        BOOST_TEST_REQUIRE(r.result_int() == 200U, r.body());
    }
    // Every node lists every topic, whichever groups it holds.
    for (std::size_t i = 0; i < 4; ++i) {
        const auto list = nodes[i]->call_until_ok("ListTopics");
        std::size_t listed = 0;
        for (auto at = list.body().find("<TopicArn>"); at != std::string::npos;
             at = list.body().find("<TopicArn>", at + 1)) {
            ++listed;
        }
        BOOST_TEST(listed == 6U, "node " << i + 1);
    }

    std::vector<std::string> sent;
    const auto publish_all = [&](std::size_t via, const std::string& tag) {
        for (const auto& arn : arns) {
            const auto message = tag + " " + arn.substr(arn.rfind(':') + 1);
            const auto r =
                nodes[via]->call_until_ok("Publish", {{"TopicArn", arn}, {"Message", message}});
            BOOST_TEST_REQUIRE(r.result_int() == 200U, r.body());
            sent.push_back(message);
        }
    };
    const auto notifications = [](const std::vector<json::object>& got) {
        std::multiset<std::string> out;
        for (const auto& m : got) {
            if (m.at("Type").as_string() == "Notification") {
                out.emplace(m.at("Message").as_string());
            }
        }
        return out;
    };
    // Waits for every message sent, not for a count: a message sent twice
    // would fill the count and end the wait before the last one arrived,
    // which then reads as lost. Whatever is missing or doubled is named.
    const auto delivered_once = [&] {
        const auto got = hook.wait_until([&](const auto& bodies) {
            const auto have = notifications(bodies);
            return std::ranges::all_of(sent, [&](const auto& m) { return have.contains(m); });
        });
        const auto messages = notifications(got);
        const std::multiset<std::string> expected(sent.begin(), sent.end());
        for (const auto& m : expected) {
            BOOST_TEST(messages.count(m) == 1U,
                       "delivered " << messages.count(m) << " times: " << m);
        }
        BOOST_TEST(messages.size() == expected.size());
        if (messages != expected) {
            for (std::size_t i = 0; i < nodes.size(); ++i) {
                if (nodes[i]) {
                    BOOST_ERROR("node " << i + 1 << ": delivered " << nodes[i]->metric("delivered")
                                        << ", retried " << nodes[i]->metric("delivery_retries")
                                        << ", leases " << nodes[i]->metric("leases_acquired")
                                        << " taken, " << nodes[i]->metric("leases_lost")
                                        << " lost, commits held "
                                        << nodes[i]->metric("commits_held"));
                }
            }
        }
    };
    publish_all(0, "before");
    delivered_once();

    const auto status_of = [&](std::size_t i) {
        const auto r = nodes[i]->membership(ms::k_status_path);
        BOOST_TEST_REQUIRE(r.result_int() == 200U, r.body());
        const auto st = ms::parse_status(r.body());
        BOOST_TEST_REQUIRE(static_cast<bool>(st), st.error);
        return *st;
    };
    // Node 1 held groups 0 and 2; each takes node 4, which holds neither.
    auto r =
        nodes[1]->membership(ms::k_evacuate_path, R"({"node":"1","targets":["4"],"replicas":2})");
    BOOST_TEST_REQUIRE(r.result_int() == 200U, r.body());
    const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(60);
    for (int n = 0;; ++n) {
        publish_all(1 + static_cast<std::size_t>(n % 3), "moving " + std::to_string(n));
        bool done = true;
        std::set<std::uint32_t> held;
        for (std::size_t i = 0; i < 4; ++i) {
            const auto st = status_of(i);
            BOOST_TEST(st.groups_apart);
            done = done && st.done;
            if (i != 0) {
                held.insert(st.groups_held.begin(), st.groups_held.end());
            }
        }
        if (done && held.size() == 3U) {
            break;
        }
        BOOST_TEST_REQUIRE((std::chrono::steady_clock::now() < end), "the move did not finish");
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    BOOST_TEST(served(3) == 2);
    BOOST_TEST_REQUIRE(nodes[0]->membership(ms::k_release_path).result_int() == 200U);
    nodes[0].reset();
    publish_all(3, "after");
    delivered_once();
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    BOOST_TEST(hook.wait(sent.size() + 6).size() == sent.size() + 6);
}

BOOST_AUTO_TEST_CASE(a_cluster_refuses_settings_that_would_split_it) {
    temp_dir dir;
    module_type m(true);
    auto env = base_env(dir, "1", 7400, 9911);
    env["KYTHIRA_NODE_PEERS"] = "1=127.0.0.1:7400,2=127.0.0.1:7401";
    env.erase("SNS_FORWARD_SECRET");
    const auto lookup = [&env](std::string_view name) -> std::optional<std::string> {
        const auto it = env.find(name);
        return it == env.end() ? std::nullopt : std::optional<std::string>(it->second);
    };
    auto e = m.configure(lookup);
    BOOST_TEST_REQUIRE(e.has_value());
    BOOST_TEST(e->find("SNS_FORWARD_SECRET is required with more than one node") !=
               std::string::npos);
    // With the secret the nodes share a signing key sealed in the topic
    // state; rotating it needs the secret.
    env.erase("KYTHIRA_NODE_PEERS");
    env["SNS_SIGNING_KEY_ROTATE_DAYS"] = "7";
    e = m.configure(lookup);
    BOOST_TEST_REQUIRE(e.has_value());
    BOOST_TEST(e->find("SNS_SIGNING_KEY_ROTATE_DAYS rotates the key shared under") !=
               std::string::npos);
    env.erase("SNS_SIGNING_KEY_ROTATE_DAYS");
    env["SNS_FORWARD_SECRET"] = "forwarding-secret-0123456789";

    // A node leaving the data role must not leave a replica behind.
    env.erase("KYTHIRA_NODE_PEERS");
    env["KYTHIRA_SNS_ROLES"] = "gateway,front_end";
    env["SNS_DATA_ENDPOINTS"] = "http://127.0.0.1:9912";
    env["SNS_DELIVERY_ENDPOINTS"] = "http://127.0.0.1:9913";
    env["SNS_SIGNING_KEY_FILE"] = (dir.path / "sign.key").string();
    env["SNS_SIGNING_CERT_FILE"] = (dir.path / "sign.crt").string();
    write_signing_key(dir);
    std::filesystem::create_directories(dir.path / "1" / "raft" / "1");
    e = m.configure(lookup);
    BOOST_TEST_REQUIRE(e.has_value());
    BOOST_TEST(e->find("holds a data replica") != std::string::npos);
    std::filesystem::remove_all(dir.path / "1" / "raft");
    BOOST_TEST(!m.configure(lookup).has_value());

    // The founding voters are data nodes the peers name.
    env.erase("KYTHIRA_SNS_ROLES");
    env["KYTHIRA_NODE_PEERS"] = "1=127.0.0.1:7400,2=127.0.0.1:7401";
    env["SNS_PEER_ENDPOINTS"] = "1=http://127.0.0.1:9911,2=http://127.0.0.1:9914";
    env["SNS_DATA_VOTERS"] = "1,3";
    e = m.configure(lookup);
    BOOST_TEST_REQUIRE(e.has_value());
    BOOST_TEST(e->find("SNS_DATA_VOTERS names 3, which KYTHIRA_NODE_PEERS does not") !=
               std::string::npos);
    env["SNS_DATA_VOTERS"] = "1";
    BOOST_TEST(!m.configure(lookup).has_value(), m.configure(lookup).value_or(""));
}

BOOST_AUTO_TEST_SUITE_END()
