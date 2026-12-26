// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// sns_node's single-node mode (`.kiro/specs/sns-compatible-notifications/`
// task 9): the settings it reads from its environment and every refusal;
// the API over core's Beast server with real sockets and real SigV4; a
// subscription confirmed by opening its SubscribeURL unsigned, as an
// endpoint owner does; a publish delivered by the delivery thread, signed
// with a certificate the listener serves; the link route's limits (only an
// unsigned ConfirmSubscription GET skips SigV4); confirmation hand-offs to
// a delivery node apart (the route, the read-back, the front end's queue);
// and the delivery runner's jobs, wake-ups and stop.

#define BOOST_TEST_MODULE sns_node_test
#include <boost/test/unit_test.hpp>

#include <kythira/sns/sns_actions.hpp>
#include <kythira/sns/sns_confirm_handoff.hpp>
#include <kythira/sns/sns_delivery.hpp>
#include <kythira/sns/sns_front_end.hpp>
#include <kythira/sns/sns_links.hpp>
#include <kythira/sns/sns_listener.hpp>
#include <kythira/sns/sns_local_node.hpp>
#include <kythira/sns/sns_kms.hpp>
#include <kythira/sns/sns_node_options.hpp>
#include <kythira/sns/sns_service.hpp>
#include <kythira/sns/sns_signing.hpp>

#include <raft/beast_https_server.hpp>
#include <raft/record_segment_store.hpp>
#include <raft/static_key_authorizer.hpp>

#include <boost/asio.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>
#include <boost/json.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstring>
#include <condition_variable>
#include <filesystem>
#include <future>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <variant>
#include <vector>

namespace sns = kythira::sns;
namespace az = kythira::aws_auth;
namespace sv4 = kythira::sigv4;
namespace http = boost::beast::http;
namespace json = boost::json;

namespace {

// ---- settings -------------------------------------------------------------

auto options(const std::map<std::string, std::string>& vars)
    -> std::variant<sns::sns_node_options, std::string> {
    return sns::sns_node_options_from_env([&vars](std::string_view name) {
        const auto it = vars.find(std::string(name));
        return it == vars.end() ? std::nullopt : std::optional<std::string>(it->second);
    });
}

/// The least a node needs: plaintext and a key file.
auto base() -> std::map<std::string, std::string> {
    return {{"SNS_ALLOW_PLAINTEXT", "on"}, {"SNS_STATIC_KEYS_FILE", "/keys"}};
}

auto refusal(std::map<std::string, std::string> vars) -> std::string {
    const auto o = options(vars);
    const auto* r = std::get_if<std::string>(&o);
    return r == nullptr ? std::string("<accepted>") : *r;
}

auto with(std::initializer_list<std::pair<const std::string, std::string>> extra)
    -> std::map<std::string, std::string> {
    auto vars = base();
    for (const auto& [k, v] : extra) {
        vars.insert_or_assign(k, v);
    }
    return vars;
}

// ---- requests -------------------------------------------------------------

constexpr std::string_view k_secret = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
constexpr std::string_view k_account = "111122223333";
const auto k_now = sv4::detail::parse_amz_date("20261118T120000Z").value();

/// The SigV4 `Authorization` header over `headers` as they will be sent.
auto authorization(const std::string& method, const std::string& path, const std::string& query,
                   std::vector<std::pair<std::string, std::string>> headers,
                   const std::string& body) -> std::string {
    sv4::service_rules rules;
    rules.service = "sns";
    const sv4::credential_scope scope{"20261118", "us-east-1", "sns"};
    std::string signed_names;
    for (const auto& [k, v] : headers) {
        std::string lower;
        for (const char c : k) {
            lower += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        }
        signed_names += (signed_names.empty() ? "" : ";") + lower;
    }
    headers.emplace_back("Authorization", "AWS4-HMAC-SHA256 Credential=AKIDADMIN/" + scope.text() +
                                              ", SignedHeaders=" + signed_names +
                                              ", Signature=" + std::string(64, '0'));
    const auto parsed = sv4::parse(sv4::request{method, path, query, headers, body}, rules, k_now);
    BOOST_REQUIRE_MESSAGE(parsed.has_value(), parsed.error().message);
    auto value = headers.back().second;
    value.replace(value.size() - 64, 64,
                  sv4::compute_signature(*parsed, sv4::derive_signing_key(k_secret, scope)));
    return value;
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

/// Percent-encodes a form value.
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

struct temp_dir {
    std::string _path;
    temp_dir() {
        std::string pattern =
            (std::filesystem::temp_directory_path() / "sns_node_test.XXXXXX").string();
        BOOST_REQUIRE(mkdtemp(pattern.data()) != nullptr);
        _path = pattern;
    }
    temp_dir(const temp_dir&) = delete;
    temp_dir(temp_dir&&) = delete;
    auto operator=(const temp_dir&) -> temp_dir& = delete;
    auto operator=(temp_dir&&) -> temp_dir& = delete;
    ~temp_dir() {
        std::error_code ec;
        std::filesystem::remove_all(_path, ec);
    }
};

/// What the HTTP target was handed, in order.
struct endpoint_log {
    std::mutex _mutex;
    std::condition_variable _cv;
    std::vector<sns::http_delivery> _seen;

    auto take(const sns::http_delivery& d) -> sns::delivery_result {
        {
            const std::scoped_lock lock(_mutex);
            _seen.push_back(d);
        }
        _cv.notify_all();
        return sns::delivery_result::ok();
    }

    /// The `n`th delivery (from 0), waiting up to five seconds for it.
    auto wait(std::size_t n) -> std::optional<sns::http_delivery> {
        std::unique_lock lock(_mutex);
        if (!_cv.wait_for(lock, std::chrono::seconds(5), [&] { return _seen.size() > n; })) {
            return std::nullopt;
        }
        return _seen.at(n);
    }

    auto count() -> std::size_t {
        const std::scoped_lock lock(_mutex);
        return _seen.size();
    }

    /// Every delivery from the `n`th on.
    auto since(std::size_t n) -> std::vector<sns::http_delivery> {
        const std::scoped_lock lock(_mutex);
        return {_seen.begin() + static_cast<std::ptrdiff_t>(std::min(n, _seen.size())),
                _seen.end()};
    }
};

using front_end_t = sns::front_end<az::static_key_authorizer>;

/// sns_node's single-node composition, as main.cpp builds it, on a free
/// loopback port, with the HTTP target recording instead of posting.
struct node {
    temp_dir dir;
    std::unique_ptr<kythira::record_segment_store> segments = [this] {
        kythira::record_segment_store_options o;
        o._data_dir = dir._path;
        o._barriers_enabled = false;
        return std::make_unique<kythira::record_segment_store>(o);
    }();
    sns::local_node_state state{*segments};
    az::static_key_authorizer auth{
        std::vector<az::static_key>{{"AKIDADMIN", std::string(k_secret), std::string(k_account),
                                     "admin", az::static_role::admin}},
        "aws", [] { return std::chrono::system_clock::time_point(k_now); }};
    endpoint_log endpoint;
    sns::delivery_targets targets;
    std::unique_ptr<kythira::https::server> server;
    std::string base_url;
    std::unique_ptr<sns::signing_keyring> keyring;
    sns::delivery_config dc;
    std::unique_ptr<sns::delivery_worker> worker;
    std::unique_ptr<sns::delivery_runner> runner;
    std::unique_ptr<sns::sns_service> service;
    std::unique_ptr<front_end_t> fe;
    std::unique_ptr<sns::sns_http_handler<front_end_t>> handler;

    node() {
        auth.register_service(sns::sns_static_roles());
        targets._http = [this](const sns::http_delivery& d) { return endpoint.take(d); };

        kythira::https::server_config hc;
        hc.bind_address = "127.0.0.1";
        hc.port = 0;
        hc.insecure_plaintext = true;
        server = std::make_unique<kythira::https::server>(
            hc, [this](const kythira::https::request& r, const kythira::https::request_context& c) {
                return (*handler)(r, c);
            });
        server->start();
        base_url = "http://127.0.0.1:" + std::to_string(server->port()) + "/";

        sns::keyring_config kc;
        kc._cert_base_url = base_url;
        keyring = std::make_unique<sns::signing_keyring>(kc);
        keyring->add(sns::signing_key::generate("sns.us-east-1.kythira", 1'763'467'200),
                     1'763'467'200'000);
        dc._owner = "node-test";
        dc._public_endpoint = base_url;
        sns::use_keyring(dc, *keyring);
        worker = std::make_unique<sns::delivery_worker>(state.delivery(), targets, dc);
        runner = std::make_unique<sns::delivery_runner>(*worker, std::chrono::milliseconds(20));
        state.set_on_commit([this] { runner->wake(); });

        sns::service_config sc;
        sc._on_confirmation_needed = [this](const sns::topic_record& t,
                                            const sns::subscription_record& s) {
            runner->post([this, t, s] { (void)sns::send_confirmation(targets, dc, t, s); });
        };
        service = std::make_unique<sns::sns_service>(state.topics(), sc);
        fe = std::make_unique<front_end_t>(sns::front_end_config{}, auth);
        service->attach(*fe);
        fe->set_public_route(
            sns::chain_routes({sns::certificate_route(*keyring),
                               sns::subscription_link_route(*service, "us-east-1", "aws"),
                               sns::unsubscribe_link_route(*service, "us-east-1", "aws")}));
        handler = std::make_unique<sns::sns_http_handler<front_end_t>>(*fe);
        runner->start();
    }

    ~node() {
        server->stop();
        runner->stop();
        state.set_on_commit({});
    }
    node(const node&) = delete;
    auto operator=(const node&) -> node& = delete;
    node(node&&) = delete;
    auto operator=(node&&) -> node& = delete;

    auto send(http::verb verb, const std::string& target,
              const std::vector<std::pair<std::string, std::string>>& headers,
              const std::string& body) -> http::response<http::string_body> {
        boost::asio::io_context io;
        boost::beast::tcp_stream stream(io);
        stream.connect(boost::asio::ip::tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"),
                                                      server->port()));
        http::request<http::string_body> req{verb, target, 11};
        for (const auto& [k, v] : headers) {
            req.set(k, v);
        }
        req.body() = body;
        req.prepare_payload();
        http::write(stream, req);
        boost::beast::flat_buffer buf;
        // Read through a parser and release it, so the response is moved out
        // once (clang-analyzer-cplusplus.Move saw beast's read into a message
        // as a move from it).
        http::response_parser<http::string_body> parser;
        http::read(stream, buf, parser);
        boost::system::error_code ec;
        (void)stream.socket().shutdown(boost::asio::ip::tcp::socket::shutdown_both, ec);
        return parser.release();
    }

    /// A signed query-protocol POST.
    auto call(std::string_view action, const std::vector<std::pair<std::string, std::string>>& in)
        -> http::response<http::string_body> {
        std::string body = "Action=" + std::string(action) + "&Version=2010-03-31";
        for (const auto& [k, v] : in) {
            body += "&" + form_escape(k) + "=" + form_escape(v);
        }
        std::vector<std::pair<std::string, std::string>> headers{
            {"Content-Type", "application/x-www-form-urlencoded; charset=utf-8"},
            {"Host", "localhost"},
            {"X-Amz-Date", "20261118T120000Z"}};
        auto all = headers;
        all.emplace_back("Authorization", authorization("POST", "/", "", headers, body));
        return send(http::verb::post, "/", all, body);
    }

    /// An unsigned GET of a URL this node minted.
    auto open(const std::string& url) -> http::response<http::string_body> {
        BOOST_REQUIRE(url.starts_with(base_url));
        return send(http::verb::get, "/" + url.substr(base_url.size()), {{"Host", "localhost"}},
                    "");
    }

    /// Creates a topic with an HTTP subscription, confirmed by its link.
    auto confirmed_topic(const std::string& name) -> std::string {
        const auto arn = element(call("CreateTopic", {{"Name", name}}).body(), "TopicArn");
        BOOST_REQUIRE(!arn.empty());
        const auto before = endpoint.count();
        auto r = call("Subscribe", {{"TopicArn", arn},
                                    {"Protocol", "http"},
                                    {"Endpoint", "http://subscriber.example/hook"}});
        BOOST_REQUIRE_EQUAL(r.result_int(), 200U);
        const auto confirmation = endpoint.wait(before);
        BOOST_REQUIRE(confirmation.has_value());
        const auto doc = json::parse(confirmation->_body).as_object();
        r = open(std::string(doc.at("SubscribeURL").as_string()));
        BOOST_REQUIRE_EQUAL(r.result_int(), 200U);
        return arn;
    }
};

}  // namespace

BOOST_AUTO_TEST_SUITE(settings)

BOOST_AUTO_TEST_CASE(defaults_need_only_a_key_file_and_a_transport) {
    const auto parsed = options(base());
    BOOST_REQUIRE(std::holds_alternative<sns::sns_node_options>(parsed));
    const auto& o = std::get<sns::sns_node_options>(parsed);
    BOOST_TEST(o._listen_host == "0.0.0.0");
    BOOST_TEST(o._listen_port == 9911U);
    BOOST_TEST(o._region == "us-east-1");
    BOOST_TEST(o._partition == "aws");
    BOOST_TEST(o._endpoint.empty());
    BOOST_TEST(o._signing_key_file.empty());
    BOOST_TEST(o._sqs_endpoint.empty());
    BOOST_TEST(o._smtp_relay.empty());
    BOOST_TEST(o._smtp_tls == "starttls");
    BOOST_TEST(o._max_body_bytes == 4U * 1024U * 1024U);
    BOOST_TEST(o._delivery_idle_ms == 200U);
}

BOOST_AUTO_TEST_CASE(every_setting_is_read) {
    const auto parsed = options(with({{"SNS_LISTEN", "[::1]:0"},
                                      {"SNS_ENDPOINT", "https://sns.example:8443"},
                                      {"SNS_REGION", "eu-west-1"},
                                      {"SNS_PARTITION", "aws-cn"},
                                      {"SNS_SIGNING_KEY_FILE", "/k"},
                                      {"SNS_SIGNING_CERT_FILE", "/c"},
                                      {"SNS_HTTP_CA", "/ca"},
                                      {"SNS_SQS_ENDPOINT", "http://sqs:9324"},
                                      {"SNS_SQS_ACCESS_KEY_ID", "AKIDSNS"},
                                      {"SNS_SQS_SECRET_KEY_FILE", "/s"},
                                      {"SNS_AWS_SQS_ACCOUNTS", "123456789012,210987654321"},
                                      {"SNS_AWS_ACCESS_KEY_ID", "AKIAREAL"},
                                      {"SNS_AWS_SECRET_KEY_FILE", "/a"},
                                      {"SNS_SMTP_RELAY", "mail:465"},
                                      {"SNS_SMTP_TLS", "implicit"},
                                      {"SNS_SMTP_USERNAME", "u"},
                                      {"SNS_SMTP_PASSWORD_FILE", "/p"},
                                      {"SNS_SMTP_FROM", "sns@example.com"},
                                      {"SNS_COMPAT", "a=1,b=2"},
                                      {"SNS_MAX_BODY_BYTES", "2048"},
                                      {"SNS_DELIVERY_IDLE_MS", "50"},
                                      {"SNS_FORWARD_SECRET", "forwarding-secret-0123"}}));
    BOOST_REQUIRE(std::holds_alternative<sns::sns_node_options>(parsed));
    const auto& o = std::get<sns::sns_node_options>(parsed);
    BOOST_TEST(o._listen_host == "::1");
    BOOST_TEST(o._listen_port == 0U);
    BOOST_TEST(o._endpoint == "https://sns.example:8443");
    BOOST_TEST(o._region == "eu-west-1");
    BOOST_TEST(o._partition == "aws-cn");
    BOOST_TEST(o._sqs_endpoint == "http://sqs:9324");
    BOOST_TEST(o._aws_sqs_accounts.size() == 2U);
    BOOST_TEST(o._smtp_tls == "implicit");
    BOOST_TEST(o._smtp_from == "sns@example.com");
    BOOST_TEST(o._compat.size() == 2U);
    BOOST_TEST(o._max_body_bytes == 2048U);
    BOOST_TEST(o._delivery_idle_ms == 50U);
    BOOST_TEST(o._forward_secret == "forwarding-secret-0123");
}

BOOST_AUTO_TEST_CASE(each_bad_setting_is_refused_by_name) {
    BOOST_TEST(refusal({{"SNS_ALLOW_PLAINTEXT", "on"}}) == "SNS_STATIC_KEYS_FILE is required");
    BOOST_TEST(refusal({{"SNS_STATIC_KEYS_FILE", "/k"}}).starts_with("SNS_TLS_CERT and"));
    BOOST_TEST(refusal(with({{"SNS_LISTEN", "9911"}})).starts_with("SNS_LISTEN"));
    BOOST_TEST(refusal(with({{"SNS_LISTEN", "h:70000"}})).starts_with("SNS_LISTEN"));
    BOOST_TEST(
        refusal(with({{"SNS_ALLOW_PLAINTEXT", "maybe"}})).starts_with("SNS_ALLOW_PLAINTEXT"));
    BOOST_TEST(refusal(with({{"SNS_ENDPOINT", "https://h/"}})).starts_with("SNS_ENDPOINT"));
    BOOST_TEST(refusal(with({{"SNS_ENDPOINT", "h:1"}})).starts_with("SNS_ENDPOINT"));
    BOOST_TEST(refusal(with({{"SNS_REGION", ""}})).starts_with("SNS_REGION"));
    BOOST_TEST(refusal(with({{"SNS_SIGNING_KEY_FILE", "/k"}})).starts_with("SNS_SIGNING_KEY_FILE"));
    BOOST_TEST(
        refusal(with({{"SNS_SQS_ENDPOINT", "http://sqs"}})).starts_with("SNS_SQS_ENDPOINT needs"));
    BOOST_TEST(
        refusal(with({{"SNS_SQS_ENDPOINT", "sqs:9324"}})).starts_with("SNS_SQS_ENDPOINT must"));
    BOOST_TEST(refusal(with({{"SNS_AWS_SQS_ACCOUNTS", "123456789012"}}))
                   .starts_with("SNS_AWS_SQS_ACCOUNTS needs"));
    BOOST_TEST(refusal(with({{"SNS_AWS_SQS_ACCOUNTS", "12345"}}))
                   .starts_with("SNS_AWS_SQS_ACCOUNTS items"));
    BOOST_TEST(refusal(with({{"SNS_SMTP_RELAY", "mail"}})).starts_with("SNS_SMTP_RELAY"));
    BOOST_TEST(refusal(with({{"SNS_SMTP_TLS", "tls"}})).starts_with("SNS_SMTP_TLS"));
    BOOST_TEST(refusal(with({{"SNS_SMTP_USERNAME", "u"}})).starts_with("SNS_SMTP_USERNAME"));
    BOOST_TEST(refusal(with({{"SNS_SMTP_FROM", "nobody"}})).starts_with("SNS_SMTP_FROM"));
    BOOST_TEST(refusal(with({{"SNS_COMPAT", "nonsense"}})).starts_with("SNS_COMPAT"));
    BOOST_TEST(refusal(with({{"SNS_MAX_BODY_BYTES", "12"}})).starts_with("SNS_MAX_BODY_BYTES"));
    BOOST_TEST(refusal(with({{"SNS_DELIVERY_IDLE_MS", "0"}})).starts_with("SNS_DELIVERY_IDLE_MS"));
    BOOST_TEST(refusal(with({{"SNS_FORWARD_SECRET", "short"}})).starts_with("SNS_FORWARD_SECRET"));
    BOOST_TEST(refusal(with({{"SNS_TOPIC_GROUPS", "0"}})).starts_with("SNS_TOPIC_GROUPS"));
    BOOST_TEST(refusal(with({{"SNS_TOPIC_GROUPS", "65"}})).starts_with("SNS_TOPIC_GROUPS"));
    BOOST_TEST(
        std::get<sns::sns_node_options>(options(with({{"SNS_TOPIC_GROUPS", "8"}})))._topic_groups ==
        8U);
    BOOST_TEST(std::get<sns::sns_node_options>(options(with({})))._topic_groups == 1U);
    BOOST_TEST(refusal(with({{"SNS_GROUP_REPLICAS", "65"}})).starts_with("SNS_GROUP_REPLICAS"));
    BOOST_TEST(refusal(with({{"SNS_GROUP_REPLICAS", "two"}})).starts_with("SNS_GROUP_REPLICAS"));
    BOOST_TEST(std::get<sns::sns_node_options>(options(with({{"SNS_GROUP_REPLICAS", "2"}})))
                   ._group_replicas == 2U);
    BOOST_TEST(refusal(with({{"SNS_SIGNING_KEY_ROTATE_DAYS", "3"}}))
                   .starts_with("SNS_SIGNING_KEY_ROTATE_DAYS must"));
    BOOST_TEST(refusal(with({{"SNS_SIGNING_KEY_ROTATE_DAYS", "30"},
                             {"SNS_SIGNING_KEY_FILE", "/k"},
                             {"SNS_SIGNING_CERT_FILE", "/c"}}))
                   .starts_with("SNS_SIGNING_KEY_ROTATE_DAYS rotates"));
    const auto rotating = options(with({{"SNS_SIGNING_KEY_ROTATE_DAYS", "30"}}));
    BOOST_REQUIRE(std::holds_alternative<sns::sns_node_options>(rotating));
    BOOST_TEST(std::get<sns::sns_node_options>(rotating)._signing_key_rotate_days == 30U);
}

BOOST_AUTO_TEST_CASE(the_delivery_capacity_loop_is_off_by_default_and_read_whole) {
    auto o = std::get<sns::sns_node_options>(options(base()));
    BOOST_TEST(!o._capacity._enabled);
    BOOST_TEST(o._capacity._dry_run);
    BOOST_TEST(o._capacity._min_members == 1U);

    o = std::get<sns::sns_node_options>(
        options(with({{"KYTHIRA_SNS_CAPACITY", "delivery"},
                      {"KYTHIRA_SNS_CAPACITY_DRY_RUN", "off"},
                      {"KYTHIRA_SNS_CAPACITY_SCALE_IN", "off"},
                      {"KYTHIRA_SNS_CAPACITY_MIN_MEMBERS", "2"},
                      {"KYTHIRA_SNS_CAPACITY_MAX_MEMBERS", "8"},
                      {"KYTHIRA_SNS_CAPACITY_BACKLOG_HIGH", "5000"},
                      {"KYTHIRA_SNS_CAPACITY_BACKLOG_LOW", "500"},
                      {"KYTHIRA_SNS_CAPACITY_LATENCY_HIGH_MS", "2000.5"},
                      {"KYTHIRA_SNS_CAPACITY_LATENCY_LOW_MS", "250"},
                      {"KYTHIRA_SNS_CAPACITY_OVERLOAD_CPU", "0.9"},
                      {"KYTHIRA_SNS_CAPACITY_SUSTAINED_MS", "60000"},
                      {"KYTHIRA_SNS_CAPACITY_SCALE_IN_SUSTAINED_MS", "600000"},
                      {"KYTHIRA_SNS_CAPACITY_COOLDOWN_MS", "120000"},
                      {"KYTHIRA_SNS_CAPACITY_DRAIN_DEADLINE_MS", "300000"},
                      {"KYTHIRA_SNS_CAPACITY_INTERVAL_MS", "1000"},
                      {"KYTHIRA_SNS_CAPACITY_DOCKER_IMAGE", "kythira/sns_node:dev"},
                      {"KYTHIRA_SNS_CAPACITY_DOCKER_NETWORK", "sns"},
                      {"KYTHIRA_SNS_CAPACITY_DOCKER_CLUSTER", "east"},
                      {"KYTHIRA_SNS_CAPACITY_NODE_PORT", "7401"},
                      {"KYTHIRA_SNS_CAPACITY_JOIN_ENV",
                       "KYTHIRA_SNS_ROLES=delivery;SNS_DATA_ENDPOINTS=https://d1:9911,https://"
                       "d2:9911"}})));
    const auto& c = o._capacity;
    BOOST_TEST(c._enabled);
    BOOST_TEST(!c._dry_run);
    BOOST_TEST(!c._scale_in);
    BOOST_TEST(c._min_members == 2U);
    BOOST_TEST(c._max_members == 8U);
    BOOST_TEST(c._backlog_high == 5000.0);
    BOOST_TEST(c._latency_high_ms == 2000.5);
    BOOST_TEST(c._overload_cpu == 0.9);
    BOOST_TEST(c._sustained.count() == 60000);
    BOOST_TEST(c._interval.count() == 1000);
    BOOST_TEST(c._docker_image == "kythira/sns_node:dev");
    BOOST_TEST(c._node_port == 7401U);
    BOOST_TEST((c._join_env ==
                std::vector<std::string>{"KYTHIRA_SNS_ROLES=delivery",
                                         "SNS_DATA_ENDPOINTS=https://d1:9911,https://d2:9911"}));

    BOOST_TEST(refusal(with({{"KYTHIRA_SNS_CAPACITY", "gateway"}}))
                   .starts_with("KYTHIRA_SNS_CAPACITY must"));
    BOOST_TEST(refusal(with({{"KYTHIRA_SNS_CAPACITY", "delivery"},
                             {"KYTHIRA_SNS_ROLES", "delivery"},
                             {"SNS_DATA_ENDPOINTS", "https://d1:9911"},
                             {"SNS_FORWARD_SECRET", "forwarding-secret-0123"}}))
                   .starts_with("KYTHIRA_SNS_CAPACITY needs the data role"));
    BOOST_TEST(refusal(with({{"KYTHIRA_SNS_CAPACITY", "delivery"}}))
                   .starts_with("KYTHIRA_SNS_CAPACITY_DOCKER_IMAGE is required"));
    BOOST_TEST(refusal(with({{"KYTHIRA_SNS_CAPACITY", "delivery"},
                             {"KYTHIRA_SNS_CAPACITY_DOCKER_IMAGE", "i"},
                             {"KYTHIRA_SNS_CAPACITY_DOCKER_NETWORK", "n"}}))
                   .starts_with("KYTHIRA_SNS_CAPACITY_DOCKER_CLUSTER is required"));
    const auto docker = [](std::initializer_list<std::pair<const std::string, std::string>> x) {
        auto vars = with(x);
        vars["KYTHIRA_SNS_CAPACITY"] = "delivery";
        vars["KYTHIRA_SNS_CAPACITY_DOCKER_IMAGE"] = "i";
        vars["KYTHIRA_SNS_CAPACITY_DOCKER_NETWORK"] = "n";
        vars["KYTHIRA_SNS_CAPACITY_DOCKER_CLUSTER"] = "c";
        return vars;
    };
    BOOST_TEST(refusal(docker({})) == "<accepted>");
    BOOST_TEST(refusal(docker({{"KYTHIRA_SNS_CAPACITY_BACKLOG_HIGH", "0"},
                               {"KYTHIRA_SNS_CAPACITY_OVERLOAD_CPU", "0"}}))
                   .starts_with("KYTHIRA_SNS_CAPACITY: set at least one"));
    BOOST_TEST(refusal(docker({{"KYTHIRA_SNS_CAPACITY_BACKLOG_LOW", "5000"}}))
                   .starts_with("KYTHIRA_SNS_CAPACITY: each low mark"));
    BOOST_TEST(refusal(docker({{"KYTHIRA_SNS_CAPACITY_SCALE_IN_SUSTAINED_MS", "1000"}}))
                   .starts_with("KYTHIRA_SNS_CAPACITY_SCALE_IN_SUSTAINED_MS"));
    for (const auto& [name, value] : std::vector<std::pair<std::string, std::string>>{
             {"KYTHIRA_SNS_CAPACITY_DRY_RUN", "maybe"},
             {"KYTHIRA_SNS_CAPACITY_MIN_MEMBERS", "0"},
             {"KYTHIRA_SNS_CAPACITY_MAX_MEMBERS", "x"},
             {"KYTHIRA_SNS_CAPACITY_BACKLOG_HIGH", "-1"},
             {"KYTHIRA_SNS_CAPACITY_OVERLOAD_CPU", "1.5"},
             {"KYTHIRA_SNS_CAPACITY_INTERVAL_MS", "5"},
             {"KYTHIRA_SNS_CAPACITY_NODE_PORT", "70000"},
             {"KYTHIRA_SNS_CAPACITY_JOIN_ENV", "KYTHIRA_NODE_ID=9"},
         }) {
        BOOST_TEST_CONTEXT(name) {
            BOOST_TEST(refusal(with({{name, value}})).starts_with(name));
        }
    }
}

BOOST_AUTO_TEST_CASE(the_sse_key_provider_is_read_and_refused_by_name) {
    auto o = std::get<sns::sns_node_options>(options(base()));
    BOOST_TEST(!o._kms.enabled());
    o = std::get<sns::sns_node_options>(options(with({{"SNS_KMS", "aws"},
                                                      {"SNS_KMS_ACCESS_KEY_ID", "AKIAKMS"},
                                                      {"SNS_KMS_SECRET_KEY_FILE", "/k"},
                                                      {"SNS_REGION", "eu-west-1"}})));
    BOOST_TEST(o._kms._provider == "aws");
    BOOST_TEST(o._kms._region == "eu-west-1");
    o = std::get<sns::sns_node_options>(options(with({{"SNS_KMS", "kythira"},
                                                      {"SNS_KMS_ENDPOINT", "kms:8443"},
                                                      {"SNS_KMS_REGION", "us-west-2"},
                                                      {"SNS_KMS_ACCESS_KEY_ID", "AKIAKMS"},
                                                      {"SNS_KMS_SECRET_KEY_FILE", "/k"}})));
    BOOST_TEST(o._kms._endpoint == "kms:8443");
    BOOST_TEST(o._kms._region == "us-west-2");

    BOOST_TEST(refusal(with({{"SNS_KMS", "vault"}})).starts_with("SNS_KMS must be"));
    BOOST_TEST(refusal(with({{"SNS_KMS", "local"}})).starts_with("SNS_KMS=local needs"));
    BOOST_TEST(refusal(with({{"SNS_KMS", "aws"}})).starts_with("SNS_KMS=aws needs"));
    BOOST_TEST(refusal(with({{"SNS_KMS", "kythira"},
                             {"SNS_KMS_ACCESS_KEY_ID", "AKIAKMS"},
                             {"SNS_KMS_SECRET_KEY_FILE", "/k"}}))
                   .starts_with("SNS_KMS=kythira needs SNS_KMS_ENDPOINT"));
    BOOST_TEST(refusal(with({{"SNS_KMS", "aws"},
                             {"SNS_KMS_ENDPOINT", "kms"},
                             {"SNS_KMS_ACCESS_KEY_ID", "AKIAKMS"},
                             {"SNS_KMS_SECRET_KEY_FILE", "/k"}}))
                   .starts_with("SNS_KMS_ENDPOINT must be"));
    BOOST_TEST(refusal(with({{"SNS_KMS", "local"},
                             {"SNS_KMS_PASSPHRASE_FILE", "/p"},
                             {"KYTHIRA_SNS_ROLES", "data,segments"},
                             {"SNS_FORWARD_SECRET", "forwarding-secret-0123"}}))
                   .starts_with("SNS_KMS is set on a node without front_end or delivery"));
}

BOOST_AUTO_TEST_CASE(the_archive_tier_is_read_and_refused_by_name) {
    // Task 8, Requirement 8.1: where a FIFO topic's archive is tiered.
    auto o = std::get<sns::sns_node_options>(options(base()));
    BOOST_TEST(!o._tier.enabled());
    o = std::get<sns::sns_node_options>(options(with({{"SNS_TIER_BUCKET", "archive"},
                                                      {"SNS_TIER_ACCESS_KEY_ID", "AKIATIER"},
                                                      {"SNS_TIER_SECRET_KEY_FILE", "/t"},
                                                      {"SNS_TIER_ENDPOINT", "http://s3:9000"},
                                                      {"SNS_TIER_AFTER_HOURS", "48"},
                                                      {"SNS_REGION", "eu-west-1"}})));
    BOOST_TEST(o._tier.enabled());
    BOOST_TEST(o._tier._region == "eu-west-1");
    BOOST_TEST(o._tier._endpoint == "http://s3:9000");
    BOOST_TEST(o._tier._after_ms == std::int64_t{48} * 3600 * 1000);
    BOOST_TEST(o._tier._keep_fetched_ms == 600'000);
    o = std::get<sns::sns_node_options>(options(with({{"SNS_TIER_BUCKET", "archive"},
                                                      {"SNS_TIER_ACCESS_KEY_ID", "AKIATIER"},
                                                      {"SNS_TIER_SECRET_KEY_FILE", "/t"},
                                                      {"SNS_TIER_AFTER_MS", "5000"},
                                                      {"SNS_TIER_INTERVAL_MS", "500"}})));
    BOOST_TEST(o._tier._after_ms == 5000);
    BOOST_TEST(o._tier._interval_ms == 500);

    const std::pair<const std::string, std::string> bucket{"SNS_TIER_BUCKET", "archive"};
    const std::pair<const std::string, std::string> key{"SNS_TIER_ACCESS_KEY_ID", "AKIATIER"};
    const std::pair<const std::string, std::string> secret{"SNS_TIER_SECRET_KEY_FILE", "/t"};
    BOOST_TEST(refusal(with({bucket})).starts_with("SNS_TIER_BUCKET needs"));
    BOOST_TEST(refusal(with({{"SNS_TIER_ENDPOINT", "http://s3:9000"}}))
                   .starts_with("SNS_TIER_ENDPOINT needs SNS_TIER_BUCKET"));
    BOOST_TEST(refusal(with({bucket, key, secret, {"SNS_TIER_ENDPOINT", "s3:9000"}}))
                   .starts_with("SNS_TIER_ENDPOINT must be"));
    BOOST_TEST(refusal(with({bucket, key, secret, {"SNS_TIER_AFTER_HOURS", "9000"}}))
                   .starts_with("SNS_TIER_AFTER_HOURS must be"));
    BOOST_TEST(
        refusal(
            with({bucket, key, secret, {"SNS_TIER_AFTER_HOURS", "1"}, {"SNS_TIER_AFTER_MS", "1"}}))
            .starts_with("SNS_TIER_AFTER_HOURS and SNS_TIER_AFTER_MS"));
    BOOST_TEST(refusal(with({bucket, key, secret, {"SNS_TIER_INTERVAL_MS", "10"}}))
                   .starts_with("SNS_TIER_INTERVAL_MS must be at least"));
    BOOST_TEST(refusal(with({bucket,
                             key,
                             secret,
                             {"KYTHIRA_SNS_ROLES", "front_end,delivery"},
                             {"SNS_DATA_ENDPOINTS", "http://d:9911"},
                             {"SNS_FORWARD_SECRET", "forwarding-secret-0123"}}))
                   .starts_with("SNS_TIER_BUCKET is set on a node without the data role"));
}

BOOST_AUTO_TEST_CASE(a_local_provider_seals_on_one_node_and_opens_on_another) {
    // Two nodes reading the same passphrase: what a front end seals, a
    // delivery node opens (Requirement 9.1).
    sns::sns_kms_options k;
    k._provider = "local";
    k._passphrase_file = "/run/secrets/sns-kms";
    const auto read = [](const std::string& path, std::string_view) {
        BOOST_TEST(path == "/run/secrets/sns-kms");
        return std::string("a shared passphrase\n");
    };
    sns::sse_config a;
    a._provider = sns::make_sns_kms_provider(k, read);
    sns::sse_config b;
    b._provider = sns::make_sns_kms_provider(k, read);
    sns::sns_sse front(std::move(a));
    sns::sns_sse delivery(std::move(b));
    const std::string arn = "arn:aws:sns:us-east-1:111122223333:orders";
    const std::string text = "hello";
    std::vector<std::byte> plain(text.size());
    std::memcpy(plain.data(), text.data(), text.size());
    const auto sealed = front.seal(arn, "alias/orders", "msg-1", plain);
    BOOST_TEST((sealed != plain));
    BOOST_TEST((delivery.open(arn, "msg-1", sealed) == plain));
    // Off is no provider at all.
    k._provider = "off";
    BOOST_TEST(!static_cast<bool>(sns::make_sns_kms_provider(k, read)));
}

BOOST_AUTO_TEST_CASE(roles_pick_the_layers_and_their_needs) {
    namespace L = kythira::layers;
    auto o = std::get<sns::sns_node_options>(options(base()));
    BOOST_TEST(o.has(L::role::gateway));
    BOOST_TEST(o.has(L::role::front_end));
    BOOST_TEST(o.has(L::role::data));
    BOOST_TEST(o.has(L::role::delivery));
    BOOST_TEST(o.has(L::role::segments));
    BOOST_TEST(o._identity_cluster == "default");

    o = std::get<sns::sns_node_options>(
        options(with({{"KYTHIRA_SNS_ROLES", "data,segments"},
                      {"SNS_FORWARD_SECRET", "forwarding-secret-0123"},
                      {"SNS_IDENTITY_CLUSTER", "east-1"}})));
    BOOST_TEST(o.has(L::role::data));
    BOOST_TEST(!o.has(L::role::front_end));
    BOOST_TEST(o._identity_cluster == "east-1");

    o = std::get<sns::sns_node_options>(
        options(with({{"KYTHIRA_SNS_ROLES", "gateway,front_end"},
                      {"SNS_DATA_ENDPOINTS", "https://d1:9911,https://d2:9911"},
                      {"SNS_DELIVERY_ENDPOINTS", "https://v1:9911"},
                      {"SNS_FORWARD_SECRET", "forwarding-secret-0123"}})));
    BOOST_TEST(!o.has(L::role::data));
    BOOST_TEST(!o.has(L::role::delivery));
    BOOST_TEST(
        (o._data_endpoints == std::vector<std::string>{"https://d1:9911", "https://d2:9911"}));
    BOOST_TEST((o._delivery_endpoints == std::vector<std::string>{"https://v1:9911"}));

    // Delivery apart (Requirement 10.3, 10.5): a delivery node reaches the
    // data layer and alone holds the delivery credentials.
    o = std::get<sns::sns_node_options>(
        options(with({{"KYTHIRA_SNS_ROLES", "delivery"},
                      {"SNS_DATA_ENDPOINTS", "https://d1:9911"},
                      {"SNS_SMTP_RELAY", "mail:25"},
                      {"SNS_FORWARD_SECRET", "forwarding-secret-0123"}})));
    BOOST_TEST(o.has(L::role::delivery));
    BOOST_TEST(!o.has(L::role::front_end));
    BOOST_TEST(o._smtp_relay == "mail:25");

    // Gateways and front ends apart: a gateway names its front ends, and a
    // front end without a gateway serves only their calls.
    o = std::get<sns::sns_node_options>(
        options(with({{"KYTHIRA_SNS_ROLES", "gateway"},
                      {"SNS_FRONT_END_ENDPOINTS", "https://f1:9911,https://f2:9911"},
                      {"SNS_FORWARD_SECRET", "forwarding-secret-0123"}})));
    BOOST_TEST(o.has(L::role::gateway));
    BOOST_TEST(!o.has(L::role::front_end));
    BOOST_TEST(
        (o._front_end_endpoints == std::vector<std::string>{"https://f1:9911", "https://f2:9911"}));
    o = std::get<sns::sns_node_options>(
        options(with({{"KYTHIRA_SNS_ROLES", "front_end,data,segments,delivery"},
                      {"SNS_FORWARD_SECRET", "forwarding-secret-0123"}})));
    BOOST_TEST(!o.has(L::role::gateway));
    BOOST_TEST(o.has(L::role::front_end));

    BOOST_TEST(
        refusal(with({{"KYTHIRA_SNS_ROLES", "data,cache"}})).starts_with("KYTHIRA_SNS_ROLES"));
    // The publish log on segment nodes (Requirement 10.2): a data node
    // without `segments` keeps it in a volume on one of SNS_SEGMENT_NODES.
    BOOST_TEST(refusal(with({{"KYTHIRA_SNS_ROLES", "data"},
                             {"SNS_FORWARD_SECRET", "forwarding-secret-0123"}}))
                   .starts_with("SNS_SEGMENT_NODES is required by a data node"));
    BOOST_TEST(refusal(with({{"KYTHIRA_SNS_ROLES", "segments"}}))
                   .starts_with("SNS_SEGMENT_NODES is required by a segment node"));
    BOOST_TEST(refusal(with({{"KYTHIRA_SNS_ROLES", "data"}, {"SNS_SEGMENT_NODES", "s1=seg:9911"}}))
                   .starts_with("SNS_FORWARD_SECRET is required with SNS_SEGMENT_NODES"));
    BOOST_TEST(refusal(with({{"SNS_SEGMENT_NODES", "s1"}})).starts_with("SNS_SEGMENT_NODES: "));
    o = std::get<sns::sns_node_options>(
        options(with({{"KYTHIRA_SNS_ROLES", "data"},
                      {"SNS_SEGMENT_NODES", "s1=seg-a:9911@zone-a,s2=seg-b:9911"},
                      {"SNS_FORWARD_SECRET", "forwarding-secret-0123"}})));
    BOOST_TEST(!o.has(L::role::segments));
    BOOST_REQUIRE_EQUAL(o._segment_nodes.size(), 2U);
    BOOST_TEST(o._segment_nodes[0]._endpoint == "seg-a:9911");
    BOOST_TEST(o._segment_nodes[0]._placement_group == "zone-a");
    o = std::get<sns::sns_node_options>(
        options(with({{"KYTHIRA_SNS_ROLES", "segments"},
                      {"SNS_SEGMENT_NODES", "s1=seg-a:9911"},
                      {"SNS_FORWARD_SECRET", "forwarding-secret-0123"}})));
    BOOST_TEST(o.has(L::role::segments));
    BOOST_TEST(!o.has(L::role::data));
    BOOST_TEST(refusal(with({{"KYTHIRA_SNS_ROLES", "gateway,data,segments"}}))
                   .starts_with("SNS_FRONT_END_ENDPOINTS is required"));
    BOOST_TEST(refusal(with({{"KYTHIRA_SNS_ROLES", "gateway,data,segments"},
                             {"SNS_FRONT_END_ENDPOINTS", "https://f1:9911"}}))
                   .starts_with("SNS_FORWARD_SECRET is required when gateways and front ends"));
    BOOST_TEST(refusal(with({{"KYTHIRA_SNS_ROLES", "gateway"},
                             {"SNS_FRONT_END_ENDPOINTS", "https://f1:9911/"},
                             {"SNS_FORWARD_SECRET", "forwarding-secret-0123"}}))
                   .starts_with("SNS_FRONT_END_ENDPOINTS items"));
    BOOST_TEST(refusal(with({{"KYTHIRA_SNS_ROLES", "gateway,front_end"},
                             {"SNS_FORWARD_SECRET", "forwarding-secret-0123"}}))
                   .starts_with("SNS_DATA_ENDPOINTS is required"));
    BOOST_TEST(refusal(with({{"KYTHIRA_SNS_ROLES", "gateway,front_end"},
                             {"SNS_DATA_ENDPOINTS", "https://d1:9911"},
                             {"SNS_DELIVERY_ENDPOINTS", "https://v1:9911"}}))
                   .starts_with("SNS_FORWARD_SECRET is required without the data role"));
    BOOST_TEST(refusal(with({{"KYTHIRA_SNS_ROLES", "gateway,front_end"},
                             {"SNS_DATA_ENDPOINTS", "https://d1:9911/"},
                             {"SNS_FORWARD_SECRET", "forwarding-secret-0123"}}))
                   .starts_with("SNS_DATA_ENDPOINTS items"));
    BOOST_TEST(refusal(with({{"KYTHIRA_SNS_ROLES", "gateway,front_end,data,segments"}}))
                   .starts_with("SNS_DELIVERY_ENDPOINTS is required by a front end"));
    BOOST_TEST(refusal(with({{"KYTHIRA_SNS_ROLES", "gateway,front_end,data,segments"},
                             {"SNS_DELIVERY_ENDPOINTS", "https://v1:9911"}}))
                   .starts_with("SNS_FORWARD_SECRET is required when front ends and delivery"));
    BOOST_TEST(refusal(with({{"KYTHIRA_SNS_ROLES", "delivery"},
                             {"SNS_FORWARD_SECRET", "forwarding-secret-0123"}}))
                   .starts_with("SNS_DATA_ENDPOINTS is required by a front end or delivery"));
    // Credentials on any node without delivery are refused, by name.
    for (const auto& [name, value] :
         std::vector<std::pair<std::string, std::string>>{{"SNS_SMTP_RELAY", "mail:25"},
                                                          {"SNS_SQS_ACCESS_KEY_ID", "AKID"},
                                                          {"SNS_AWS_ACCESS_KEY_ID", "AKID"}}) {
        BOOST_TEST_INFO(name);
        BOOST_TEST(refusal(with({{"KYTHIRA_SNS_ROLES", "gateway,front_end,data,segments"},
                                 {"SNS_DELIVERY_ENDPOINTS", "https://v1:9911"},
                                 {"SNS_FORWARD_SECRET", "forwarding-secret-0123"},
                                 {name, value}}))
                       .starts_with(name + " is set on a node without the delivery role"));
    }
    BOOST_TEST(
        refusal(with({{"SNS_IDENTITY_CLUSTER", "a/b"}})).starts_with("SNS_IDENTITY_CLUSTER"));
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(listener)

BOOST_FIXTURE_TEST_CASE(internal_routes_need_the_secret_and_their_handler, node) {
    namespace bh = boost::beast::http;
    const std::string secret = "forwarding-secret-0123";
    const auto request = [](bh::verb verb, std::string_view target, std::string body,
                            std::optional<std::string> signature) {
        kythira::https::request r{verb, target, 11};
        if (signature) {
            r.set(std::string(sns::forward::k_header), *signature);
        }
        r.body() = std::move(body);
        r.prepare_payload();
        return r;
    };
    const auto signed_post = [&](std::string_view target, const std::string& body) {
        return request(bh::verb::post, target, body,
                       sns::forward::sign(secret, body, std::chrono::system_clock::now()));
    };
    const kythira::https::request_context ctx{};
    const auto query = std::string(sns::data_wire::k_query_path);
    const auto propose = std::string(sns::forward::k_propose_path);
    const auto segment = std::string(sns::forward::k_segment_path);

    // Nothing internal is served until the secret and a handler are set.
    BOOST_TEST((*handler)(signed_post(query, "q"), ctx).result_int() == 404U);
    handler->set_internal(
        secret,
        [](const std::vector<std::byte>& command) -> std::optional<sns::forward::committed> {
            return sns::forward::committed{._applied_index = 5, ._result = command};
        },
        [](const std::string&, std::uint64_t,
           std::uint64_t) -> std::optional<std::vector<std::byte>> { return std::nullopt; });
    BOOST_TEST((*handler)(signed_post(query, "q"), ctx).result_int() == 404U);
    handler->set_query([](std::string_view body) -> std::optional<std::string> {
        if (body == "behind") {
            return std::nullopt;
        }
        if (body == "garbage") {
            throw sns::sns_codec_error("bad");
        }
        return "answer:" + std::string(body);
    });

    auto r = (*handler)(signed_post(query, "q"), ctx);
    BOOST_TEST(r.result_int() == 200U);
    BOOST_TEST(r.body() == "answer:q");
    BOOST_TEST((*handler)(signed_post(query, "behind"), ctx).result_int() == 503U);
    BOOST_TEST((*handler)(signed_post(query, "garbage"), ctx).result_int() == 400U);
    BOOST_TEST((*handler)(request(bh::verb::post, query, "q", std::nullopt), ctx).result_int() ==
               403U);
    BOOST_TEST((*handler)(request(bh::verb::post, query, "q", "1:00"), ctx).result_int() == 403U);
    BOOST_TEST((*handler)(request(bh::verb::get, query, "", std::nullopt), ctx).result_int() ==
               405U);
    r = (*handler)(signed_post(propose, "cmd"), ctx);
    BOOST_TEST_REQUIRE(r.result_int() == 200U);
    const auto committed = sns::forward::decode_committed(r.body());
    BOOST_TEST_REQUIRE(committed.has_value());
    BOOST_TEST(committed->_applied_index == 5U);
    BOOST_TEST(committed->_result.size() == 3U);
    BOOST_TEST((*handler)(signed_post(segment, "x"), ctx).result_int() == 400U);
    BOOST_TEST((*handler)(signed_post(segment, sns::forward::encode_segment_request(
                                                   {._stream = "t/1/0", ._length = 4})),
                          ctx)
                   .result_int() == 404U);

    // A peer check (layer identities) replaces the HMAC and says why.
    handler->set_peer_check(
        [](const kythira::https::request&, const kythira::https::request_context&) -> std::string {
            return "needs front_end,data";
        });
    r = (*handler)(signed_post(query, "q"), ctx);
    BOOST_TEST(r.result_int() == 403U);
    BOOST_TEST(r.body() == "needs front_end,data\n");

    // A node that serves no clients answers only its internal routes.
    handler->set_client_api(false);
    BOOST_TEST((*handler)(request(bh::verb::post, "/", "Action=ListTopics", std::nullopt), ctx)
                   .result_int() == 404U);
}

BOOST_FIXTURE_TEST_CASE(a_front_end_runs_gateways_calls_as_their_principal, node) {
    namespace bh = boost::beast::http;
    const std::string secret = "forwarding-secret-0123";
    const auto call_request = [](std::string body, bool sign_it, const std::string& key) {
        kythira::https::request r{bh::verb::post, sns::k_call_path, 11};
        if (sign_it) {
            r.set(std::string(sns::forward::k_header),
                  sns::forward::sign(key, body, std::chrono::system_clock::now()));
        }
        r.body() = std::move(body);
        r.prepare_payload();
        return r;
    };
    const kythira::https::request_context ctx{};

    // A request a gateway authenticated: no signature in it, only who
    // signed it at the gateway.
    sns::authenticated_call c;
    c._request._method = "POST";
    c._request._path = "/";
    c._request._headers = {{"Content-Type", "application/x-www-form-urlencoded"}};
    c._request._body = "Action=CreateTopic&Name=via-gateway&Version=2010-03-31";
    c._request._source_ip = "198.51.100.7";
    kythira::aws_auth::principal_context who;
    who.account = std::string(k_account);
    who.arn = "arn:aws:iam::" + std::string(k_account) + ":user/admin";
    who.access_key_id = "AKIDADMIN";
    who.username = "admin";
    c._principal = who;
    const auto body = sns::encode_call(c);

    // Not served until the front end opens the route.
    BOOST_TEST((*handler)(call_request(body, true, secret), ctx).result_int() == 404U);
    handler->set_calls(secret);
    BOOST_TEST((*handler)(call_request(body, false, secret), ctx).result_int() == 403U);
    BOOST_TEST((*handler)(call_request(body, true, "another-secret-456789"), ctx).result_int() ==
               403U);
    BOOST_TEST((*handler)(call_request("garbage", true, secret), ctx).result_int() == 400U);

    auto r = (*handler)(call_request(body, true, secret), ctx);
    BOOST_TEST_REQUIRE(r.result_int() == 200U);
    auto answer = sns::decode_call_answer(r.body());
    BOOST_TEST(answer._status == 200U);
    BOOST_TEST(element(answer._body, "TopicArn") ==
               "arn:aws:sns:us-east-1:111122223333:via-gateway");

    // Without a principal the front end authenticates the request itself:
    // this one carries no signature, so it is refused as SNS refuses it.
    c._principal.reset();
    r = (*handler)(call_request(sns::encode_call(c), true, secret), ctx);
    BOOST_TEST_REQUIRE(r.result_int() == 200U);
    answer = sns::decode_call_answer(r.body());
    BOOST_TEST(answer._status == 400U);
    BOOST_TEST(element(answer._body, "Code") == "IncompleteSignature");

    // A gateway hands every client request to its forwarder.
    handler->set_gateway([](const sns::front_end_request& req) {
        sns::front_end_response out;
        out._status = 202;
        out._body = "forwarded " + req._method + " " + req._path;
        return out;
    });
    kythira::https::request client{bh::verb::get, "/somewhere?x=1", 11};
    client.prepare_payload();
    r = (*handler)(client, ctx);
    BOOST_TEST(r.result_int() == 202U);
    BOOST_TEST(r.body() == "forwarded GET /somewhere");
}

BOOST_FIXTURE_TEST_CASE(a_delivery_node_takes_confirmation_handoffs, node) {
    namespace bh = boost::beast::http;
    const std::string secret = "forwarding-secret-0123";
    const auto confirm_request = [](std::string body, bool sign_it, const std::string& key) {
        kythira::https::request r{bh::verb::post, sns::k_confirm_path, 11};
        if (sign_it) {
            r.set(std::string(sns::forward::k_header),
                  sns::forward::sign(key, body, std::chrono::system_clock::now()));
        }
        r.body() = std::move(body);
        r.prepare_payload();
        return r;
    };
    const kythira::https::request_context ctx{};
    const sns::confirm_request c{._subscription_id = 7, ._min_index = 42};
    const auto body = sns::encode_confirm(c);

    // Not served until the delivery node opens the route.
    BOOST_TEST((*handler)(confirm_request(body, true, secret), ctx).result_int() == 404U);
    std::vector<sns::confirm_request> taken;
    bool accept = true;
    handler->set_confirmations(secret, [&](const sns::confirm_request& in) {
        taken.push_back(in);
        return accept;
    });
    BOOST_TEST((*handler)(confirm_request(body, false, secret), ctx).result_int() == 403U);
    BOOST_TEST((*handler)(confirm_request(body, true, "another-secret-456789"), ctx).result_int() ==
               403U);
    BOOST_TEST((*handler)(confirm_request("garbage", true, secret), ctx).result_int() == 400U);
    BOOST_TEST(taken.empty());
    BOOST_TEST((*handler)(confirm_request(body, true, secret), ctx).result_int() == 202U);
    BOOST_TEST_REQUIRE(taken.size() == 1U);
    BOOST_TEST((taken[0] == c));
    accept = false;
    BOOST_TEST((*handler)(confirm_request(body, true, secret), ctx).result_int() == 503U);
}

BOOST_FIXTURE_TEST_CASE(a_handed_off_confirmation_is_read_back_and_sent_while_pending, node) {
    // The delivery node's half: what pending_confirmation finds in the
    // topic state is what it sends, and nothing once confirmed.
    const auto arn = element(call("CreateTopic", {{"Name", "handoff"}}).body(), "TopicArn");
    auto r = call(
        "Subscribe",
        {{"TopicArn", arn}, {"Protocol", "http"}, {"Endpoint", "http://subscriber.example/hook"}});
    BOOST_TEST_REQUIRE(r.result_int() == 200U);
    const auto first = endpoint.wait(0);
    BOOST_REQUIRE(first.has_value());
    const auto subs = state.topics().subscriptions_after(0, 10);
    BOOST_TEST_REQUIRE(subs.size() == 1U);
    const auto pending = sns::pending_confirmation(state.topics(), subs[0]._id);
    BOOST_TEST_REQUIRE(pending.has_value());
    BOOST_TEST(pending->first._name == "handoff");
    BOOST_TEST(pending->second._token == subs[0]._token);
    // The token in the confirmation sent from the read-back state is the
    // one the first confirmation carried.
    const auto sent = sns::send_confirmation(targets, dc, pending->first, pending->second);
    BOOST_TEST((sent._outcome == sns::delivery_outcome::delivered));
    const auto again = endpoint.wait(1);
    BOOST_REQUIRE(again.has_value());
    BOOST_TEST(json::parse(again->_body).at("Token") == json::parse(first->_body).at("Token"));

    r = open(std::string(json::parse(first->_body).at("SubscribeURL").as_string()));
    BOOST_TEST_REQUIRE(r.result_int() == 200U);
    BOOST_TEST(!sns::pending_confirmation(state.topics(), subs[0]._id).has_value());
    BOOST_TEST(!sns::pending_confirmation(state.topics(), 999'999).has_value());
}

BOOST_FIXTURE_TEST_CASE(a_subscription_confirmed_by_its_link_gets_signed_notifications, node) {
    const auto arn = element(call("CreateTopic", {{"Name", "orders"}}).body(), "TopicArn");
    BOOST_TEST(arn == "arn:aws:sns:us-east-1:111122223333:orders");
    auto r = call(
        "Subscribe",
        {{"TopicArn", arn}, {"Protocol", "http"}, {"Endpoint", "http://subscriber.example/hook"}});
    BOOST_TEST(r.result_int() == 200U);
    BOOST_TEST(element(r.body(), "SubscriptionArn") == "pending confirmation");

    // The confirmation arrives from the delivery thread, signed, its links
    // on this node.
    const auto confirmation = endpoint.wait(0);
    BOOST_REQUIRE(confirmation.has_value());
    BOOST_TEST(confirmation->_url == "http://subscriber.example/hook");
    const auto conf = json::parse(confirmation->_body).as_object();
    BOOST_TEST(conf.at("Type").as_string() == "SubscriptionConfirmation");
    const std::string subscribe_url(conf.at("SubscribeURL").as_string());
    BOOST_TEST(subscribe_url.starts_with(base_url + "?Action=ConfirmSubscription&TopicArn=" + arn));
    const std::string cert_url(conf.at("SigningCertURL").as_string());
    BOOST_TEST(cert_url.starts_with(base_url + "SimpleNotificationService-"));

    // Opening the link, unsigned, confirms it.
    r = open(subscribe_url);
    BOOST_TEST(r.result_int() == 200U);
    BOOST_TEST(r.body().find("<ConfirmSubscriptionResponse") != std::string::npos);
    const auto sub_arn = element(r.body(), "SubscriptionArn");
    BOOST_TEST(sub_arn.starts_with(arn + ":"));
    r = call("GetSubscriptionAttributes", {{"SubscriptionArn", sub_arn}});
    BOOST_TEST(r.result_int() == 200U);
    BOOST_TEST(r.body().find("<key>PendingConfirmation</key><value>false</value>") !=
               std::string::npos);

    // A publish is delivered by the thread, and its signature verifies
    // against the certificate the listener serves.
    r = call("Publish", {{"TopicArn", arn}, {"Message", "hello"}, {"Subject", "greeting"}});
    BOOST_TEST(r.result_int() == 200U);
    const auto message_id = element(r.body(), "MessageId");
    const auto delivered = endpoint.wait(1);
    BOOST_REQUIRE(delivered.has_value());
    const auto note = json::parse(delivered->_body).as_object();
    BOOST_TEST(note.at("Type").as_string() == "Notification");
    BOOST_TEST(note.at("MessageId").as_string() == message_id);
    BOOST_TEST(note.at("Message").as_string() == "hello");
    BOOST_TEST(note.at("UnsubscribeURL").as_string() ==
               base_url + "?Action=Unsubscribe&SubscriptionArn=" + sub_arn);
    const auto cert = open(std::string(note.at("SigningCertURL").as_string()));
    BOOST_TEST(cert.result_int() == 200U);
    BOOST_TEST(cert.body().starts_with("-----BEGIN CERTIFICATE-----"));
    // The string to sign, by the documented rule, from the document's
    // members as delivered.
    const std::string signed_text = "Message\nhello\nMessageId\n" + message_id +
                                    "\nSubject\ngreeting\nTimestamp\n" +
                                    std::string(note.at("Timestamp").as_string()) + "\nTopicArn\n" +
                                    arn + "\nType\nNotification\n";
    BOOST_TEST(sns::verify_signature(cert.body(), signed_text,
                                     std::string(note.at("Signature").as_string()), "1"));
}

BOOST_FIXTURE_TEST_CASE(a_link_with_a_wrong_token_or_topic_confirms_nothing, node) {
    const auto arn = element(call("CreateTopic", {{"Name", "orders"}}).body(), "TopicArn");
    (void)call(
        "Subscribe",
        {{"TopicArn", arn}, {"Protocol", "http"}, {"Endpoint", "http://subscriber.example/hook"}});
    BOOST_REQUIRE(endpoint.wait(0).has_value());
    auto r = open(base_url + "?Action=ConfirmSubscription&TopicArn=" + arn +
                  "&Token=" + std::string(256, 'a'));
    BOOST_TEST(r.result_int() == 400U);
    BOOST_TEST(element(r.body(), "Code") == "InvalidParameter");
    r = open(base_url + "?Action=ConfirmSubscription&TopicArn=nonsense&Token=x");
    BOOST_TEST(r.result_int() == 400U);
    BOOST_TEST(element(r.body(), "Code") == "InvalidParameter");
    r = open(base_url + "?Action=ConfirmSubscription&TopicArn=" + arn.substr(0, arn.size() - 1) +
             "x&Token=x");
    BOOST_TEST(r.result_int() == 404U);
    BOOST_TEST(element(r.body(), "Code") == "NotFound");
    r = open(base_url + "?Action=ConfirmSubscription&Version=2009-01-01&TopicArn=" + arn +
             "&Token=x");
    BOOST_TEST(element(r.body(), "Code") == "InvalidAction");
}

BOOST_FIXTURE_TEST_CASE(only_an_unsigned_confirm_get_skips_sigv4, node) {
    const auto arn = element(call("CreateTopic", {{"Name", "orders"}}).body(), "TopicArn");
    (void)call(
        "Subscribe",
        {{"TopicArn", arn}, {"Protocol", "http"}, {"Endpoint", "http://subscriber.example/hook"}});
    const auto confirmation = endpoint.wait(0);
    BOOST_REQUIRE(confirmation.has_value());
    const std::string token(json::parse(confirmation->_body).at("Token").as_string());
    const auto pending = [&] {
        const auto r = call("ListSubscriptionsByTopic", {{"TopicArn", arn}});
        return element(r.body(), "SubscriptionArn") == "PendingConfirmation";
    };
    BOOST_REQUIRE(pending());

    // Every other action unsigned is refused by SigV4, and so is an
    // unsubscribe link naming no subscription.
    for (const auto& target :
         {std::string("/?Action=ListTopics"), "/?Action=Publish&Message=x&TopicArn=" + arn,
          "/?Action=Unsubscribe&SubscriptionArn=" + arn +
              ":00000001-0000-4000-8000-000000000001"}) {
        const auto r = send(http::verb::get, target, {{"Host", "localhost"}}, "");
        BOOST_TEST(r.result_int() == 400U, target);
        BOOST_TEST(element(r.body(), "Code") == "IncompleteSignature", target);
    }
    // A presigned ConfirmSubscription goes to SigV4 even with the right
    // token: its (bogus) signature is checked, not skipped.
    const auto confirm = "/?Action=ConfirmSubscription&TopicArn=" + arn + "&Token=" + token;
    auto r = send(http::verb::get,
                  confirm +
                      "&X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIDADMIN%2F"
                      "20261118%2Fus-east-1%2Fsns%2Faws4_request&X-Amz-Date=20261118T120000Z"
                      "&X-Amz-Expires=60&X-Amz-SignedHeaders=host&X-Amz-Signature=" +
                      std::string(64, '0'),
                  {{"Host", "localhost"}}, "");
    BOOST_TEST(r.result_int() >= 400U);
    BOOST_TEST(r.body().find("ConfirmSubscriptionResponse") == std::string::npos);
    // So does one with an Authorization header.
    r = send(http::verb::get, confirm,
             {{"Host", "localhost"}, {"Authorization", "AWS4-HMAC-SHA256 nonsense"}}, "");
    BOOST_TEST(r.result_int() >= 400U);
    BOOST_TEST(r.body().find("ConfirmSubscriptionResponse") == std::string::npos);
    // And a POST of the same form.
    const std::string form = confirm.substr(2);
    r = send(http::verb::post, "/",
             {{"Host", "localhost"}, {"Content-Type", "application/x-www-form-urlencoded"}}, form);
    BOOST_TEST(element(r.body(), "Code") == "IncompleteSignature");
    BOOST_TEST(pending());
    // An unknown certificate is not served; the request goes on to SigV4.
    r = send(http::verb::get, "/SimpleNotificationService-0000.pem", {{"Host", "localhost"}}, "");
    BOOST_TEST(element(r.body(), "Code") == "IncompleteSignature");

    // The unsigned link itself confirms.
    r = send(http::verb::get, confirm, {{"Host", "localhost"}}, "");
    BOOST_TEST(r.result_int() == 200U);
    BOOST_TEST(!pending());
}

BOOST_FIXTURE_TEST_CASE(an_unsubscribe_link_works_unsigned_unless_confirmed_with_authentication,
                        node) {
    const auto arn = element(call("CreateTopic", {{"Name", "orders"}}).body(), "TopicArn");
    const auto subscriptions = [&] {
        const auto r = call("ListSubscriptionsByTopic", {{"TopicArn", arn}});
        std::vector<std::string> out;
        for (std::size_t at = 0; (at = r.body().find("<SubscriptionArn>", at)) != std::string::npos;
             ++at) {
            const auto from = at + std::string_view("<SubscriptionArn>").size();
            out.push_back(r.body().substr(from, r.body().find('<', from) - from));
        }
        return out;
    };
    // One subscription confirmed by its link, one by a signed call asking
    // for AuthenticateOnUnsubscribe.
    std::vector<std::string> links;
    std::vector<std::string> subs;
    for (int i = 0; i < 2; ++i) {
        const auto before = endpoint.count();
        BOOST_REQUIRE_EQUAL(
            call("Subscribe", {{"TopicArn", arn},
                               {"Protocol", "http"},
                               {"Endpoint", "http://subscriber.example/hook" + std::to_string(i)}})
                .result_int(),
            200U);
        const auto confirmation = endpoint.wait(before);
        BOOST_REQUIRE(confirmation.has_value());
        const auto doc = json::parse(confirmation->_body).as_object();
        auto r = i == 0 ? open(std::string(doc.at("SubscribeURL").as_string()) +
                               "&AuthenticateOnUnsubscribe=true")
                        : call("ConfirmSubscription",
                               {{"TopicArn", arn},
                                {"Token", std::string(doc.at("Token").as_string())},
                                {"AuthenticateOnUnsubscribe", "true"}});
        BOOST_REQUIRE_EQUAL(r.result_int(), 200U);
        subs.push_back(element(r.body(), "SubscriptionArn"));
    }
    // Each notification's UnsubscribeURL is its subscription's.
    const auto before = endpoint.count();
    BOOST_REQUIRE_EQUAL(call("Publish", {{"TopicArn", arn}, {"Message", "m"}}).result_int(), 200U);
    BOOST_REQUIRE(endpoint.wait(before + 1).has_value());
    for (const auto& d : endpoint.since(before)) {
        const auto note = json::parse(d._body).as_object();
        links.emplace_back(note.at("UnsubscribeURL").as_string());
    }
    std::ranges::sort(links);
    BOOST_REQUIRE_EQUAL(links.size(), 2U);
    BOOST_TEST(subscriptions().size() == 2U);

    // The link of the one confirmed by its link (which cannot ask for
    // authentication) unsubscribes unsigned.
    const auto link_of = [&](const std::string& sub) {
        const auto it = std::ranges::find_if(
            links, [&](const std::string& l) { return l.ends_with("SubscriptionArn=" + sub); });
        BOOST_REQUIRE(it != links.end());
        return *it;
    };
    auto r = open(link_of(subs[0]));
    BOOST_TEST(r.result_int() == 200U);
    BOOST_TEST(r.body().find("<UnsubscribeResponse") != std::string::npos);
    BOOST_TEST((subscriptions() == std::vector<std::string>{subs[1]}));
    // Opened again: no such subscription, so SigV4 decides and refuses.
    r = open(link_of(subs[0]));
    BOOST_TEST(element(r.body(), "Code") == "IncompleteSignature");

    // The other's link goes to SigV4 and is refused; a signed call works.
    r = open(link_of(subs[1]));
    BOOST_TEST(element(r.body(), "Code") == "IncompleteSignature");
    BOOST_TEST(subscriptions().size() == 1U);
    r = call("Unsubscribe", {{"SubscriptionArn", subs[1]}});
    BOOST_TEST(r.result_int() == 200U);
    BOOST_TEST(subscriptions().empty());

    // A link whose ARN is not one answers InvalidParameter.
    r = open(base_url + "?Action=Unsubscribe&SubscriptionArn=nonsense");
    BOOST_TEST(element(r.body(), "Code") == "InvalidParameter");
}

BOOST_FIXTURE_TEST_CASE(publishes_are_delivered_without_waiting_out_the_idle_time, node) {
    runner->stop();
    runner = std::make_unique<sns::delivery_runner>(*worker, std::chrono::hours(1));
    runner->start();
    const auto arn = confirmed_topic("orders");
    for (int i = 0; i < 3; ++i) {
        const auto r = call("Publish", {{"TopicArn", arn}, {"Message", "m" + std::to_string(i)}});
        BOOST_TEST(r.result_int() == 200U);
    }
    // The hour-long idle wait is cut short by each publish's commit.
    BOOST_REQUIRE(endpoint.wait(3).has_value());
    // The totals are added once the pass that delivered returns.
    const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (runner->totals()._delivered < 3U && std::chrono::steady_clock::now() < until) {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    BOOST_TEST(runner->totals()._delivered >= 3U);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(confirmation_handoff)

BOOST_AUTO_TEST_CASE(a_request_round_trips_and_nothing_else_decodes) {
    const sns::confirm_request c{._subscription_id = 12, ._min_index = 99};
    BOOST_TEST((sns::decode_confirm(sns::encode_confirm(c)) == c));
    auto bad = sns::encode_confirm(c);
    BOOST_CHECK_THROW((void)sns::decode_confirm(bad + "x"), sns::sns_codec_error);
    BOOST_CHECK_THROW((void)sns::decode_confirm(bad.substr(0, 9)), sns::sns_codec_error);
    bad[0] = 2;
    BOOST_CHECK_THROW((void)sns::decode_confirm(bad), sns::sns_codec_error);
    BOOST_CHECK_THROW((void)sns::decode_confirm(sns::encode_confirm({})), sns::sns_codec_error);
}

BOOST_AUTO_TEST_CASE(each_handoff_goes_to_a_delivery_node_that_takes_it_in_turn) {
    std::mutex mu;
    std::condition_variable cv;
    std::vector<std::string> calls;
    std::vector<std::uint64_t> taken_by_b;
    const auto call = [&](const std::string& url, std::string_view path,
                          const std::string& body) -> std::optional<sns::peer_answer> {
        const std::scoped_lock lock(mu);
        BOOST_TEST(path == sns::k_confirm_path);
        calls.push_back(url);
        cv.notify_all();
        if (url == "http://down:1") {
            return std::nullopt;
        }
        if (url == "http://busy:1") {
            return sns::peer_answer{._status = 503, ._body = {}};
        }
        taken_by_b.push_back(sns::decode_confirm(body)._subscription_id);
        return sns::peer_answer{._status = 202, ._body = {}};
    };
    {
        sns::confirmation_handoff h({"http://down:1", "http://busy:1", "http://b:1"}, call,
                                    {._rounds = 2, ._backoff = std::chrono::milliseconds(5)});
        h.post({._subscription_id = 1, ._min_index = 5});
        h.post({._subscription_id = 2, ._min_index = 6});
        std::unique_lock lock(mu);
        BOOST_TEST(
            cv.wait_for(lock, std::chrono::seconds(5), [&] { return taken_by_b.size() == 2; }));
        lock.unlock();
        const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (h.handed() < 2 && std::chrono::steady_clock::now() < end) {
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
        BOOST_TEST(h.handed() == 2U);
        BOOST_TEST(h.dropped() == 0U);
    }
    // The first tried every node up to the one that took it; the second
    // started after that one, so it went straight back round to it.
    BOOST_TEST((taken_by_b == std::vector<std::uint64_t>{1, 2}));
    BOOST_TEST((calls == std::vector<std::string>{"http://down:1", "http://busy:1", "http://b:1",
                                                  "http://down:1", "http://busy:1", "http://b:1"}));
}

BOOST_AUTO_TEST_CASE(a_handoff_no_delivery_node_takes_is_dropped_after_its_rounds) {
    std::atomic<int> tries{0};
    sns::confirmation_handoff h({"http://down:1"},
                                [&](const std::string&, std::string_view,
                                    const std::string&) -> std::optional<sns::peer_answer> {
                                    ++tries;
                                    return std::nullopt;
                                },
                                {._rounds = 3, ._backoff = std::chrono::milliseconds(1)});
    h.post({._subscription_id = 1, ._min_index = 0});
    const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (h.dropped() < 1 && std::chrono::steady_clock::now() < end) {
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    BOOST_TEST(h.dropped() == 1U);
    BOOST_TEST(h.handed() == 0U);
    BOOST_TEST(tries.load() == 3);
    BOOST_CHECK_THROW(sns::confirmation_handoff(
                          {},
                          [](const std::string&, std::string_view,
                             const std::string&) -> std::optional<sns::peer_answer> { return {}; }),
                      std::invalid_argument);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(runner)

BOOST_FIXTURE_TEST_CASE(posted_jobs_run_on_the_thread_and_a_throwing_job_is_contained, node) {
    std::atomic<int> ran{0};
    std::promise<std::thread::id> where;
    runner->post([] { throw std::runtime_error("boom"); });
    runner->post([&] {
        ++ran;
        where.set_value(std::this_thread::get_id());
    });
    auto f = where.get_future();
    BOOST_REQUIRE(f.wait_for(std::chrono::seconds(5)) == std::future_status::ready);
    BOOST_TEST(f.get() != std::this_thread::get_id());
    BOOST_TEST(ran.load() == 1);
}

BOOST_FIXTURE_TEST_CASE(stopping_releases_the_leases_for_another_worker, node) {
    const auto arn = confirmed_topic("orders");
    BOOST_REQUIRE(call("Publish", {{"TopicArn", arn}, {"Message", "one"}}).result_int() == 200U);
    BOOST_REQUIRE(endpoint.wait(1).has_value());
    runner->stop();
    // A second worker under another name takes the partition at once,
    // rather than after the 30 second lease, and delivers what follows.
    sns::delivery_config other = dc;
    other._owner = "node-test-2";
    sns::delivery_worker second(state.delivery(), targets, other);
    BOOST_REQUIRE(call("Publish", {{"TopicArn", arn}, {"Message", "two"}}).result_int() == 200U);
    const auto s = second.run_once();
    BOOST_TEST(s._leases_acquired >= 1U);
    BOOST_TEST(s._delivered == 1U);
    BOOST_TEST(json::parse(endpoint.wait(2)->_body).at("Message").as_string() == "two");
}

BOOST_AUTO_TEST_SUITE_END()
