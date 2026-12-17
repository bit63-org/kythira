// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// What ec2_node serves before the data layer is hosted
// (`.kiro/specs/ec2-compatible-api/` task 4, Requirement 2.4):
//
// - its settings from the environment, with every refusal;
// - the region describes over core's Beast server end to end: a signed
//   POST in, EC2's XML out, through the full front end (SigV4 against
//   static keys, the codec, authorization, DryRun); an unsigned call and
//   an unknown key are refused, and an operation still unbuilt answers
//   UnsupportedOperation.

#define BOOST_TEST_MODULE ec2_node_serve_test
#include <boost/test/unit_test.hpp>

#include <kythira/ec2/ec2_listener.hpp>
#include <kythira/ec2/ec2_node_options.hpp>
#include <kythira/ec2/ec2_region.hpp>

#include <raft/beast_https_server.hpp>
#include <raft/sigv4_verifier.hpp>
#include <raft/static_key_authorizer.hpp>

#include <boost/asio.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>

#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace ec2 = kythira::ec2;
namespace az = kythira::aws_auth;
namespace sv4 = kythira::sigv4;
namespace http = boost::beast::http;

namespace {

constexpr std::string_view k_secret = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
constexpr std::string_view k_account = "111122223333";
constexpr std::string_view k_date = "20261127T120000Z";
const auto k_now = sv4::detail::parse_amz_date(k_date).value();

auto env_of(std::map<std::string, std::string> vars) -> ec2::ec2_env {
    return [vars = std::move(vars)](std::string_view name) -> std::optional<std::string> {
        const auto it = vars.find(std::string(name));
        return it == vars.end() ? std::nullopt : std::optional<std::string>(it->second);
    };
}

auto refusal(std::map<std::string, std::string> vars) -> std::string {
    const auto r = ec2::ec2_node_options_from_env(env_of(std::move(vars)));
    const auto* why = std::get_if<std::string>(&r);
    return why == nullptr ? std::string() : *why;
}

/// ec2_node's stack on an ephemeral plaintext port.
struct node {
    ec2::ec2_node_options opt;
    std::unique_ptr<ec2::ec2_region_stack> stack;
    std::unique_ptr<kythira::https::server> server;

    node() {
        const auto parsed = ec2::ec2_node_options_from_env(
            env_of({{"EC2_LISTEN", "127.0.0.1:0"},
                    {"EC2_ALLOW_PLAINTEXT", "on"},
                    {"EC2_STATIC_KEYS_FILE", "unused"},
                    {"EC2_ZONES", "us-east-1a=use1-az1,us-east-1b=use1-az2"}}));
        opt = std::get<ec2::ec2_node_options>(parsed);
        stack = std::make_unique<ec2::ec2_region_stack>(
            opt,
            std::vector<az::static_key>{{"AKIDADMIN", std::string(k_secret), std::string(k_account),
                                         "admin", az::static_role::admin}},
            ec2::instance_type_catalog::defaults(), "ec2.test.kythira", [] { return k_now; });
        kythira::https::server_config hc;
        hc.bind_address = opt._listen_host;
        hc.port = 0;
        hc.insecure_plaintext = true;
        server = std::make_unique<kythira::https::server>(
            hc,
            [this](const kythira::https::request& req, const kythira::https::request_context& ctx) {
                return (*stack)(req, ctx);
            },
            [](bool, std::string_view) {});
        server->start();
    }
    node(const node&) = delete;
    node(node&&) = delete;
    auto operator=(const node&) -> node& = delete;
    auto operator=(node&&) -> node& = delete;
    ~node() { server->stop(); }

    /// POSTs `body`, signed as `akid` unless it is empty, as an SDK does.
    auto call(const std::string& body, std::string_view akid = "AKIDADMIN")
        -> std::pair<unsigned, std::string> {
        const std::string host = "127.0.0.1:" + std::to_string(server->port());
        std::vector<std::pair<std::string, std::string>> headers{
            {"Host", host},
            {"Content-Type", "application/x-www-form-urlencoded; charset=utf-8"},
            {"X-Amz-Date", std::string(k_date)}};
        if (!akid.empty()) {
            sv4::service_rules rules;
            rules.service = "ec2";
            rules.protocol = sv4::error_protocol::query;
            const sv4::credential_scope scope{"20261127", "us-east-1", "ec2"};
            headers.emplace_back("Authorization",
                                 "AWS4-HMAC-SHA256 Credential=" + std::string(akid) + "/" +
                                     scope.text() +
                                     ", SignedHeaders=content-type;host;x-amz-date, Signature=" +
                                     std::string(64, '0'));
            const auto parsed =
                sv4::parse(sv4::request{"POST", "/", "", headers, body}, rules, k_now);
            BOOST_REQUIRE_MESSAGE(parsed.has_value(), parsed.error().message);
            const auto sig =
                sv4::compute_signature(*parsed, sv4::derive_signing_key(k_secret, scope));
            headers.back().second.replace(headers.back().second.size() - 64, 64, sig);
        }

        boost::asio::io_context io;
        boost::asio::ip::tcp::socket socket(io);
        socket.connect({boost::asio::ip::make_address("127.0.0.1"), server->port()});
        http::request<http::string_body> req{http::verb::post, "/", 11};
        for (const auto& [k, v] : headers) {
            req.set(k, v);
        }
        req.body() = body;
        req.prepare_payload();
        http::write(socket, req);
        boost::beast::flat_buffer buf;
        http::response<http::string_body> res;
        http::read(socket, buf, res);
        boost::system::error_code ignored;
        static_cast<void>(socket.shutdown(boost::asio::ip::tcp::socket::shutdown_both, ignored));
        return {res.result_int(), res.body()};
    }
};

auto contains(const std::string& s, std::string_view part) -> bool {
    return s.find(part) != std::string::npos;
}

}  // namespace

BOOST_AUTO_TEST_SUITE(options)

BOOST_AUTO_TEST_CASE(defaults_and_overrides) {
    auto r = ec2::ec2_node_options_from_env(env_of(
        {{"EC2_TLS_CERT", "c.pem"}, {"EC2_TLS_KEY", "k.pem"}, {"EC2_STATIC_KEYS_FILE", "k"}}));
    const auto& o = std::get<ec2::ec2_node_options>(r);
    BOOST_TEST(o._listen_host == "0.0.0.0");
    BOOST_TEST(o._listen_port == 9443U);
    BOOST_TEST(!o._allow_plaintext);
    BOOST_TEST(o._region == "us-east-1");
    BOOST_TEST(o._partition == "aws");
    BOOST_TEST(o._endpoint.empty());
    BOOST_REQUIRE(o._zones.size() == 1U);
    BOOST_TEST(o._zones[0]._name == "us-east-1a");
    BOOST_TEST(o._zones[0]._id == "us-east-1-az1");
    BOOST_TEST(o._max_body_bytes == 1024U * 1024U);

    r = ec2::ec2_node_options_from_env(
        env_of({{"EC2_LISTEN", "[::1]:8443"},
                {"EC2_ALLOW_PLAINTEXT", "on"},
                {"EC2_STATIC_KEYS_FILE", "k"},
                {"EC2_REGION", "eu-west-2"},
                {"EC2_PARTITION", "aws"},
                {"EC2_ENDPOINT", "ec2.example:8443"},
                {"EC2_ZONES", "eu-west-2a=euw2-az1,eu-west-2b=euw2-az2"},
                {"EC2_INSTANCE_TYPES_FILE", "types.txt"},
                {"EC2_MAX_BODY_BYTES", "65536"}}));
    const auto& p = std::get<ec2::ec2_node_options>(r);
    BOOST_TEST(p._listen_host == "::1");
    BOOST_TEST(p._listen_port == 8443U);
    BOOST_TEST(p._allow_plaintext);
    BOOST_TEST(p._region == "eu-west-2");
    BOOST_TEST(p._endpoint == "ec2.example:8443");
    BOOST_TEST(p._zones.size() == 2U);
    BOOST_TEST(p._zones[1]._id == "euw2-az2");
    BOOST_TEST(p._instance_types_file == "types.txt");
    BOOST_TEST(p._max_body_bytes == 65536U);
}

BOOST_AUTO_TEST_CASE(refusals) {
    const std::map<std::string, std::string> base{{"EC2_ALLOW_PLAINTEXT", "on"},
                                                  {"EC2_STATIC_KEYS_FILE", "k"}};
    const auto with = [&](std::string k, std::string v) {
        auto m = base;
        m[std::move(k)] = std::move(v);
        return refusal(m);
    };
    BOOST_TEST(refusal(base).empty());
    BOOST_TEST(!refusal({{"EC2_STATIC_KEYS_FILE", "k"}}).empty());  // no TLS, no plaintext
    BOOST_TEST(!refusal({{"EC2_ALLOW_PLAINTEXT", "on"}}).empty());  // no keys
    BOOST_TEST(!with("EC2_LISTEN", "9443").empty());
    BOOST_TEST(!with("EC2_LISTEN", "host:70000").empty());
    BOOST_TEST(!with("EC2_ALLOW_PLAINTEXT", "maybe").empty());
    BOOST_TEST(!with("EC2_REGION", "US-EAST-1").empty());
    BOOST_TEST(!with("EC2_PARTITION", "").empty());
    BOOST_TEST(!with("EC2_ENDPOINT", "https://ec2.example").empty());
    BOOST_TEST(!with("EC2_ZONES", "").empty());
    BOOST_TEST(!with("EC2_ZONES", "a=1,a=2").empty());
    BOOST_TEST(!with("EC2_ZONES", "a=1,b=1").empty());
    BOOST_TEST(!with("EC2_ZONES", "a").empty());
    BOOST_TEST(!with("EC2_MAX_BODY_BYTES", "10").empty());
    BOOST_TEST(!with("EC2_MAX_BODY_BYTES", "lots").empty());
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(served)

BOOST_AUTO_TEST_CASE(the_region_describes_answer_over_http) {
    node n;
    const auto [s1, regions] = n.call("Action=DescribeRegions&Version=2016-11-15");
    BOOST_TEST(s1 == 200U);
    BOOST_TEST(contains(regions, "<DescribeRegionsResponse"));
    BOOST_TEST(contains(regions, "<regionName>us-east-1</regionName>"));
    BOOST_TEST(contains(regions, "<regionEndpoint>ec2.test.kythira</regionEndpoint>"));

    const auto [s2, zones] = n.call("Action=DescribeAvailabilityZones&Version=2016-11-15");
    BOOST_TEST(s2 == 200U);
    BOOST_TEST(contains(zones, "<zoneName>us-east-1a</zoneName>"));
    BOOST_TEST(contains(zones, "<zoneId>use1-az2</zoneId>"));

    const auto [s3, types] =
        n.call("Action=DescribeInstanceTypes&Version=2016-11-15&InstanceType.1=k1.large");
    BOOST_TEST(s3 == 200U);
    BOOST_TEST(contains(types, "<instanceType>k1.large</instanceType>"));
    BOOST_TEST(!contains(types, "<instanceType>k1.small</instanceType>"));
}

BOOST_AUTO_TEST_CASE(the_front_end_guards_them) {
    node n;
    const auto [s1, dry] = n.call("Action=DescribeRegions&Version=2016-11-15&DryRun=true");
    BOOST_TEST(s1 == 412U);
    BOOST_TEST(contains(dry, "<Code>DryRunOperation</Code>"));

    const auto [s2, unsigned_call] = n.call("Action=DescribeRegions&Version=2016-11-15", "");
    BOOST_TEST(s2 >= 400U);
    BOOST_TEST(!contains(unsigned_call, "<regionInfo>"));

    const auto [s3, stranger] = n.call("Action=DescribeRegions&Version=2016-11-15", "AKIDNOBODY");
    BOOST_TEST(s3 == 401U);
    BOOST_TEST(contains(stranger, "<Code>AuthFailure</Code>"));

    const auto [s4, run] = n.call("Action=RunInstances&Version=2016-11-15");
    BOOST_TEST(s4 == 400U);
    BOOST_TEST(contains(run, "<Code>UnsupportedOperation</Code>"));

    const auto [s5, bad_region] =
        n.call("Action=DescribeRegions&Version=2016-11-15&RegionName.1=mars-north-1");
    BOOST_TEST(s5 == 400U);
    BOOST_TEST(contains(bad_region, "<Code>InvalidParameterValue</Code>"));
}

BOOST_AUTO_TEST_SUITE_END()
