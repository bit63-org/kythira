// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Task 10d: the Redfish driver's HTTPS to a BMC (cmd/metal_node/
// bmc_https.hpp, .kiro/specs/metal-host-lifecycle/ Requirements 5.1 and
// 16.5). Against a local HTTPS server with a certificate no CA the boot
// node trusts: the pinned certificate is spoken to, with HTTP Basic and
// the JSON body; any other certificate gets no request at all, the login
// least of all, and the driver's step fails saying the certificate is not
// the pinned one; a BMC that is not there fails within the deadline. Also
// the registered addresses a Redfish host may have.

#define BOOST_TEST_MODULE metal_bmc_https_test

#include <boost/test/unit_test.hpp>

#include "bmc_https.hpp"

#include <raft/beast_https_server.hpp>

#include "metal_test_pki.hpp"
#include "test_ports.hpp"

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace m = kythira::metal;
namespace http = boost::beast::http;

namespace {

/// SHA-256 of the DER of the PEM certificate at `path`.
auto pin_of(const std::string& path) -> m::bytes {
    std::unique_ptr<FILE, decltype(&std::fclose)> f(std::fopen(path.c_str(), "rb"), &std::fclose);
    BOOST_TEST_REQUIRE(static_cast<bool>(f));
    std::unique_ptr<X509, decltype(&X509_free)> cert(
        PEM_read_X509(f.get(), nullptr, nullptr, nullptr), &X509_free);
    BOOST_TEST_REQUIRE(static_cast<bool>(cert));
    unsigned char* der = nullptr;
    const int n = i2d_X509(cert.get(), &der);
    m::bytes out(32);
    unsigned int len = 0;
    EVP_Digest(der, static_cast<std::size_t>(n), out.data(), &len, EVP_sha256(), nullptr);
    OPENSSL_free(der);
    return out;
}

struct seen_request {
    std::string method;
    std::string target;
    std::string authorization;
    std::string host;
    std::string content_type;
    std::string body;
};

/// A BMC: HTTPS with a certificate of its own, one system powered on,
/// a reset target that takes anything.
struct fake_bmc {
    m::test::test_pki pki;
    m::test::test_pki::files leaf = pki.issue("bmc", "IP:127.0.0.1");
    std::mutex mu;
    std::vector<seen_request> seen;
    std::unique_ptr<kythira::https::server> server;

    fake_bmc() {
        kythira::https::server_config c;
        c.bind_address = "127.0.0.1";
        c.tls_cert_path = leaf.cert;
        c.tls_key_path = leaf.key;
        server = std::make_unique<kythira::https::server>(
            c,
            [this](const kythira::https::request& req, const kythira::https::request_context&) {
                {
                    std::scoped_lock lock(mu);
                    seen.push_back({std::string(req.method_string()), std::string(req.target()),
                                    std::string(req[http::field::authorization]),
                                    std::string(req[http::field::host]),
                                    std::string(req[http::field::content_type]), req.body()});
                }
                kythira::https::response res{http::status::ok, req.version()};
                res.set(http::field::content_type, "application/json");
                if (req.target() == "/redfish/v1/Systems") {
                    res.body() = R"({"Members":[{"@odata.id":"/redfish/v1/Systems/1"}]})";
                } else if (req.target() == "/redfish/v1/Systems/1") {
                    res.body() = R"({"PowerState":"On","Actions":{"#ComputerSystem.Reset":)"
                                 R"({"target":"/redfish/v1/Systems/1/Actions/)"
                                 R"(ComputerSystem.Reset"}}})";
                } else {
                    res.result(http::status::no_content);
                }
                res.prepare_payload();
                return res;
            },
            [](bool, std::string_view) {});
        server->start();
    }

    [[nodiscard]] auto endpoint() const -> m::bmc_endpoint {
        return {.host = "127.0.0.1", .port = std::to_string(server->port())};
    }
    auto requests() -> std::vector<seen_request> {
        std::scoped_lock lock(mu);
        return seen;
    }
};

const m::bmc_login login{.username = "root", .password = "calvin"};

}  // namespace

BOOST_AUTO_TEST_CASE(the_pinned_certificate_is_spoken_to_with_basic_auth) {
    fake_bmc bmc;
    auto t =
        m::pinned_bmc_transport(bmc.endpoint(), pin_of(bmc.leaf.cert), std::chrono::seconds(10));

    const auto got = t("GET", "/redfish/v1/Systems/1", "", login);
    BOOST_TEST_REQUIRE(got.has_value());
    BOOST_TEST(got->first == 200U);
    BOOST_TEST(got->second.find(R"("PowerState":"On")") != std::string::npos);

    const auto posted = t("POST", "/redfish/v1/Systems/1/Actions/ComputerSystem.Reset",
                          R"({"ResetType":"On"})", login);
    BOOST_TEST_REQUIRE(posted.has_value());
    BOOST_TEST(posted->first == 204U);

    const auto seen = bmc.requests();
    BOOST_TEST_REQUIRE(seen.size() == 2U);
    BOOST_TEST(seen[0].method == "GET");
    BOOST_TEST(seen[0].authorization == "Basic cm9vdDpjYWx2aW4=");  // root:calvin
    BOOST_TEST(seen[0].host == "127.0.0.1:" + bmc.endpoint().port);
    BOOST_TEST(seen[0].body.empty());
    BOOST_TEST(seen[1].method == "POST");
    BOOST_TEST(seen[1].content_type == "application/json");
    BOOST_TEST(seen[1].body == R"({"ResetType":"On"})");
}

BOOST_AUTO_TEST_CASE(another_certificate_gets_no_request_and_the_step_says_why) {
    fake_bmc bmc;
    auto wrong = pin_of(bmc.leaf.cert);
    wrong[0] ^= 0x01U;
    auto t = m::pinned_bmc_transport(bmc.endpoint(), wrong, std::chrono::seconds(10));

    const auto got = t("GET", "/redfish/v1/Systems", "", login);
    BOOST_TEST_REQUIRE(got.has_value());
    BOOST_TEST(got->first == 0U);
    BOOST_TEST(got->second == "the BMC's certificate is not the one pinned for this host");
    BOOST_TEST(bmc.requests().empty());

    // Through the driver: the step's error names the pin.
    m::redfish_driver d(std::move(t), login);
    const auto state = d.read_state();
    BOOST_TEST_REQUIRE(!state.ok());
    BOOST_TEST(state.error().find("not the one pinned") != std::string::npos, state.error());
    BOOST_TEST(bmc.requests().empty());
}

BOOST_AUTO_TEST_CASE(the_redfish_driver_runs_over_the_pinned_transport) {
    fake_bmc bmc;
    m::redfish_driver d(
        m::pinned_bmc_transport(bmc.endpoint(), pin_of(bmc.leaf.cert), std::chrono::seconds(10)),
        login);
    const auto state = d.read_state();
    BOOST_TEST_REQUIRE(state.ok(), state.error());
    BOOST_TEST((state.value() == m::power_state::on));
    const auto cycled = d.power_cycle();
    BOOST_TEST(!cycled.has_value(), cycled.value_or(""));
    const auto seen = bmc.requests();
    BOOST_TEST_REQUIRE(!seen.empty());
    BOOST_TEST(seen.back().method == "POST");
    BOOST_TEST(seen.back().target == "/redfish/v1/Systems/1/Actions/ComputerSystem.Reset");
}

BOOST_AUTO_TEST_CASE(a_bmc_that_is_not_there_fails_within_the_deadline) {
    const auto port = kythira::testing::free_port();
    auto t = m::pinned_bmc_transport({.host = "127.0.0.1", .port = std::to_string(port)},
                                     m::bytes(32, 0), std::chrono::milliseconds(1500));
    const auto start = std::chrono::steady_clock::now();
    BOOST_TEST(!t("GET", "/redfish/v1/Systems", "", login).has_value());
    BOOST_TEST((std::chrono::steady_clock::now() - start < std::chrono::seconds(5)));

    // A pin that is not a SHA-256 is never dialled.
    auto short_pin = m::pinned_bmc_transport({.host = "127.0.0.1", .port = "443"}, m::bytes(4));
    BOOST_TEST(!short_pin("GET", "/redfish/v1/Systems", "", login).has_value());
}

BOOST_AUTO_TEST_CASE(a_redfish_address_is_https_and_a_host) {
    const auto ok = [](std::string_view url, std::string host, std::string port) {
        const auto ep = m::parse_bmc_url(url);
        BOOST_TEST_REQUIRE(ep.ok(), url << ": " << ep.error());
        BOOST_TEST(ep.value().host == host);
        BOOST_TEST(ep.value().port == port);
    };
    ok("https://10.0.0.7", "10.0.0.7", "443");
    ok("https://10.0.0.7/", "10.0.0.7", "443");
    ok("https://bmc-7.mgmt:8443", "bmc-7.mgmt", "8443");
    ok("https://[fd00::7]", "fd00::7", "443");
    ok("https://[fd00::7]:443/", "fd00::7", "443");
    for (const auto* bad :
         {"http://10.0.0.7", "https://", "https:///", "https://10.0.0.7/redfish/v1",
          "https://root:calvin@10.0.0.7", "https://10.0.0.7:0", "https://10.0.0.7:65536",
          "https://10.0.0.7:", "https://10.0.0.7:44a", "https://[fd00::7", "https://[fd00::7]x",
          "https://10.0.0.7?x=1", "10.0.0.7"}) {
        BOOST_TEST(!m::parse_bmc_url(bad).ok(), bad);
    }
}
