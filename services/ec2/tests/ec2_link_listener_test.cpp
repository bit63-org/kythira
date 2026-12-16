// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The fleet's TLS 1.3 link listener (`.kiro/specs/ec2-compatible-api/`
// task 5; Requirements 5.1 and 5.2): a helm connects with a certificate the
// helm-link CA issued, naming `urn:antikythera:server:<id>`; the listener
// takes the server from the certificate, runs a link session per
// connection and acknowledges only committed reports. A certificate that
// names no server, or a hello naming another server than the certificate,
// closes the connection.

#define BOOST_TEST_MODULE ec2_link_listener_test
#include <boost/test/unit_test.hpp>

#include <kythira/ec2/ec2_fleet.hpp>
#include <kythira/ec2/ec2_link_listener.hpp>
#include <kythira/ec2/ec2_server_group.hpp>

#include <raft/certificate_authority.hpp>

#include "proto/link.hpp"
#include "proto/report.hpp"
#include "proto/server_identity.hpp"

#include <boost/asio.hpp>
#include <boost/asio/ssl.hpp>

#include <array>
#include <chrono>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

namespace ec2 = kythira::ec2;
namespace p = ak::proto;
namespace ssl = boost::asio::ssl;
using tcp = boost::asio::ip::tcp;

namespace {

constexpr std::uint64_t s7 = 7;
constexpr std::uint64_t boot = 0x5151;

/// A server group on one in-process state machine; the listener calls it
/// from its I/O thread, the test reads it from the main thread.
struct locked_group {
    std::mutex mu;
    ec2::server_group_state_machine sm;
    std::uint64_t index = 0;

    auto propose(std::vector<std::byte> cmd) -> std::optional<std::vector<std::byte>> {
        const std::lock_guard lock{mu};
        return sm.apply(cmd, ++index);
    }
    auto read(std::uint64_t s) -> std::optional<ec2::server_record> {
        const std::lock_guard lock{mu};
        const auto* r = sm.server(s);
        if (r == nullptr) {
            return std::nullopt;
        }
        return *r;
    }
};

auto framed(p::RecordType type, std::span<const std::byte> payload) -> std::vector<std::byte> {
    auto r = p::encode_record(type, payload);
    BOOST_REQUIRE(r.has_value());
    return *r;
}

auto hello_then_inventory(std::uint64_t hello_server) -> std::vector<std::byte> {
    auto out = framed(p::RecordType::hello,
                      *p::encode_hello({.server_id = hello_server, .boot_id = boot}));
    p::Inventory inv;
    inv.boot_id = boot;
    inv.cores_total = 8;
    inv.cores_free = 8;
    const auto rep = p::encode_report({.server_id = hello_server, .report_seq = 1, .body = inv});
    BOOST_REQUIRE(rep.has_value());
    const auto rec = framed(p::RecordType::report, *rep);
    out.insert(out.end(), rec.begin(), rec.end());
    return out;
}

struct fixture {
    raft::testing::certificate_authority link_ca;
    locked_group group;
    std::unique_ptr<ec2::server_group_backend> backend;
    std::unique_ptr<ec2::link_listener> listener;

    fixture() {
        BOOST_REQUIRE(
            ec2::decode_server_result(
                *group.propose(ec2::encode_command(ec2::register_server_command{._server_id = s7})))
                ._status == ec2::server_group_status::ok);
        backend = std::make_unique<ec2::server_group_backend>(
            [this](std::uint64_t, std::vector<std::byte> c) { return group.propose(std::move(c)); },
            [this](std::uint64_t s) { return group.read(s); });
        raft::testing::leaf_certificate_options o;
        o.subject.common_name = "fleet";
        o.ip_addresses = {"127.0.0.1"};
        const auto fleet = link_ca.issue(o);
        ec2::link_listener_config cfg;
        cfg._bind = "127.0.0.1";
        cfg._cert_pem = fleet.chain_pem;
        cfg._key_pem = fleet.private_key_pem;
        cfg._client_ca_pem = link_ca.root_certificate_pem();
        cfg._poll_interval = std::chrono::milliseconds(20);
        listener =
            std::make_unique<ec2::link_listener>(cfg, *backend, [] { return std::int64_t{1}; });
        listener->start();
    }
    ~fixture() { listener->stop(); }
    fixture(const fixture&) = delete;
    auto operator=(const fixture&) -> fixture& = delete;
    fixture(fixture&&) = delete;
    auto operator=(fixture&&) -> fixture& = delete;

    /// A helm-side certificate naming `uris` (and `dns`).
    auto helm_cert(std::vector<std::string> uris, std::vector<std::string> dns = {})
        -> raft::testing::pem_material {
        raft::testing::leaf_certificate_options o;
        o.subject.common_name = "helm";
        o.uri_names = std::move(uris);
        o.dns_names = std::move(dns);
        o.server_auth = false;
        o.client_auth = true;
        return link_ca.issue(o);
    }

    template<typename Pred> static auto wait_for(Pred pred) -> bool {
        const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(20);
        while (std::chrono::steady_clock::now() < until) {
            if (pred()) {
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        return pred();
    }
};

/// A blocking TLS client standing in for helm.
struct helm_client {
    boost::asio::io_context io;
    ssl::context ctx{ssl::context::tls_client};
    std::unique_ptr<ssl::stream<tcp::socket>> stream;
    p::RecordDecoder decoder;

    helm_client(const raft::testing::pem_material& cert, const std::string& ca_pem,
                std::uint16_t port) {
        SSL_CTX_set_min_proto_version(ctx.native_handle(), TLS1_3_VERSION);
        ctx.use_certificate_chain(boost::asio::buffer(cert.chain_pem));
        ctx.use_private_key(boost::asio::buffer(cert.private_key_pem), ssl::context::pem);
        ctx.add_certificate_authority(boost::asio::buffer(ca_pem));
        ctx.set_verify_mode(ssl::verify_peer);
        stream = std::make_unique<ssl::stream<tcp::socket>>(io, ctx);
        stream->lowest_layer().connect({boost::asio::ip::make_address("127.0.0.1"), port});
        stream->handshake(ssl::stream_base::client);
    }

    auto send(const std::vector<std::byte>& bytes) -> void {
        boost::asio::write(*stream, boost::asio::buffer(bytes.data(), bytes.size()));
    }

    /// The next record, or nullopt once the server closed.
    auto next() -> std::optional<p::Record> {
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

}  // namespace

BOOST_FIXTURE_TEST_CASE(a_helm_reports_and_gets_a_committed_ack, fixture,
                        *boost::unit_test::timeout(120)) {
    helm_client helm{helm_cert({p::server_uri(s7)}), link_ca.root_certificate_pem(),
                     listener->port()};
    helm.send(hello_then_inventory(s7));
    const auto rec = helm.next();
    BOOST_REQUIRE(rec.has_value());
    BOOST_TEST((rec->type == p::RecordType::report_ack));
    const auto ack = p::decode_report_ack(rec->payload);
    BOOST_REQUIRE(ack.has_value());
    BOOST_TEST(ack->server_id == s7);
    BOOST_TEST(ack->report_seq == 1U);
    const auto r = group.read(s7);
    BOOST_TEST(r->_boot_id == boot);
    BOOST_TEST(r->_last_report_seq == 1U);
    BOOST_TEST(!r->_inventory.empty());
    BOOST_TEST(r->_connected);
    // Closing the connection reports the link down.
    helm.stream->lowest_layer().close();
    BOOST_TEST(wait_for([&] { return !group.read(s7)->_connected; }));
}

BOOST_FIXTURE_TEST_CASE(a_hello_for_another_server_closes, fixture,
                        *boost::unit_test::timeout(120)) {
    helm_client helm{helm_cert({p::server_uri(s7)}), link_ca.root_certificate_pem(),
                     listener->port()};
    helm.send(hello_then_inventory(8));
    BOOST_TEST(!helm.next().has_value());
    BOOST_TEST(wait_for([&] { return listener->connections() == 0U; }));
    BOOST_TEST(group.read(s7)->_last_report_seq == 0U);
}

BOOST_FIXTURE_TEST_CASE(a_certificate_without_a_server_is_refused, fixture,
                        *boost::unit_test::timeout(120)) {
    helm_client helm{helm_cert({}, {"helm.example"}), link_ca.root_certificate_pem(),
                     listener->port()};
    helm.send(hello_then_inventory(s7));
    BOOST_TEST(!helm.next().has_value());
    BOOST_TEST(wait_for([&] { return listener->connections() == 0U; }));
    BOOST_TEST(listener->last_close_reason() == "the client certificate names no single server");
    BOOST_TEST(group.read(s7)->_last_report_seq == 0U);
}
