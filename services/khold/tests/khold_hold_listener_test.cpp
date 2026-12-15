// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// khold_node's hold wire version 2 listener (.kiro/specs/khold-block-service/
// task 13; Requirements 16.1 and 16.2): TLS 1.3 with a required client
// certificate whose URI SAN names the peer's server, frames handed to the
// session sink whole and its answers written back in order; a
// certificate naming no server, a header that does not decode and a frame
// the sink refuses each close the connection. Also the identity parser.

#define BOOST_TEST_MODULE khold_hold_listener_test
#include <boost/test/unit_test.hpp>

#include <kythira/khold/node/dev_pki.hpp>
#include <kythira/khold/node/hold_listener.hpp>
#include <kythira/khold/node/tls_identity.hpp>

#include <boost/asio.hpp>
#include <boost/asio/ssl.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

namespace {

namespace kn = kythira::khold::node;
namespace proto = ak::proto;
namespace net = boost::asio;
namespace ssl = boost::asio::ssl;
using tcp = net::ip::tcp;
using namespace std::chrono_literals;

// Echoes every frame; refuses frames whose request id is 666.
class Echo final : public kn::SessionSink {
public:
    std::mutex mu;
    std::map<std::uint64_t, std::uint64_t> peers;  // conn -> peer server
    std::map<std::uint64_t, Send> sends;
    std::size_t frames{0};
    std::size_t closed{0};
    std::vector<std::vector<std::byte>> v1;  // version 1 frames, kept, not echoed

    auto open(std::uint64_t conn, std::uint64_t peer, Send send) -> void override {
        const std::lock_guard lock{mu};
        peers[conn] = peer;
        sends[conn] = std::move(send);
    }
    auto frame(std::uint64_t conn, std::vector<std::byte> f, std::function<void()> fail)
        -> void override {
        Send s;
        {
            const std::lock_guard lock{mu};
            ++frames;
            if (f.size() > 4 && f[4] == std::byte{proto::hold_version}) {
                v1.push_back(std::move(f));
                return;
            }
            s = sends[conn];
        }
        const auto h = proto::decode_hold_v2_header(f);
        if (h && h->request_id == 666) {
            fail();
            return;
        }
        s(std::move(f));
    }
    auto close(std::uint64_t conn) -> void override {
        const std::lock_guard lock{mu};
        ++closed;
        sends.erase(conn);
    }
};

struct Pki {
    std::filesystem::path dir;
    Pki() {
        dir = std::filesystem::temp_directory_path() /
              ("khold-listener-" + std::to_string(::getpid()) + "-" +
               std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        kn::dev_pki::make_ca(dir);
        kn::dev_pki::issue(dir, "node", 1);
        kn::dev_pki::issue(dir, "client", 7);
        kn::dev_pki::issue(dir, "anon", 0);
    }
    ~Pki() {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
    [[nodiscard]] auto options(bool plaintext = false) const -> kn::HoldListenerOptions {
        kn::HoldListenerOptions o;
        o.bind = "127.0.0.1";
        o.cert_path = (dir / "node.pem").string();
        o.key_path = (dir / "node.key").string();
        o.ca_path = (dir / "ca.pem").string();
        o.plaintext = plaintext;
        return o;
    }
};

auto ping(std::uint64_t request_id) -> std::vector<std::byte> {
    proto::HoldV2Header h{};
    h.opcode = proto::HoldV2Opcode::ping;
    h.request_id = request_id;
    h.volume_id = 0x200;
    h.epoch = 1;
    h.group_id = 5;
    auto f = proto::encode_hold_v2_frame({.header = h, .payload = {}});
    BOOST_REQUIRE(f.has_value());
    return *f;
}

// A blocking TLS client presenting `who`.
class Client {
public:
    Client(const Pki& pki, const std::string& who, std::uint16_t port)
        : _ctx{ssl::context::tls_client} {
        // The stream takes the context's certificate when it is made.
        _ctx.load_verify_file((pki.dir / "ca.pem").string());
        _ctx.use_certificate_chain_file((pki.dir / (who + ".pem")).string());
        _ctx.use_private_key_file((pki.dir / (who + ".key")).string(), ssl::context::pem);
        _ctx.set_verify_mode(ssl::verify_peer);
        _s.emplace(_ioc, _ctx);
        _s->next_layer().connect({net::ip::make_address("127.0.0.1"), port});
        _s->handshake(ssl::stream_base::client);
    }
    auto write(const std::vector<std::byte>& b) -> bool {
        boost::system::error_code ec;
        net::write(*_s, net::buffer(b), ec);
        return !ec;
    }
    // The next frame, or nullopt once the server closed the connection.
    auto read() -> std::optional<std::vector<std::byte>> {
        std::vector<std::byte> out(proto::hold_v2_header_size);
        boost::system::error_code ec;
        net::read(*_s, net::buffer(out), ec);
        if (ec) {
            return std::nullopt;
        }
        const auto h = proto::decode_hold_v2_header(out);
        BOOST_REQUIRE(h.has_value());
        out.resize(out.size() + h->payload_len);
        if (h->payload_len != 0) {
            net::read(*_s, net::buffer(out.data() + proto::hold_v2_header_size, h->payload_len),
                      ec);
            if (ec) {
                return std::nullopt;
            }
        }
        return out;
    }

private:
    net::io_context _ioc;
    ssl::context _ctx;
    std::optional<ssl::stream<tcp::socket>> _s;
};

template<typename Pred> auto eventually(Pred p) -> bool {
    for (int i = 0; i < 300; ++i) {
        if (p()) {
            return true;
        }
        std::this_thread::sleep_for(10ms);
    }
    return false;
}

}  // namespace

BOOST_AUTO_TEST_CASE(server_ids_come_from_uri_sans) {
    BOOST_TEST(kn::server_from_uris({"urn:antikythera:server:42"}).value_or(0) == 42U);
    BOOST_TEST(kn::server_from_uris({"spiffe://x", "urn:antikythera:server:42"}).value_or(0) ==
               42U);
    BOOST_TEST(!kn::server_from_uris({}).has_value());
    BOOST_TEST(!kn::server_from_uris({"urn:antikythera:server:"}).has_value());
    BOOST_TEST(!kn::server_from_uris({"urn:antikythera:server:1", "urn:antikythera:server:2"})
                    .has_value());
}

BOOST_AUTO_TEST_CASE(frames_reach_the_sink_and_answers_come_back_in_order) {
    const Pki pki;
    auto sink = std::make_shared<Echo>();
    kn::HoldListener l{pki.options(), sink};
    l.start();
    Client c{pki, "client", l.port()};
    for (std::uint64_t id = 1; id <= 20; ++id) {
        BOOST_REQUIRE(c.write(ping(id)));
    }
    for (std::uint64_t id = 1; id <= 20; ++id) {
        const auto f = c.read();
        BOOST_REQUIRE(f.has_value());
        BOOST_TEST(proto::decode_hold_v2_header(*f)->request_id == id);
    }
    const std::lock_guard lock{sink->mu};
    BOOST_REQUIRE(sink->peers.size() == 1U);
    BOOST_TEST(sink->peers.begin()->second == 7U);
    BOOST_TEST(sink->frames == 20U);
}

// Gateways translate version 1 (task 14): the listener frames both
// versions on one connection by the header's version byte.
BOOST_AUTO_TEST_CASE(version_1_frames_are_framed_by_their_own_header) {
    const Pki pki;
    auto sink = std::make_shared<Echo>();
    kn::HoldListener l{pki.options(), sink};
    l.start();
    Client c{pki, "client", l.port()};
    proto::HoldFrame hello;
    hello.header.opcode = proto::HoldOpcode::hello;
    hello.header.request_id = 1;
    hello.header.volume_id = 0x200;
    hello.header.epoch = 1;
    hello.header.attachment_id = 9;
    hello.header.generation = 1;
    hello.payload = proto::HoldHello{proto::HoldPeerRole::initiator, 0};
    const auto v1_hello = *proto::encode_hold_frame(hello);  // shorter than a v2 header
    proto::HoldFrame flush;
    flush.header = hello.header;
    flush.header.opcode = proto::HoldOpcode::flush;
    flush.header.request_id = 2;
    BOOST_REQUIRE(c.write(v1_hello));
    BOOST_REQUIRE(c.write(*proto::encode_hold_frame(flush)));
    BOOST_REQUIRE(c.write(ping(3)));
    const auto echoed = c.read();
    BOOST_REQUIRE(echoed.has_value());
    BOOST_TEST(proto::decode_hold_v2_header(*echoed)->request_id == 3U);
    const std::lock_guard lock{sink->mu};
    BOOST_REQUIRE(sink->v1.size() == 2U);
    BOOST_TEST((sink->v1[0] == v1_hello));
    BOOST_TEST(sink->v1[1].size() == proto::hold_header_size);
    BOOST_TEST(proto::decode_hold_frame(sink->v1[1])->header.request_id == 2U);
}

BOOST_AUTO_TEST_CASE(a_certificate_naming_no_server_is_refused) {
    const Pki pki;
    auto sink = std::make_shared<Echo>();
    kn::HoldListener l{pki.options(), sink};
    l.start();
    Client c{pki, "anon", l.port()};
    (void)c.write(ping(1));
    BOOST_TEST(!c.read().has_value());
    BOOST_TEST(eventually([&] { return l.stats().no_identity.load() == 1; }));
    const std::lock_guard lock{sink->mu};
    BOOST_TEST(sink->peers.empty());
}

BOOST_AUTO_TEST_CASE(bad_headers_and_refused_frames_close_the_connection) {
    const Pki pki;
    auto sink = std::make_shared<Echo>();
    kn::HoldListener l{pki.options(), sink};
    l.start();
    {
        Client c{pki, "client", l.port()};
        auto junk = ping(1);
        junk[10] ^= std::byte{0xFF};  // the header CRC no longer matches
        BOOST_REQUIRE(c.write(junk));
        BOOST_TEST(!c.read().has_value());
        BOOST_TEST(eventually([&] { return l.stats().bad_frames.load() == 1; }));
    }
    {
        Client c{pki, "client", l.port()};
        BOOST_REQUIRE(c.write(ping(666)));
        BOOST_TEST(!c.read().has_value());
        BOOST_TEST(eventually([&] { return l.stats().bad_frames.load() == 2; }));
    }
    BOOST_TEST(eventually([&] {
        const std::lock_guard lock{sink->mu};
        return sink->closed == 2;
    }));
}

BOOST_AUTO_TEST_CASE(plaintext_sessions_name_no_server) {
    const Pki pki;
    auto sink = std::make_shared<Echo>();
    kn::HoldListener l{pki.options(true), sink};
    l.start();
    net::io_context ioc;
    tcp::socket s{ioc};
    s.connect({net::ip::make_address("127.0.0.1"), l.port()});
    const auto f = ping(3);
    net::write(s, net::buffer(f));
    std::vector<std::byte> back(f.size());
    net::read(s, net::buffer(back));
    BOOST_TEST((back == f));
    const std::lock_guard lock{sink->mu};
    BOOST_TEST(sink->peers.begin()->second == 0U);
}
