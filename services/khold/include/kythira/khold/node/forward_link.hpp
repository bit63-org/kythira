// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// A gateway's internal hold v2 sessions to group members (.kiro/specs/
// khold-block-service/ task 14; Requirements 14.3 and 16.2): the
// transport behind ForwardGroup in the daemon.
//
// One TLS 1.3 connection per (member, volume, layout epoch), opened on
// first use with this node's certificate (the member admits it because
// the volume's layout names this server as a gateway) and HELLO with role
// `gateway`. The member's certificate must name the server the layout
// lists, so a redirect or a stale address cannot point the gateway at
// anyone else. Parts are pipelined on the connection and matched to their
// answers by request id. A connection that fails, or whose oldest part
// waits longer than `request_timeout`, fails every part on it (the
// ForwardGroup then tries the next member) and is dropped; the next part
// opens a new one. A newer layout epoch opens new connections; old ones
// close when idle.
//
// Threads: `threads` I/O threads; each connection runs on its own strand.
// Answers (ForwardDone) run on those threads.

#include <kythira/khold/forward_group.hpp>
#include <kythira/khold/node/tls_identity.hpp>

#include "proto/hold_wire_v2.hpp"

#include <boost/asio.hpp>
#include <boost/asio/ssl.hpp>

#include <openssl/ssl.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <tuple>
#include <utility>
#include <vector>

namespace kythira::khold::node {

struct ForwardLinkOptions {
    std::string cert_path;
    std::string key_path;
    std::string ca_path;
    bool plaintext{false};  // tests only
    unsigned threads{2};
    std::chrono::milliseconds connect_timeout{std::chrono::seconds{3}};
    std::chrono::milliseconds request_timeout{std::chrono::seconds{5}};
    // Connections of an older epoch, or with nothing to do, close after this.
    std::chrono::milliseconds idle_timeout{std::chrono::seconds{30}};
};

class ForwardLink : public std::enable_shared_from_this<ForwardLink> {
public:
    explicit ForwardLink(ForwardLinkOptions options) : _o{std::move(options)} {
        if (!_o.plaintext) {
            reload_tls();
        }
        for (unsigned i = 0; i < std::max(1U, _o.threads); ++i) {
            _threads.emplace_back([this] { _ioc.run(); });
        }
    }
    ForwardLink(const ForwardLink&) = delete;
    ForwardLink(ForwardLink&&) = delete;
    auto operator=(const ForwardLink&) -> ForwardLink& = delete;
    auto operator=(ForwardLink&&) -> ForwardLink& = delete;
    ~ForwardLink() { stop(); }

    auto stop() -> void {
        {
            const std::lock_guard lock{_mu};
            for (auto& [k, c] : _conns) {
                c->close("the link stopped");
            }
            _conns.clear();
        }
        _work.reset();
        _ioc.stop();
        for (auto& t : _threads) {
            if (t.joinable()) {
                t.join();
            }
        }
        _threads.clear();
    }

    // New connections use the certificate files as they are now (SIGHUP).
    auto reload_tls() -> void {
        namespace ssl = boost::asio::ssl;
        auto ctx = std::make_shared<ssl::context>(ssl::context::tls_client);
        SSL_CTX_set_min_proto_version(ctx->native_handle(), TLS1_3_VERSION);
        ctx->load_verify_file(_o.ca_path);
        ctx->use_certificate_chain_file(_o.cert_path);
        ctx->use_private_key_file(_o.key_path, ssl::context::pem);
        ctx->set_verify_mode(ssl::verify_peer);
        const std::lock_guard lock{_mu};
        _tls = std::move(ctx);
    }

    // The ForwardGroup transport. The link must outlive the groups using it.
    [[nodiscard]] auto forward() -> Forward {
        return [this](const proto::LayoutMember& to, const proto::VolumeLayout& l, const Part& part,
                      ForwardDone done) { send(to, l, part, std::move(done)); };
    }

    auto send(const proto::LayoutMember& to, const proto::VolumeLayout& l, const Part& part,
              ForwardDone done) -> void {
        proto::HoldV2Frame f;
        f.header = part.header;
        std::vector<std::byte> crcs;
        if (part.header.opcode == proto::HoldV2Opcode::write) {
            crcs.reserve(part.crcs.size() * proto::hold_block_crc_size);
            for (const auto c : part.crcs) {
                for (std::size_t b = 0; b < proto::hold_block_crc_size; ++b) {
                    crcs.push_back(std::byte{static_cast<std::uint8_t>(c >> (8U * b))});
                }
            }
            f.payload =
                proto::BlockData{.block_size = l.block_size, .crcs = crcs, .data = part.data};
        }
        auto bytes = proto::encode_hold_v2_frame(f);
        if (!bytes) {
            done(std::unexpected(std::string("the part does not encode")));
            return;
        }
        connection(to, l)->submit(std::move(*bytes), std::move(done));
    }

    [[nodiscard]] auto connections() const -> std::size_t {
        const std::lock_guard lock{_mu};
        return _conns.size();
    }

private:
    using Key = std::tuple<std::uint64_t, std::uint64_t, std::uint64_t>;  // server, volume, epoch
    using clock = std::chrono::steady_clock;

    class Connection : public std::enable_shared_from_this<Connection> {
    public:
        Connection(ForwardLink& link, Key key, boost::asio::ip::tcp::endpoint at,
                   std::shared_ptr<boost::asio::ssl::context> tls)
            : _link{&link},
              _key{key},
              _at{at},
              _strand{boost::asio::make_strand(link._ioc)},
              _timer{_strand},
              _tls{std::move(tls)} {
            if (_tls) {
                _ssl.emplace(_strand, *_tls);
            } else {
                _tcp.emplace(_strand);
            }
        }

        auto submit(std::vector<std::byte> frame, ForwardDone done) -> void {
            boost::asio::post(_strand, [self = shared_from_this(), frame = std::move(frame),
                                        done = std::move(done)]() mutable {
                self->enqueue(std::move(frame), std::move(done));
            });
        }

        auto close(std::string why) -> void {
            boost::asio::post(
                _strand, [self = shared_from_this(), why = std::move(why)] { self->fail(why); });
        }

    private:
        friend class ForwardLink;

        struct Waiting {
            ForwardDone done;
            clock::time_point sent;
        };

        auto socket() -> boost::asio::ip::tcp::socket& { return _ssl ? _ssl->next_layer() : *_tcp; }

        template<typename Buffers, typename Handler>
        auto write_some(const Buffers& b, Handler&& h) -> void {
            if (_ssl) {
                boost::asio::async_write(*_ssl, b, std::forward<Handler>(h));
            } else {
                boost::asio::async_write(*_tcp, b, std::forward<Handler>(h));
            }
        }
        template<typename Buffers, typename Handler>
        auto read_exactly(const Buffers& b, Handler&& h) -> void {
            if (_ssl) {
                boost::asio::async_read(*_ssl, b, std::forward<Handler>(h));
            } else {
                boost::asio::async_read(*_tcp, b, std::forward<Handler>(h));
            }
        }

        auto enqueue(std::vector<std::byte> frame, ForwardDone done) -> void {
            if (_failed) {
                done(std::unexpected(_why));
                return;
            }
            const auto id = ++_next_id;
            // The request id is the link's own; the gateway keeps the
            // initiator's.
            if (frame.size() >= proto::hold_v2_header_size) {
                auto h = proto::decode_hold_v2_header(
                    std::span<const std::byte>(frame).first(proto::hold_v2_header_size));
                if (h) {
                    h->request_id = id;
                    const auto head =
                        proto::encode_hold_v2_header(*h, frame.size() - proto::hold_v2_header_size);
                    if (head) {
                        std::ranges::copy(*head, frame.begin());
                    }
                }
            }
            _waiting[id] = Waiting{std::move(done), clock::now()};
            _last_used = clock::now();
            if (_state == State::ready) {
                write(std::move(frame));
            } else {
                _held.push_back(std::move(frame));
                if (_state == State::idle) {
                    start();
                }
            }
        }

        auto start() -> void {
            _state = State::connecting;
            arm_timer();
            socket().async_connect(_at, [self = shared_from_this()](boost::system::error_code ec) {
                if (ec) {
                    self->fail("connect: " + ec.message());
                    return;
                }
                socket_options(self->socket());
                if (!self->_ssl) {
                    self->hello();
                    return;
                }
                self->_ssl->async_handshake(
                    boost::asio::ssl::stream_base::client, [self](boost::system::error_code e) {
                        if (e) {
                            self->fail("handshake: " + e.message());
                            return;
                        }
                        X509* cert = SSL_get1_peer_certificate(self->_ssl->native_handle());
                        const auto server = cert != nullptr ? server_from_cert(cert) : std::nullopt;
                        X509_free(cert);
                        if (!server || *server != std::get<0>(self->_key)) {
                            self->fail("the member's certificate names another server");
                            return;
                        }
                        self->hello();
                    });
            });
        }

        static auto socket_options(boost::asio::ip::tcp::socket& s) -> void {
            boost::system::error_code ignored;
            s.set_option(boost::asio::ip::tcp::no_delay(true), ignored);
        }

        auto hello() -> void {
            _state = State::hello;
            proto::HoldV2Frame f;
            f.header.opcode = proto::HoldV2Opcode::hello;
            f.header.request_id = 0;
            f.header.volume_id = std::get<1>(_key);
            f.header.epoch = std::get<2>(_key);
            f.payload = proto::HoldV2Hello{proto::HoldV2Role::gateway};
            write(*proto::encode_hold_v2_frame(f));
            read_header();
        }

        auto write(std::vector<std::byte> frame) -> void {
            _out.push_back(std::move(frame));
            if (_out.size() == 1) {
                write_next();
            }
        }

        auto write_next() -> void {
            write_some(boost::asio::buffer(_out.front()),
                       [self = shared_from_this()](boost::system::error_code ec, std::size_t) {
                           if (ec) {
                               self->fail("write: " + ec.message());
                               return;
                           }
                           self->_out.pop_front();
                           if (!self->_out.empty()) {
                               self->write_next();
                           }
                       });
        }

        auto read_header() -> void {
            _in.resize(proto::hold_v2_header_size);
            read_exactly(boost::asio::buffer(_in),
                         [self = shared_from_this()](boost::system::error_code ec, std::size_t) {
                             if (ec) {
                                 self->fail("read: " + ec.message());
                                 return;
                             }
                             const auto h = proto::decode_hold_v2_header(self->_in);
                             if (!h || h->payload_len > proto::max_hold_v2_payload) {
                                 self->fail("the member sent a bad header");
                                 return;
                             }
                             self->_in.resize(proto::hold_v2_header_size + h->payload_len);
                             self->read_exactly(
                                 boost::asio::buffer(self->_in.data() + proto::hold_v2_header_size,
                                                     h->payload_len),
                                 [self](boost::system::error_code e, std::size_t) {
                                     if (e) {
                                         self->fail("read: " + e.message());
                                         return;
                                     }
                                     self->on_frame();
                                     if (!self->_failed) {
                                         self->read_header();
                                     }
                                 });
                         });
        }

        auto on_frame() -> void {
            auto f = proto::decode_hold_v2_frame(_in);
            if (!f) {
                fail("the member sent a bad frame");
                return;
            }
            if (_state == State::hello) {
                if (f->header.opcode != proto::HoldV2Opcode::hello_ok ||
                    f->header.status != proto::HoldV2Status::ok) {
                    fail("HELLO refused: status " +
                         std::to_string(static_cast<unsigned>(f->header.status)));
                    return;
                }
                _state = State::ready;
                auto held = std::move(_held);
                _held.clear();
                for (auto& frame : held) {
                    write(std::move(frame));
                }
                return;
            }
            const auto it = _waiting.find(f->header.request_id);
            if (it == _waiting.end()) {
                return;  // timed out and answered already
            }
            auto done = std::move(it->second.done);
            _waiting.erase(it);
            ForwardAnswer a;
            a.header = f->header;
            if (const auto* r = std::get_if<proto::HoldV2Redirect>(&f->payload)) {
                a.redirect = *r;
            }
            if (const auto* d = std::get_if<proto::BlockData>(&f->payload)) {
                a.data.assign(d->data.begin(), d->data.end());
                a.crcs.reserve(d->crcs.size() / proto::hold_block_crc_size);
                for (std::size_t i = 0; i + proto::hold_block_crc_size <= d->crcs.size();
                     i += proto::hold_block_crc_size) {
                    std::uint32_t c = 0;
                    for (std::size_t b = 0; b < proto::hold_block_crc_size; ++b) {
                        c |= std::to_integer<std::uint32_t>(d->crcs[i + b]) << (8U * b);
                    }
                    a.crcs.push_back(c);
                }
            }
            _last_used = clock::now();
            done(std::move(a));
        }

        // Connect timeout, then the oldest part's timeout and idleness.
        auto arm_timer() -> void {
            _timer.expires_after(std::chrono::milliseconds{250});
            _timer.async_wait([self = shared_from_this()](boost::system::error_code ec) {
                if (ec || self->_failed) {
                    return;
                }
                const auto now = clock::now();
                const auto& o = self->_link->_o;
                if (self->_state != State::ready && now - self->_created > o.connect_timeout) {
                    self->fail("no session within the connect timeout");
                    return;
                }
                for (const auto& [id, w] : self->_waiting) {
                    if (now - w.sent > o.request_timeout) {
                        self->fail("a part went unanswered");
                        return;
                    }
                }
                if (self->_waiting.empty() && now - self->_last_used > o.idle_timeout) {
                    self->fail("idle");
                    return;
                }
                self->arm_timer();
            });
        }

        auto fail(const std::string& why) -> void {
            if (_failed) {
                return;
            }
            _failed = true;
            _why = why;
            _timer.cancel();
            boost::system::error_code ignored;
            socket().close(ignored);
            auto waiting = std::move(_waiting);
            _waiting.clear();
            _held.clear();
            _link->forget(_key, this);
            for (auto& [id, w] : waiting) {
                w.done(std::unexpected("server " + std::to_string(std::get<0>(_key)) + ": " + why));
            }
        }

        enum class State : std::uint8_t {
            idle,
            connecting,
            hello,
            ready
        };

        ForwardLink* _link;
        Key _key;
        boost::asio::ip::tcp::endpoint _at;
        boost::asio::strand<boost::asio::io_context::executor_type> _strand;
        boost::asio::steady_timer _timer;
        std::shared_ptr<boost::asio::ssl::context> _tls;
        std::optional<boost::asio::ssl::stream<boost::asio::ip::tcp::socket>> _ssl;
        std::optional<boost::asio::ip::tcp::socket> _tcp;
        State _state{State::idle};
        bool _failed{false};
        std::string _why;
        std::uint64_t _next_id{0};
        std::map<std::uint64_t, Waiting> _waiting;
        std::deque<std::vector<std::byte>> _held;  // until the HELLO is answered
        std::deque<std::vector<std::byte>> _out;
        std::vector<std::byte> _in;
        clock::time_point _created{clock::now()};
        clock::time_point _last_used{clock::now()};
    };

    static auto address_of(const proto::StorageEndpoint& e) -> boost::asio::ip::address {
        boost::asio::ip::address_v6::bytes_type b{};
        for (std::size_t i = 0; i < b.size(); ++i) {
            b[i] = static_cast<unsigned char>(e[i]);
        }
        const boost::asio::ip::address_v6 a{b};
        if (a.is_v4_mapped()) {
            return boost::asio::ip::make_address_v4(boost::asio::ip::v4_mapped, a);
        }
        return a;
    }

    auto connection(const proto::LayoutMember& to, const proto::VolumeLayout& l)
        -> std::shared_ptr<Connection> {
        const Key key{to.server_id, l.volume_id, l.epoch};
        const std::lock_guard lock{_mu};
        auto& c = _conns[key];
        if (!c) {
            c = std::make_shared<Connection>(
                *this, key, boost::asio::ip::tcp::endpoint{address_of(to.endpoint), to.port},
                _o.plaintext ? nullptr : _tls);
        }
        return c;
    }

    auto forget(const Key& key, const Connection* c) -> void {
        const std::lock_guard lock{_mu};
        if (const auto it = _conns.find(key); it != _conns.end() && it->second.get() == c) {
            _conns.erase(it);
        }
    }

    ForwardLinkOptions _o;
    boost::asio::io_context _ioc;
    std::optional<boost::asio::executor_work_guard<boost::asio::io_context::executor_type>> _work{
        boost::asio::make_work_guard(_ioc)};
    std::vector<std::thread> _threads;
    mutable std::mutex _mu;
    std::shared_ptr<boost::asio::ssl::context> _tls;
    std::map<Key, std::shared_ptr<Connection>> _conns;
};

}  // namespace kythira::khold::node
