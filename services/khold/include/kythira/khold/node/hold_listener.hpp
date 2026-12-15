// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// khold_node's hold wire version 2 listener (.kiro/specs/khold-block-service/
// task 13; design "Gateway and the co-located path"; Requirements 11.3,
// 16.1 and 16.2).
//
// Initiators, copiers and (split) gateways open TLS 1.3 connections with
// the storage CA's certificates; the client certificate is required and
// names the peer's server (tls_identity.hpp), which the gateway's HELLO
// admission judges. A connection is a stream of hold v2 frames: the
// 88-byte header (its own CRC checked here) gives the payload length, the
// whole frame goes to the session sink, and the sink's answers are
// written back in order. A frame the sink refuses, a header that does not
// decode, a payload over the protocol's bound or a peer that leaves more
// than `max_queued_bytes` of answers unread closes the connection.
//
// Plaintext (`plaintext`, tests only) skips TLS; its sessions name no
// server, so only HELLOs that need none succeed.
//
// Threads: `threads` I/O threads; each connection's handlers run on its
// own strand. The sink is called from those threads.

#include <kythira/khold/node/tls_identity.hpp>

#include "proto/hold_wire.hpp"
#include "proto/hold_wire_v2.hpp"

#include <boost/asio.hpp>
#include <boost/asio/ssl.hpp>

#include <openssl/ssl.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace kythira::khold::node {

// Where a listener's connections go (node::Server's session_* calls in
// the daemon). Calls for one connection come in order.
class SessionSink {
public:
    SessionSink() = default;
    SessionSink(const SessionSink&) = delete;
    SessionSink(SessionSink&&) = delete;
    auto operator=(const SessionSink&) -> SessionSink& = delete;
    auto operator=(SessionSink&&) -> SessionSink& = delete;
    virtual ~SessionSink() = default;

    using Send = std::function<void(std::vector<std::byte>)>;
    virtual auto open(std::uint64_t conn, std::uint64_t peer_server, Send send) -> void = 0;
    virtual auto frame(std::uint64_t conn, std::vector<std::byte> frame, std::function<void()> fail)
        -> void = 0;
    virtual auto close(std::uint64_t conn) -> void = 0;
};

struct HoldListenerOptions {
    std::string bind{"::"};
    std::uint16_t port{0};  // 0: any free port (port() says which)
    std::string cert_path;
    std::string key_path;
    std::string ca_path;
    bool plaintext{false};
    unsigned threads{2};
    std::size_t max_connections{4096};
    std::chrono::milliseconds handshake_timeout{std::chrono::seconds{10}};
    std::size_t max_queued_bytes{std::size_t{64} << 20U};
};

struct HoldListenerStats {
    std::atomic<std::uint64_t> accepted{0};
    std::atomic<std::uint64_t> refused{0};      // over max_connections
    std::atomic<std::uint64_t> no_identity{0};  // a certificate naming no server
    std::atomic<std::uint64_t> handshake_failed{0};
    std::atomic<std::uint64_t> bad_frames{0};
    std::atomic<std::uint64_t> slow_readers{0};
    std::atomic<std::uint64_t> frames{0};
    std::atomic<std::uint64_t> open{0};
};

class HoldListener {
public:
    HoldListener(HoldListenerOptions options, std::shared_ptr<SessionSink> sink)
        : _o{std::move(options)}, _sink{std::move(sink)} {}

    HoldListener(const HoldListener&) = delete;
    HoldListener(HoldListener&&) = delete;
    auto operator=(const HoldListener&) -> HoldListener& = delete;
    auto operator=(HoldListener&&) -> HoldListener& = delete;
    ~HoldListener() { stop(); }

    // Binds and serves. Throws when the address or the TLS files will not do.
    auto start() -> void {
        if (!_o.plaintext) {
            reload_tls();
        }
        namespace net = boost::asio;
        const auto addr = net::ip::make_address(_o.bind);
        net::ip::tcp::endpoint ep{addr, _o.port};
        _acceptor.open(ep.protocol());
        _acceptor.set_option(net::socket_base::reuse_address(true));
        if (addr.is_v6()) {
            _acceptor.set_option(net::ip::v6_only(false));
        }
        _acceptor.bind(ep);
        _acceptor.listen();
        _port = _acceptor.local_endpoint().port();
        accept();
        for (unsigned i = 0; i < std::max(1U, _o.threads); ++i) {
            _threads.emplace_back([this] { _ioc.run(); });
        }
    }

    auto stop() -> void {
        if (_stopped.exchange(true)) {
            return;
        }
        boost::system::error_code ec;
        _acceptor.close(ec);
        {
            const std::lock_guard lock{_mu};
            for (auto& [id, w] : _conns) {
                if (auto c = w.lock()) {
                    c->close_soon();
                }
            }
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

    // Re-reads the certificate, key and CA; new connections use them
    // (SIGHUP after ak-khold installs a new certificate). Throws, keeping
    // the old ones, when the files will not do.
    auto reload_tls() -> void {
        namespace ssl = boost::asio::ssl;
        auto ctx = std::make_shared<ssl::context>(ssl::context::tls_server);
        ctx->set_options(ssl::context::default_workarounds | ssl::context::no_sslv2 |
                         ssl::context::no_sslv3 | ssl::context::single_dh_use);
        SSL_CTX_set_min_proto_version(ctx->native_handle(), TLS1_3_VERSION);
        ctx->use_certificate_chain_file(_o.cert_path);
        ctx->use_private_key_file(_o.key_path, ssl::context::pem);
        ctx->load_verify_file(_o.ca_path);
        ctx->set_verify_mode(ssl::verify_peer | ssl::verify_fail_if_no_peer_cert);
        const std::lock_guard lock{_mu};
        _tls = std::move(ctx);
    }

    [[nodiscard]] auto port() const noexcept -> std::uint16_t { return _port; }
    [[nodiscard]] auto stats() const noexcept -> const HoldListenerStats& { return _stats; }

private:
    using tcp = boost::asio::ip::tcp;
    using ssl_stream = boost::asio::ssl::stream<tcp::socket>;

    class Connection : public std::enable_shared_from_this<Connection> {
    public:
        Connection(HoldListener& owner, std::uint64_t id, tcp::socket socket,
                   std::shared_ptr<boost::asio::ssl::context> tls)
            : _owner{&owner},
              _id{id},
              _tls{tls ? std::move(tls)
                       : std::make_shared<boost::asio::ssl::context>(
                             boost::asio::ssl::context::tls_server)},
              _stream{std::move(socket), *_tls},
              _timer{_stream.get_executor()} {}

        auto start() -> void {
            if (_owner->_o.plaintext) {
                ready(0);
                return;
            }
            _timer.expires_after(_owner->_o.handshake_timeout);
            _timer.async_wait([self = shared_from_this()](const boost::system::error_code& ec) {
                if (!ec && !self->_handshaken) {
                    self->close();
                }
            });
            _stream.async_handshake(
                boost::asio::ssl::stream_base::server,
                [self = shared_from_this()](const boost::system::error_code& ec) {
                    self->_handshaken = true;
                    self->_timer.cancel();
                    if (ec) {
                        ++self->_owner->_stats.handshake_failed;
                        self->close();
                        return;
                    }
                    X509* cert = SSL_get1_peer_certificate(self->_stream.native_handle());
                    const auto server = server_from_cert(cert);
                    X509_free(cert);
                    if (!server) {
                        ++self->_owner->_stats.no_identity;
                        self->close();
                        return;
                    }
                    self->ready(*server);
                });
        }

        // From any thread.
        auto send(std::vector<std::byte> bytes) -> void {
            boost::asio::post(_stream.get_executor(),
                              [self = shared_from_this(), bytes = std::move(bytes)]() mutable {
                                  self->queue(std::move(bytes));
                              });
        }

        auto close_soon() -> void {
            boost::asio::post(_stream.get_executor(),
                              [self = shared_from_this()] { self->close(); });
        }

    private:
        template<typename F> auto with_stream(F&& f) -> void {
            if (_owner->_o.plaintext) {
                f(_stream.next_layer());
            } else {
                f(_stream);
            }
        }

        auto ready(std::uint64_t server) -> void {
            _opened = true;
            ++_owner->_stats.open;
            std::weak_ptr<Connection> weak = shared_from_this();
            _owner->_sink->open(_id, server, [weak](std::vector<std::byte> b) {
                if (auto c = weak.lock()) {
                    c->send(std::move(b));
                }
            });
            read_header();
        }

        // Both wire versions share the first 72 bytes' layout up to the
        // version byte: read the shorter (version 1) header, then the rest
        // of a version 2 one. Version 1 is for gateways that translate
        // (task 14, Requirement 14.5); the sink decides what it serves.
        auto read_header() -> void {
            _have = 0;
            read_more(ak::proto::hold_header_size);
        }

        auto read_more(std::size_t upto) -> void {
            with_stream([&](auto& s) {
                boost::asio::async_read(s,
                                        boost::asio::buffer(_header.data() + _have, upto - _have),
                                        [self = shared_from_this(), upto](
                                            const boost::system::error_code& ec, std::size_t) {
                                            if (ec) {
                                                self->close();
                                                return;
                                            }
                                            self->_have = upto;
                                            self->got_header();
                                        });
            });
        }

        auto got_header() -> void {
            constexpr std::size_t version_at = 4;
            const auto version = std::to_integer<std::uint8_t>(_header[version_at]);
            std::size_t size = 0;
            std::size_t payload = 0;
            if (version == ak::proto::hold_version) {
                const auto h = ak::proto::decode_hold_header(
                    std::span<const std::byte>(_header).first(ak::proto::hold_header_size));
                if (!h || h->payload_len > ak::proto::max_hold_payload) {
                    bad();
                    return;
                }
                size = ak::proto::hold_header_size;
                payload = h->payload_len;
            } else {
                if (_have < ak::proto::hold_v2_header_size) {
                    read_more(ak::proto::hold_v2_header_size);
                    return;
                }
                const auto h = ak::proto::decode_hold_v2_header(_header);
                if (!h || h->payload_len > ak::proto::max_hold_v2_payload) {
                    bad();
                    return;
                }
                size = ak::proto::hold_v2_header_size;
                payload = h->payload_len;
            }
            _frame.assign(_header.begin(), _header.begin() + static_cast<std::ptrdiff_t>(size));
            _frame.resize(size + payload);
            if (payload == 0) {
                deliver();
                return;
            }
            with_stream([&](auto& s) {
                boost::asio::async_read(
                    s, boost::asio::buffer(_frame.data() + size, payload),
                    [self = shared_from_this()](const boost::system::error_code& ec, std::size_t) {
                        if (ec) {
                            self->close();
                            return;
                        }
                        self->deliver();
                    });
            });
        }

        auto bad() -> void {
            ++_owner->_stats.bad_frames;
            close();
        }

        auto deliver() -> void {
            ++_owner->_stats.frames;
            std::weak_ptr<Connection> weak = shared_from_this();
            _owner->_sink->frame(_id, std::move(_frame), [weak] {
                if (auto c = weak.lock()) {
                    ++c->_owner->_stats.bad_frames;
                    c->close_soon();
                }
            });
            _frame = {};
            read_header();
        }

        auto queue(std::vector<std::byte> bytes) -> void {
            if (_closed) {
                return;
            }
            _queued += bytes.size();
            if (_queued > _owner->_o.max_queued_bytes) {
                ++_owner->_stats.slow_readers;
                close();
                return;
            }
            _out.push_back(std::move(bytes));
            if (!_writing) {
                write_next();
            }
        }

        auto write_next() -> void {
            if (_out.empty() || _closed) {
                _writing = false;
                return;
            }
            _writing = true;
            with_stream([&](auto& s) {
                boost::asio::async_write(s, boost::asio::buffer(_out.front()),
                                         [self = shared_from_this()](
                                             const boost::system::error_code& ec, std::size_t n) {
                                             self->_queued -= std::min(self->_queued, n);
                                             self->_out.pop_front();
                                             if (ec) {
                                                 self->close();
                                                 return;
                                             }
                                             self->write_next();
                                         });
            });
        }

        auto close() -> void {
            if (_closed) {
                return;
            }
            _closed = true;
            boost::system::error_code ec;
            _timer.cancel();
            _stream.next_layer().shutdown(tcp::socket::shutdown_both, ec);
            _stream.next_layer().close(ec);
            if (_opened) {
                --_owner->_stats.open;
                _owner->_sink->close(_id);
            }
            _owner->forget(_id);
        }

        HoldListener* _owner;
        std::uint64_t _id;
        std::shared_ptr<boost::asio::ssl::context> _tls;
        ssl_stream _stream;
        boost::asio::steady_timer _timer;
        std::array<std::byte, ak::proto::hold_v2_header_size> _header{};
        std::size_t _have{0};  // header bytes read so far
        std::vector<std::byte> _frame;
        std::deque<std::vector<std::byte>> _out;
        std::size_t _queued{0};
        bool _writing{false};
        bool _closed{false};
        bool _opened{false};
        bool _handshaken{false};
    };

    auto accept() -> void {
        _acceptor.async_accept(boost::asio::make_strand(_ioc),
                               [this](const boost::system::error_code& ec, tcp::socket socket) {
                                   if (ec) {
                                       if (!_stopped.load()) {
                                           accept();
                                       }
                                       return;
                                   }
                                   std::shared_ptr<Connection> c;
                                   {
                                       const std::lock_guard lock{_mu};
                                       if (_conns.size() >= _o.max_connections) {
                                           ++_stats.refused;
                                           boost::system::error_code ignored;
                                           socket.close(ignored);
                                       } else {
                                           const auto id = ++_next_id;
                                           c = std::make_shared<Connection>(
                                               *this, id, std::move(socket), _tls);
                                           _conns[id] = c;
                                           ++_stats.accepted;
                                       }
                                   }
                                   if (c) {
                                       c->start();
                                   }
                                   accept();
                               });
    }

    auto forget(std::uint64_t id) -> void {
        const std::lock_guard lock{_mu};
        _conns.erase(id);
    }

    HoldListenerOptions _o;
    std::shared_ptr<SessionSink> _sink;
    boost::asio::io_context _ioc;
    std::optional<boost::asio::executor_work_guard<boost::asio::io_context::executor_type>> _work{
        boost::asio::make_work_guard(_ioc)};
    tcp::acceptor _acceptor{_ioc};
    std::vector<std::thread> _threads;
    std::atomic<bool> _stopped{false};
    std::uint16_t _port{0};
    HoldListenerStats _stats;

    std::mutex _mu;
    std::shared_ptr<boost::asio::ssl::context> _tls;
    std::map<std::uint64_t, std::weak_ptr<Connection>> _conns;
    std::uint64_t _next_id{0};
};

}  // namespace kythira::khold::node
