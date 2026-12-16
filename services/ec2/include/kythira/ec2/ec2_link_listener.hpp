// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_link_listener.hpp
/// @brief The fleet node's TLS listener for helm's management link
///        (`.kiro/specs/ec2-compatible-api/` task 5, Requirements 5.1 and
///        5.2; antikythera controller-interface Requirement 2).
///
/// TLS 1.3 only, and mutual: a client must present a certificate that
/// chains to the configured CA (Kythira's, which issued helm's link
/// certificate at enrollment) and names exactly one server as
/// `urn:antikythera:server:<id>`. That ID is the connection's identity; the
/// `link_session` then closes the connection unless the `hello` names the
/// same server. A handshake that does not finish within
/// `_handshake_timeout` is dropped, so a peer cannot hold sockets open
/// without authenticating.
///
/// One I/O thread runs every connection. Reads go to the session, its
/// output is written in order, and a timer polls the session for what the
/// data layer added (`_poll_interval`). Data-layer calls run on the I/O
/// thread; co-located they are an in-process propose.
///
/// Built only under `KYTHIRA_EC2_FLEET`.

#include <kythira/ec2/ec2_fleet.hpp>

#include "proto/server_identity.hpp"

#include <boost/asio.hpp>
#include <boost/asio/ssl.hpp>

#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace kythira::ec2 {

struct link_listener_config {
    std::string _bind = "0.0.0.0";
    std::uint16_t _port = 0;  ///< 0: pick one (see link_listener::port)
    std::string _cert_pem;    ///< this fleet node's certificate (chain allowed)
    std::string _key_pem{};
    std::string _client_ca_pem;  ///< the CA helm link certificates chain to
    std::chrono::milliseconds _poll_interval{100};
    std::chrono::milliseconds _handshake_timeout{10'000};
};

/// The server a verified peer certificate names, or nullopt when it names
/// none or several (antikythera `proto/server_identity.hpp`).
[[nodiscard]] inline auto server_of_certificate(X509* cert) -> std::optional<std::uint64_t> {
    if (cert == nullptr) {
        return std::nullopt;
    }
    std::vector<std::string> uris;
    auto* names =
        static_cast<GENERAL_NAMES*>(X509_get_ext_d2i(cert, NID_subject_alt_name, nullptr, nullptr));
    for (int i = 0; names != nullptr && i < sk_GENERAL_NAME_num(names); ++i) {
        const GENERAL_NAME* n = sk_GENERAL_NAME_value(names, i);
        if (n->type == GEN_URI) {
            const auto* s = n->d.uniformResourceIdentifier;
            uris.emplace_back(reinterpret_cast<const char*>(ASN1_STRING_get0_data(s)),
                              static_cast<std::size_t>(ASN1_STRING_length(s)));
        }
    }
    GENERAL_NAMES_free(names);
    const auto id = ak::proto::server_id_of(uris);
    if (!id) {
        return std::nullopt;
    }
    return *id;
}

class link_listener {
public:
    using clock_fn = std::function<std::int64_t()>;

    link_listener(link_listener_config config, fleet_backend& backend, clock_fn now_ms)
        : _config{std::move(config)},
          _backend{&backend},
          _now{std::move(now_ms)},
          _ssl{boost::asio::ssl::context::tls_server},
          _acceptor{_io} {
        namespace ssl = boost::asio::ssl;
        SSL_CTX_set_min_proto_version(_ssl.native_handle(), TLS1_3_VERSION);
        _ssl.set_options(ssl::context::default_workarounds | ssl::context::no_sslv2 |
                         ssl::context::no_sslv3 | ssl::context::single_dh_use);
        _ssl.use_certificate_chain(boost::asio::buffer(_config._cert_pem));
        _ssl.use_private_key(boost::asio::buffer(_config._key_pem), ssl::context::pem);
        _ssl.add_certificate_authority(boost::asio::buffer(_config._client_ca_pem));
        _ssl.set_verify_mode(ssl::verify_peer | ssl::verify_fail_if_no_peer_cert);
    }

    link_listener(const link_listener&) = delete;
    auto operator=(const link_listener&) -> link_listener& = delete;
    link_listener(link_listener&&) = delete;
    auto operator=(link_listener&&) -> link_listener& = delete;
    ~link_listener() { stop(); }

    /// Binds and starts the I/O thread.
    auto start() -> void {
        using boost::asio::ip::tcp;
        const tcp::endpoint ep{boost::asio::ip::make_address(_config._bind), _config._port};
        _acceptor.open(ep.protocol());
        _acceptor.set_option(tcp::acceptor::reuse_address(true));
        _acceptor.bind(ep);
        _acceptor.listen();
        _port = _acceptor.local_endpoint().port();
        accept();
        _thread = std::thread([this] { _io.run(); });
    }

    auto stop() -> void {
        if (_stopped.exchange(true)) {
            return;
        }
        boost::asio::post(_io, [this] {
            boost::system::error_code ec;
            _acceptor.close(ec);
            std::set<std::shared_ptr<connection>> conns;
            {
                const std::lock_guard lock{_mu};
                conns.swap(_conns);
            }
            for (const auto& c : conns) {
                c->shutdown("listener stopping");
            }
        });
        if (_thread.joinable()) {
            _thread.join();
        }
    }

    [[nodiscard]] auto port() const noexcept -> std::uint16_t { return _port; }
    [[nodiscard]] auto connections() const -> std::size_t {
        const std::lock_guard lock{_mu};
        return _conns.size();
    }
    /// Why the last connection closed (for tests and logs).
    [[nodiscard]] auto last_close_reason() const -> std::string {
        const std::lock_guard lock{_mu};
        return _last_reason;
    }

private:
    using tcp = boost::asio::ip::tcp;
    using stream = boost::asio::ssl::stream<tcp::socket>;

    class connection : public std::enable_shared_from_this<connection> {
    public:
        connection(link_listener& owner, tcp::socket socket)
            : _owner{owner}, _stream{std::move(socket), owner._ssl}, _timer{owner._io} {}

        auto start() -> void {
            auto self = shared_from_this();
            _timer.expires_after(_owner._config._handshake_timeout);
            _timer.async_wait([self](const boost::system::error_code& ec) {
                if (!ec && !self->_session) {
                    self->shutdown("handshake timed out");
                }
            });
            _stream.async_handshake(
                boost::asio::ssl::stream_base::server,
                [self](const boost::system::error_code& ec) { self->on_handshake(ec); });
        }

        auto shutdown(std::string reason) -> void {
            if (_done) {
                return;
            }
            _done = true;
            boost::system::error_code ec;
            _timer.cancel();
            if (_session) {
                _session->closed(_owner._now());
            }
            _stream.lowest_layer().shutdown(tcp::socket::shutdown_both, ec);
            _stream.lowest_layer().close(ec);
            _owner.forget(shared_from_this(), std::move(reason));
        }

    private:
        auto on_handshake(const boost::system::error_code& ec) -> void {
            if (ec) {
                shutdown("handshake: " + ec.message());
                return;
            }
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
            X509* cert = SSL_get1_peer_certificate(_stream.native_handle());
#else
            X509* cert = SSL_get_peer_certificate(_stream.native_handle());
#endif
            const auto server = server_of_certificate(cert);
            X509_free(cert);
            if (!server) {
                shutdown("the client certificate names no single server");
                return;
            }
            _session = std::make_unique<link_session>(*server, *_owner._backend);
            _timer.cancel();
            read();
            schedule_poll();
        }

        auto read() -> void {
            auto self = shared_from_this();
            _stream.async_read_some(
                boost::asio::buffer(_buf),
                [self](const boost::system::error_code& ec, std::size_t n) {
                    if (ec) {
                        self->shutdown("read: " + ec.message());
                        return;
                    }
                    auto step = self->_session->receive(
                        std::span<const std::byte>{
                            reinterpret_cast<const std::byte*>(self->_buf.data()), n},
                        self->_owner._now());
                    self->emit(std::move(step));
                    if (!self->_closing) {
                        self->read();
                    }
                });
        }

        auto schedule_poll() -> void {
            auto self = shared_from_this();
            _timer.expires_after(_owner._config._poll_interval);
            _timer.async_wait([self](const boost::system::error_code& ec) {
                if (ec || self->_done || self->_closing) {
                    return;
                }
                self->emit(self->_session->poll(self->_owner._now()));
                self->schedule_poll();
            });
        }

        auto emit(link_session::step step) -> void {
            if (!step._out.empty()) {
                _writes.push_back(std::move(step._out));
            }
            if (step._close) {
                _closing = true;
                _close_reason = std::move(step._reason);
            }
            write();
        }

        auto write() -> void {
            if (_writing) {
                return;
            }
            if (_writes.empty()) {
                if (_closing) {
                    shutdown(_close_reason);
                }
                return;
            }
            _writing = true;
            auto self = shared_from_this();
            boost::asio::async_write(_stream, boost::asio::buffer(_writes.front()),
                                     [self](const boost::system::error_code& ec, std::size_t) {
                                         self->_writing = false;
                                         if (ec) {
                                             self->shutdown("write: " + ec.message());
                                             return;
                                         }
                                         self->_writes.pop_front();
                                         self->write();
                                     });
        }

        link_listener& _owner;
        stream _stream;
        boost::asio::steady_timer _timer;
        std::unique_ptr<link_session> _session;
        std::array<char, 16384> _buf{};
        std::deque<std::vector<std::byte>> _writes{};
        bool _writing = false;
        bool _closing = false;
        bool _done = false;
        std::string _close_reason{};
    };

    auto accept() -> void {
        _acceptor.async_accept([this](const boost::system::error_code& ec, tcp::socket socket) {
            if (ec) {
                return;  // closed by stop()
            }
            auto c = std::make_shared<connection>(*this, std::move(socket));
            {
                const std::lock_guard lock{_mu};
                _conns.insert(c);
            }
            c->start();
            accept();
        });
    }

    auto forget(const std::shared_ptr<connection>& c, std::string reason) -> void {
        const std::lock_guard lock{_mu};
        _conns.erase(c);
        _last_reason = std::move(reason);
    }

    link_listener_config _config;
    fleet_backend* _backend;
    clock_fn _now;
    boost::asio::io_context _io;
    boost::asio::ssl::context _ssl;
    tcp::acceptor _acceptor;
    std::thread _thread;
    std::atomic<bool> _stopped{false};
    std::uint16_t _port = 0;
    mutable std::mutex _mu;
    std::set<std::shared_ptr<connection>> _conns{};
    std::string _last_reason{};
};

}  // namespace kythira::ec2
