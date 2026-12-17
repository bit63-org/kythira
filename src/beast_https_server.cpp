// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The out-of-line half of <raft/beast_https_server.hpp>: start(), the TLS
// context and serve(), the one entry to the per-connection templates. Every
// stream type and Beast operation the server instantiates is compiled here,
// once, instead of in each translation unit that runs a server; see the
// header's "Where it compiles" note.

#include <raft/beast_https_server.hpp>

namespace kythira::https {

void server::start() {
    namespace ssl = boost::asio::ssl;
    if (_running.load()) {
        return;
    }
    if (!_handler) {
        throw std::invalid_argument("https server: no request handler");
    }
    if (_config.insecure_plaintext) {
        warn(
            "https server: PLAINTEXT listener (--insecure-plaintext); credentials and "
            "signatures cross the network unencrypted. For tests only.");
    } else {
        if (!_config.tls_source &&
            (_config.tls_cert_path.empty() || _config.tls_key_path.empty())) {
            throw std::invalid_argument("https server: a certificate and key are required");
        }
        if (_config.tls_source && _config.tls_source->generation() == 0) {
            throw std::invalid_argument(
                "https server: the TLS material source has published nothing yet");
        }
        set_ssl_context(build_ssl_context());
        if (_config.tls_source) {
            _tls_subscription = _config.tls_source->subscribe(
                [this](const std::shared_ptr<const kythira::tls_material>&, std::uint64_t) {
                    try_reload("material published");
                });
        }
    }
#if !defined(KYTHIRA_HAS_NGHTTP2)
    if (_config.http2) {
        warn(
            "https server: HTTP/2 requested, but this build has no nghttp2; serving "
            "HTTP/1.1 only");
    }
#endif
    _gate = std::make_shared<http_detail::connection_gate>(_config.max_connections);
    _acceptors = net_bind::open_asio_acceptors(_accept_ioc, _config.bind_address, _config.port,
                                               "https server");
    _port = _acceptors.front()->local_endpoint().port();
    _accepting = true;
    _running = true;
    for (const auto& a : _acceptors) {
        _accept_threads.emplace_back([this, a] { accept_loop(a); });
    }
}

auto server::build_ssl_context() const -> std::shared_ptr<boost::asio::ssl::context> {
    namespace ssl = boost::asio::ssl;
    auto ctx = std::make_shared<ssl::context>(ssl::context::tls_server);
    ctx->set_options(ssl::context::default_workarounds | ssl::context::no_sslv2 |
                     ssl::context::no_sslv3 | ssl::context::no_tlsv1 | ssl::context::no_tlsv1_1);
    SSL_CTX_set_min_proto_version(ctx->native_handle(), TLS1_2_VERSION);
#if defined(KYTHIRA_HAS_NGHTTP2)
    if (_config.http2) {
        SSL_CTX_set_alpn_select_cb(ctx->native_handle(), &select_alpn, nullptr);
    }
#endif
    bool client_trust = false;
    if (_config.tls_source) {
        const auto m = _config.tls_source->current();
        if (!m || m->certificate_chain_pem.empty() || m->private_key_pem.empty()) {
            throw std::invalid_argument("https server: the TLS material has no identity");
        }
        ctx->use_certificate_chain(
            boost::asio::buffer(m->certificate_chain_pem.data(), m->certificate_chain_pem.size()));
        ctx->use_private_key(
            boost::asio::buffer(m->private_key_pem.data(), m->private_key_pem.size()),
            ssl::context::pem);
        if (!m->root_certificates_pem.empty()) {
            add_trust_bundle(*ctx, m->root_certificates_pem);
            client_trust = true;
        }
    } else {
        ctx->use_certificate_chain_file(_config.tls_cert_path);
        ctx->use_private_key_file(_config.tls_key_path, ssl::context::pem);
    }
    if (!_config.client_ca_path.empty()) {
        ctx->load_verify_file(_config.client_ca_path);
        client_trust = true;
    }
    if (client_trust) {
        // Ask, do not require: verify_peer without
        // verify_fail_if_no_peer_cert.
        ctx->set_verify_mode(ssl::verify_peer);
        // Session resumption would skip the client-certificate check on
        // a resumed connection's context: keep it simple and off.
        SSL_CTX_set_session_cache_mode(ctx->native_handle(), SSL_SESS_CACHE_OFF);
        SSL_CTX_set_options(ctx->native_handle(), SSL_OP_NO_TICKET);
        static constexpr std::string_view sid = "kythira-https";
        SSL_CTX_set_session_id_context(ctx->native_handle(),
                                       reinterpret_cast<const unsigned char*>(sid.data()),
                                       static_cast<unsigned int>(sid.size()));
    }
    return ctx;
}

void server::serve(const std::shared_ptr<connection>& c, tcp::socket socket) {
    try {
        boost::system::error_code ec;
        const auto protocol = socket.local_endpoint(ec).protocol();
        tcp::socket mine(c->ioc, protocol, socket.release());
        {
            const std::lock_guard lock(c->mu);
            c->fd = mine.native_handle();
        }
        auto forget = [&c] {
            const std::lock_guard lock(c->mu);
            c->fd = -1;
        };
        try {
            if (auto ctx = current_ssl_context()) {
                tls_stream stream(plain_stream(std::move(mine)), *ctx);
                serve_stream(*c, stream);
            } else {
                plain_stream stream(std::move(mine));
                serve_stream(*c, stream);
            }
        } catch (...) {
            forget();
            throw;
        }
        forget();
    } catch (const std::exception& e) {
        debug(std::string("https server: connection ended: ") + e.what());
    }
    c->slot.release();
    c->done = true;
}

}  // namespace kythira::https
