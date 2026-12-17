// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_endpoint_tls.hpp
/// The TLS client context for a migration's other side
/// (.kiro/specs/redis-migration-tooling/ Requirement 10.2), shared by the
/// gateway's workers and the stand-alone `kythira-redis-migrate` tool.

#include <kythira/redis/redis_endpoint_credentials.hpp>

#include <boost/asio/ssl.hpp>

#include <memory>

namespace kythira {

/// A TLS client context for an outside server: its certificate must chain
/// to `CACERT` (or the system's roots) and name the host dialled, unless
/// `INSECURE` (whose caller logs every such connection). `CERT` and `KEY`
/// are a client certificate. Throws when a file cannot be loaded.
[[nodiscard]] inline auto redis_endpoint_tls_context(const redis_replicaof_options& o)
    -> std::shared_ptr<boost::asio::ssl::context> {
    namespace ssl = boost::asio::ssl;
    auto ctx = std::make_shared<ssl::context>(ssl::context::tls_client);
    ctx->set_options(ssl::context::default_workarounds | ssl::context::no_sslv2 |
                     ssl::context::no_sslv3 | ssl::context::no_tlsv1 | ssl::context::no_tlsv1_1);
    ctx->set_verify_mode(o._insecure ? ssl::verify_none : ssl::verify_peer);
    if (!o._insecure) {
        if (o._ca_file.empty()) {
            ctx->set_default_verify_paths();
        } else {
            ctx->load_verify_file(o._ca_file);
        }
    }
    if (!o._cert_file.empty()) {
        ctx->use_certificate_chain_file(o._cert_file);
        ctx->use_private_key_file(o._key_file, ssl::context::pem);
    }
    return ctx;
}

}  // namespace kythira
