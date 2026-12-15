// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// A throwaway storage CA for tests and khold_testctl's container clusters
// (.kiro/specs/khold-block-service/ task 13: "static in CI"). On
// antikythera the controller's storage CA issues these through
// ak-khold's enrollment; nothing in production uses this file.
//
// make_ca() writes a self-signed P-256 CA, issue() a leaf it signs whose
// URI SAN names the server (`urn:antikythera:server:<id>`, as
// tls_identity.hpp reads it) and whose DNS and IP SANs are the names
// peers dial, usable as both TLS server and client certificate.

#include <proto/server_identity.hpp>

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace kythira::khold::node::dev_pki {

namespace detail {

struct KeyFree {
    auto operator()(EVP_PKEY* k) const noexcept -> void { EVP_PKEY_free(k); }
};
struct CertFree {
    auto operator()(X509* c) const noexcept -> void { X509_free(c); }
};
using Key = std::unique_ptr<EVP_PKEY, KeyFree>;
using Cert = std::unique_ptr<X509, CertFree>;

inline auto check(bool ok, const char* what) -> void {
    if (!ok) {
        throw std::runtime_error(std::string("dev_pki: ") + what);
    }
}

inline auto new_key() -> Key {
    Key k{EVP_EC_gen("P-256")};
    check(k != nullptr, "cannot make a key");
    return k;
}

inline auto write_key(const std::filesystem::path& p, EVP_PKEY* k) -> void {
    std::FILE* f = std::fopen(p.c_str(), "wb");
    check(f != nullptr, "cannot write a key file");
    const bool ok = PEM_write_PrivateKey(f, k, nullptr, nullptr, 0, nullptr, nullptr) == 1;
    std::fclose(f);
    std::filesystem::permissions(
        p, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write);
    check(ok, "cannot write a key");
}

inline auto write_cert(const std::filesystem::path& p, X509* c) -> void {
    std::FILE* f = std::fopen(p.c_str(), "wb");
    check(f != nullptr, "cannot write a certificate file");
    const bool ok = PEM_write_X509(f, c) == 1;
    std::fclose(f);
    check(ok, "cannot write a certificate");
}

inline auto read_key(const std::filesystem::path& p) -> Key {
    std::FILE* f = std::fopen(p.c_str(), "rb");
    check(f != nullptr, "cannot read the CA key");
    Key k{PEM_read_PrivateKey(f, nullptr, nullptr, nullptr)};
    std::fclose(f);
    check(k != nullptr, "bad CA key");
    return k;
}

inline auto read_cert(const std::filesystem::path& p) -> Cert {
    std::FILE* f = std::fopen(p.c_str(), "rb");
    check(f != nullptr, "cannot read the CA certificate");
    Cert c{PEM_read_X509(f, nullptr, nullptr, nullptr)};
    std::fclose(f);
    check(c != nullptr, "bad CA certificate");
    return c;
}

inline auto add_ext(X509* cert, X509* issuer, int nid, const std::string& value) -> void {
    X509V3_CTX ctx;
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, issuer, cert, nullptr, nullptr, 0);
    X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, &ctx, nid, value.c_str());
    check(ext != nullptr, "bad extension");
    X509_add_ext(cert, ext, -1);
    X509_EXTENSION_free(ext);
}

inline auto base_cert(EVP_PKEY* key, const std::string& cn, long serial) -> Cert {
    Cert c{X509_new()};
    check(c != nullptr, "cannot make a certificate");
    X509_set_version(c.get(), 2);
    ASN1_INTEGER_set(X509_get_serialNumber(c.get()), serial);
    X509_gmtime_adj(X509_getm_notBefore(c.get()), -3600);
    X509_gmtime_adj(X509_getm_notAfter(c.get()), 60L * 60 * 24 * 365);
    X509_set_pubkey(c.get(), key);
    X509_NAME* name = X509_get_subject_name(c.get());
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                               reinterpret_cast<const unsigned char*>(cn.c_str()), -1, -1, 0);
    return c;
}

}  // namespace detail

// ca.pem and ca.key in `dir`.
inline auto make_ca(const std::filesystem::path& dir) -> void {
    std::filesystem::create_directories(dir);
    auto key = detail::new_key();
    auto cert = detail::base_cert(key.get(), "khold test storage CA", 1);
    X509_set_issuer_name(cert.get(), X509_get_subject_name(cert.get()));
    detail::add_ext(cert.get(), cert.get(), NID_basic_constraints, "critical,CA:TRUE");
    detail::add_ext(cert.get(), cert.get(), NID_key_usage, "critical,keyCertSign,cRLSign");
    detail::check(X509_sign(cert.get(), key.get(), EVP_sha256()) != 0, "cannot sign the CA");
    detail::write_key(dir / "ca.key", key.get());
    detail::write_cert(dir / "ca.pem", cert.get());
}

// <name>.pem and <name>.key in `dir`, signed by the CA in `dir`, naming
// `server` (0: no server URI) and the `dns` and `ips` peers dial.
inline auto issue(const std::filesystem::path& dir, const std::string& name, std::uint64_t server,
                  const std::vector<std::string>& dns = {"localhost"},
                  const std::vector<std::string>& ips = {"127.0.0.1", "::1"}) -> void {
    auto ca_key = detail::read_key(dir / "ca.key");
    auto ca = detail::read_cert(dir / "ca.pem");
    auto key = detail::new_key();
    static long serial = 100;
    auto cert = detail::base_cert(key.get(), name, ++serial + static_cast<long>(server));
    X509_set_issuer_name(cert.get(), X509_get_subject_name(ca.get()));
    std::string san;
    auto add = [&san](const std::string& item) {
        if (!san.empty()) {
            san += ",";
        }
        san += item;
    };
    if (server != 0) {
        add("URI:" + ak::proto::server_uri(server));
    }
    for (const auto& d : dns) {
        add("DNS:" + d);
    }
    for (const auto& ip : ips) {
        add("IP:" + ip);
    }
    if (!san.empty()) {
        detail::add_ext(cert.get(), ca.get(), NID_subject_alt_name, san);
    }
    detail::add_ext(cert.get(), ca.get(), NID_basic_constraints, "critical,CA:FALSE");
    detail::add_ext(cert.get(), ca.get(), NID_ext_key_usage, "serverAuth,clientAuth");
    detail::check(X509_sign(cert.get(), ca_key.get(), EVP_sha256()) != 0, "cannot sign a leaf");
    detail::write_key(dir / (name + ".key"), key.get());
    detail::write_cert(dir / (name + ".pem"), cert.get());
}

}  // namespace kythira::khold::node::dev_pki
