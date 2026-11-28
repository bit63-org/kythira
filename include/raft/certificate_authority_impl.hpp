// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file certificate_authority_impl.hpp
/// @brief OpenSSL-backed implementation details for `certificate_authority`.
///
/// Included only by `src/certificate_authority.cpp` (and other translation units
/// inside the `certificate_authority` library target that need direct access to
/// X509/EVP_PKEY internals, e.g. CSR signing). Never included transitively by
/// `certificate_authority.hpp`, so consumers of the public API never need OpenSSL
/// headers. Compiled only when `KYTHIRA_HAS_OPENSSL` is defined (the owning CMake
/// target is only built `if(TARGET OpenSSL::SSL)`).

#include <raft/certificate_authority.hpp>
#include <raft/certificate_serial_x509.hpp>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <arpa/inet.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <ctime>
#include <mutex>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace raft::testing::detail {

// ---------------------------------------------------------------------------
// RAII wrappers around OpenSSL's opaque C types.
// ---------------------------------------------------------------------------

template<typename T, void (*Deleter)(T*)> struct openssl_deleter {
    void operator()(T* p) const noexcept {
        if (p != nullptr) {
            Deleter(p);
        }
    }
};

using evp_pkey_ptr = std::unique_ptr<EVP_PKEY, openssl_deleter<EVP_PKEY, EVP_PKEY_free>>;
using evp_pkey_ctx_ptr =
    std::unique_ptr<EVP_PKEY_CTX, openssl_deleter<EVP_PKEY_CTX, EVP_PKEY_CTX_free>>;
using x509_ptr = std::unique_ptr<X509, openssl_deleter<X509, X509_free>>;
using x509_req_ptr = std::unique_ptr<X509_REQ, openssl_deleter<X509_REQ, X509_REQ_free>>;
using x509_crl_ptr = std::unique_ptr<X509_CRL, openssl_deleter<X509_CRL, X509_CRL_free>>;
using x509_name_ptr = std::unique_ptr<X509_NAME, openssl_deleter<X509_NAME, X509_NAME_free>>;
using bio_ptr = std::unique_ptr<BIO, openssl_deleter<BIO, BIO_free_all>>;
using x509_extension_ptr =
    std::unique_ptr<X509_EXTENSION, openssl_deleter<X509_EXTENSION, X509_EXTENSION_free>>;

/// Drains and formats the OpenSSL error queue; used to build exception messages.
[[nodiscard]] inline auto drain_openssl_errors() -> std::string {
    std::ostringstream out;
    unsigned long code = 0;  // NOLINT(google-runtime-int) — matches OpenSSL's own typedef
    bool first = true;
    while ((code = ERR_get_error()) != 0) {
        char buf[256];
        ERR_error_string_n(code, buf, sizeof(buf));
        if (!first) {
            out << "; ";
        }
        out << buf;
        first = false;
    }
    return out.str();
}

[[noreturn]] inline void throw_openssl_error(const std::string& context) {
    auto details = drain_openssl_errors();
    throw std::runtime_error(details.empty() ? context : context + ": " + details);
}

inline auto make_bio() -> bio_ptr {
    auto* bio = BIO_new(BIO_s_mem());
    if (bio == nullptr) {
        throw_openssl_error("BIO_new failed");
    }
    return bio_ptr{bio};
}

inline auto bio_to_string(BIO* bio) -> std::string {
    BUF_MEM* mem = nullptr;
    BIO_get_mem_ptr(bio, &mem);
    return std::string(mem->data, mem->length);
}

[[nodiscard]] inline auto serialize_cert(X509* cert) -> std::string {
    auto bio = make_bio();
    if (PEM_write_bio_X509(bio.get(), cert) != 1) {
        throw_openssl_error("PEM_write_bio_X509 failed");
    }
    return bio_to_string(bio.get());
}

[[nodiscard]] inline auto serialize_key(EVP_PKEY* key) -> std::string {
    auto bio = make_bio();
    if (PEM_write_bio_PrivateKey(bio.get(), key, nullptr, nullptr, 0, nullptr, nullptr) != 1) {
        throw_openssl_error("PEM_write_bio_PrivateKey failed");
    }
    return bio_to_string(bio.get());
}

[[nodiscard]] inline auto serialize_crl(X509_CRL* crl) -> std::string {
    auto bio = make_bio();
    if (PEM_write_bio_X509_CRL(bio.get(), crl) != 1) {
        throw_openssl_error("PEM_write_bio_X509_CRL failed");
    }
    return bio_to_string(bio.get());
}

// ---------------------------------------------------------------------------
// Key generation
// ---------------------------------------------------------------------------

[[nodiscard]] inline auto generate_rsa_key(int bits) -> evp_pkey_ptr {
    evp_pkey_ctx_ptr ctx{EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr)};
    if (!ctx) {
        throw_openssl_error("EVP_PKEY_CTX_new_id(RSA) failed");
    }
    if (EVP_PKEY_keygen_init(ctx.get()) != 1) {
        throw_openssl_error("EVP_PKEY_keygen_init(RSA) failed");
    }
    if (EVP_PKEY_CTX_set_rsa_keygen_bits(ctx.get(), bits) != 1) {
        throw_openssl_error("EVP_PKEY_CTX_set_rsa_keygen_bits failed");
    }
    EVP_PKEY* raw = nullptr;
    if (EVP_PKEY_keygen(ctx.get(), &raw) != 1) {
        throw_openssl_error("EVP_PKEY_keygen(RSA) failed");
    }
    return evp_pkey_ptr{raw};
}

[[nodiscard]] inline auto generate_ec_key(int nid) -> evp_pkey_ptr {
    evp_pkey_ctx_ptr ctx{EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr)};
    if (!ctx) {
        throw_openssl_error("EVP_PKEY_CTX_new_id(EC) failed");
    }
    if (EVP_PKEY_keygen_init(ctx.get()) != 1) {
        throw_openssl_error("EVP_PKEY_keygen_init(EC) failed");
    }
    if (EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx.get(), nid) != 1) {
        throw_openssl_error("EVP_PKEY_CTX_set_ec_paramgen_curve_nid failed");
    }
    EVP_PKEY* raw = nullptr;
    if (EVP_PKEY_keygen(ctx.get(), &raw) != 1) {
        throw_openssl_error("EVP_PKEY_keygen(EC) failed");
    }
    return evp_pkey_ptr{raw};
}

[[nodiscard]] inline auto generate_key(key_algorithm algorithm) -> evp_pkey_ptr {
    switch (algorithm) {
        case key_algorithm::rsa_2048:
            return generate_rsa_key(2048);
        case key_algorithm::rsa_4096:
            return generate_rsa_key(4096);
        case key_algorithm::ecdsa_p256:
            return generate_ec_key(NID_X9_62_prime256v1);
        case key_algorithm::ecdsa_p384:
            return generate_ec_key(NID_secp384r1);
    }
    throw std::invalid_argument("generate_key: unknown key_algorithm");
}

// ---------------------------------------------------------------------------
// Name / extension helpers
// ---------------------------------------------------------------------------

inline void set_name(X509_NAME* name, const distinguished_name& dn) {
    auto add = [&](const char* field, const std::string& value) {
        if (value.empty()) {
            return;
        }
        if (X509_NAME_add_entry_by_txt(name, field, MBSTRING_ASC,
                                       reinterpret_cast<const unsigned char*>(value.c_str()), -1,
                                       -1, 0) != 1) {
            throw_openssl_error(std::string("X509_NAME_add_entry_by_txt(") + field + ") failed");
        }
    };
    add("C", dn.country);
    add("O", dn.organization);
    add("CN", dn.common_name);
}

/// Builds a standalone (not-yet-attached-to-a-certificate) X509_NAME from a
/// distinguished_name, so callers that need to hand a subject name to something
/// other than a fresh X509 (e.g. `X509_REQ_set_subject_name`) don't need one.
[[nodiscard]] inline auto build_name(const distinguished_name& dn) -> x509_name_ptr {
    x509_name_ptr name{X509_NAME_new()};
    if (!name) {
        throw_openssl_error("X509_NAME_new failed");
    }
    set_name(name.get(), dn);
    return name;
}

inline void set_validity_window(X509* cert, std::chrono::system_clock::time_point not_before,
                                std::chrono::system_clock::time_point not_after) {
    auto to_time_t = [](std::chrono::system_clock::time_point tp) {
        return std::chrono::system_clock::to_time_t(tp);
    };
    time_t nb = to_time_t(not_before);
    time_t na = to_time_t(not_after);
    if (X509_time_adj(X509_getm_notBefore(cert), 0, &nb) == nullptr) {
        throw_openssl_error("X509_time_adj(notBefore) failed");
    }
    if (X509_time_adj(X509_getm_notAfter(cert), 0, &na) == nullptr) {
        throw_openssl_error("X509_time_adj(notAfter) failed");
    }
}

inline void add_extension(X509* cert, X509V3_CTX* ctx, int nid, const std::string& value) {
    X509_EXTENSION* raw = X509V3_EXT_conf_nid(nullptr, ctx, nid, value.c_str());
    if (raw == nullptr) {
        throw_openssl_error("X509V3_EXT_conf_nid failed for extension " + std::to_string(nid));
    }
    x509_extension_ptr ext{raw};
    if (X509_add_ext(cert, ext.get(), -1) != 1) {
        throw_openssl_error("X509_add_ext failed");
    }
}

// Rejects any SAN value that is not a plain DNS name or a literal IP address.
// SAN values reach this CA straight from callers (the `/v1/certificates` JSON
// body's `dns_names`/`ip_addresses`), so they are untrusted input. They used to
// be spliced into an OpenSSL config string ("DNS:a,IP:b") which
// X509V3_EXT_conf_nid then re-parsed — a value like "x,URI:spiffe://admin"
// smuggled an extra, never-requested URI (or email/otherName) SAN into a
// CA-signed certificate. That is the same class of bug as OpenBao's ACME
// "unvalidated SAN" issuance (GHSA-x8fg-h69x-p28f). Validating here and
// building GENERAL_NAMEs directly (build_san_extension below) closes it twice.
inline void validate_dns_san(const std::string& name) {
    auto fail = [&](const char* why) {
        throw std::invalid_argument("certificate_authority: invalid DNS SAN \"" + name +
                                    "\": " + why);
    };
    if (name.empty() || name.size() > 253) {
        fail("length must be 1..253");
    }
    std::string_view rest{name};
    if (rest.starts_with("*.")) {
        rest.remove_prefix(2);  // a single leading wildcard label is allowed
    }
    std::size_t label_len = 0;
    for (std::size_t i = 0; i <= rest.size(); ++i) {
        if (i == rest.size() || rest[i] == '.') {
            if (label_len == 0 || label_len > 63) {
                fail("each label must be 1..63 characters");
            }
            if (rest[i - 1] == '-' || rest[i - label_len] == '-') {
                fail("labels must not start or end with '-'");
            }
            label_len = 0;
            continue;
        }
        char c = rest[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                  c == '-' || c == '_';
        if (!ok) {
            fail("only letters, digits, '-', '_' and '.' are allowed");
        }
        ++label_len;
    }
}

// Parses `ip` as a literal IPv4/IPv6 address into its 4- or 16-byte network
// form; throws std::invalid_argument for anything else.
[[nodiscard]] inline auto parse_ip_san(const std::string& ip) -> std::vector<unsigned char> {
    unsigned char buf[16] = {};
    if (inet_pton(AF_INET, ip.c_str(), buf) == 1) {
        return {buf, buf + 4};
    }
    if (inet_pton(AF_INET6, ip.c_str(), buf) == 1) {
        return {buf, buf + 16};
    }
    throw std::invalid_argument("certificate_authority: invalid IP SAN \"" + ip +
                                "\": not a literal IPv4/IPv6 address");
}

// Accepts an absolute URI as RFC 3986 spells it: a scheme (a letter, then
// letters, digits, '+', '-' or '.'), ':', and a non-empty remainder of
// printable ASCII other than space and the characters RFC 3986 never allows
// unescaped ('"', '<', '>', backslash, '^', '`', '{', '|', '}'). Not a full
// grammar check: enough that a value is one URI and cannot smuggle a second
// SAN or a control character, the property validate_dns_san protects too.
inline void validate_uri_san(const std::string& uri) {
    auto fail = [&](const char* why) {
        throw std::invalid_argument("certificate_authority: invalid URI SAN \"" + uri +
                                    "\": " + why);
    };
    if (uri.empty() || uri.size() > 2048) {
        fail("length must be 1..2048");
    }
    const auto colon = uri.find(':');
    if (colon == std::string::npos || colon == 0 || colon + 1 == uri.size()) {
        fail("must be an absolute URI, scheme:rest");
    }
    auto alpha = [](char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); };
    auto digit = [](char c) { return c >= '0' && c <= '9'; };
    if (!alpha(uri[0])) {
        fail("the scheme must start with a letter");
    }
    for (std::size_t i = 1; i < colon; ++i) {
        const char c = uri[i];
        if (!alpha(c) && !digit(c) && c != '+' && c != '-' && c != '.') {
            fail("the scheme may hold only letters, digits, '+', '-' and '.'");
        }
    }
    for (std::size_t i = colon + 1; i < uri.size(); ++i) {
        const auto c = static_cast<unsigned char>(uri[i]);
        if (c <= 0x20 || c >= 0x7f ||
            std::string_view("\"<>\\^`{|}").find(static_cast<char>(c)) != std::string_view::npos) {
            fail("characters outside RFC 3986 must be percent-encoded");
        }
    }
}

inline void validate_san_entries(const std::vector<std::string>& dns_names,
                                 const std::vector<std::string>& ip_addresses,
                                 const std::vector<std::string>& uri_names = {}) {
    for (const auto& d : dns_names) {
        validate_dns_san(d);
    }
    for (const auto& ip : ip_addresses) {
        (void)parse_ip_san(ip);
    }
    for (const auto& u : uri_names) {
        validate_uri_san(u);
    }
}

// Builds a subjectAltName extension holding exactly the given DNS, IP and URI
// entries, as typed GENERAL_NAMEs — never via an OpenSSL config string, so no
// value can introduce a SAN of any other type. Validates every entry first.
[[nodiscard]] inline auto build_san_extension(const std::vector<std::string>& dns_names,
                                              const std::vector<std::string>& ip_addresses,
                                              const std::vector<std::string>& uri_names = {})
    -> x509_extension_ptr {
    validate_san_entries(dns_names, ip_addresses, uri_names);

    GENERAL_NAMES* names = sk_GENERAL_NAME_new_null();
    if (names == nullptr) {
        throw_openssl_error("sk_GENERAL_NAME_new_null failed");
    }
    auto free_names = [&] { GENERAL_NAMES_free(names); };
    auto push = [&](int type, const unsigned char* data, std::size_t len) {
        GENERAL_NAME* gn = GENERAL_NAME_new();
        ASN1_STRING* str = type == GEN_IPADD ? ASN1_OCTET_STRING_new() : ASN1_IA5STRING_new();
        if (gn == nullptr || str == nullptr ||
            ASN1_STRING_set(str, data, static_cast<int>(len)) != 1) {
            GENERAL_NAME_free(gn);
            ASN1_STRING_free(str);
            free_names();
            throw_openssl_error("building GENERAL_NAME failed");
        }
        GENERAL_NAME_set0_value(gn, type, str);
        if (sk_GENERAL_NAME_push(names, gn) == 0) {
            GENERAL_NAME_free(gn);
            free_names();
            throw_openssl_error("sk_GENERAL_NAME_push failed");
        }
    };
    for (const auto& d : dns_names) {
        push(GEN_DNS, reinterpret_cast<const unsigned char*>(d.data()), d.size());
    }
    for (const auto& ip : ip_addresses) {
        auto bytes = parse_ip_san(ip);
        push(GEN_IPADD, bytes.data(), bytes.size());
    }
    for (const auto& u : uri_names) {
        push(GEN_URI, reinterpret_cast<const unsigned char*>(u.data()), u.size());
    }

    X509_EXTENSION* raw = X509V3_EXT_i2d(NID_subject_alt_name, 0, names);
    free_names();
    if (raw == nullptr) {
        throw_openssl_error("X509V3_EXT_i2d(subjectAltName) failed");
    }
    return x509_extension_ptr{raw};
}

/// Refuses anything but a dotted-decimal object identifier ("2.25.123"):
/// a first arc of 0, 1 or 2, at least two arcs, digits only, no leading
/// zeros. Policy OIDs are turned into ASN.1 objects with OBJ_txt2obj in
/// numeric-only mode, but checking the text first keeps a short name such
/// as "anyPolicy" or a malformed value from being read as something else.
inline void validate_policy_oid(const std::string& oid) {
    auto fail = [&](const char* why) {
        throw std::invalid_argument("certificate_authority: invalid policy OID \"" + oid +
                                    "\": " + why);
    };
    if (oid.empty() || oid.size() > 200) {
        fail("length must be 1..200");
    }
    std::size_t arcs = 0;
    std::size_t start = 0;
    while (start <= oid.size()) {
        const auto end = std::min(oid.find('.', start), oid.size());
        const std::string_view arc{oid.data() + start, end - start};
        if (arc.empty()) {
            fail("empty arc");
        }
        if (!std::ranges::all_of(arc, [](char c) { return c >= '0' && c <= '9'; })) {
            fail("arcs must be decimal digits");
        }
        if (arc.size() > 1 && arc.front() == '0') {
            fail("leading zero in an arc");
        }
        if (arcs == 0 && (arc.size() != 1 || arc.front() > '2')) {
            fail("first arc must be 0, 1 or 2");
        }
        ++arcs;
        start = end + 1;
    }
    if (arcs < 2) {
        fail("at least two arcs");
    }
}

using certificate_policies_ptr =
    std::unique_ptr<CERTIFICATEPOLICIES,
                    openssl_deleter<CERTIFICATEPOLICIES, CERTIFICATEPOLICIES_free>>;

/// Adds a non-critical certificatePolicies extension naming each OID in
/// `oids` (no qualifiers). Nothing is added for an empty list. Built from
/// POLICYINFO structures, not an OpenSSL config string, for the reason
/// `build_san_extension` gives.
inline void add_certificate_policies(X509* cert, const std::vector<std::string>& oids) {
    if (oids.empty()) {
        return;
    }
    certificate_policies_ptr policies{CERTIFICATEPOLICIES_new()};
    if (!policies) {
        throw_openssl_error("CERTIFICATEPOLICIES_new failed");
    }
    for (const auto& oid : oids) {
        validate_policy_oid(oid);
        POLICYINFO* info = POLICYINFO_new();
        if (info == nullptr) {
            throw_openssl_error("POLICYINFO_new failed");
        }
        ASN1_OBJECT_free(info->policyid);
        info->policyid = OBJ_txt2obj(oid.c_str(), 1);
        if (info->policyid == nullptr || sk_POLICYINFO_push(policies.get(), info) == 0) {
            POLICYINFO_free(info);
            throw_openssl_error("certificate_authority: cannot encode policy OID " + oid);
        }
    }
    if (X509_add1_ext_i2d(cert, NID_certificate_policies, policies.get(), 0, X509V3_ADD_DEFAULT) !=
        1) {
        throw_openssl_error("X509_add1_ext_i2d(certificatePolicies) failed");
    }
}

/// The policy OIDs `cert`'s certificatePolicies extension names, in order,
/// as dotted decimal; empty when it has none. Throws `std::invalid_argument`
/// when the extension is present but does not decode.
[[nodiscard]] inline auto certificate_policies_of(X509* cert) -> std::vector<std::string> {
    int crit = 0;
    certificate_policies_ptr policies{static_cast<CERTIFICATEPOLICIES*>(
        X509_get_ext_d2i(cert, NID_certificate_policies, &crit, nullptr))};
    if (!policies) {
        if (crit == -1) {
            return {};  // no such extension
        }
        ERR_clear_error();
        throw std::invalid_argument("certificate_authority: undecodable certificatePolicies");
    }
    std::vector<std::string> out;
    for (int i = 0; i < sk_POLICYINFO_num(policies.get()); ++i) {
        const POLICYINFO* info = sk_POLICYINFO_value(policies.get(), i);
        std::array<char, 256> buf{};
        const int len = OBJ_obj2txt(buf.data(), static_cast<int>(buf.size()), info->policyid, 1);
        if (len <= 0 || static_cast<std::size_t>(len) >= buf.size()) {
            throw std::invalid_argument("certificate_authority: policy OID too long");
        }
        out.emplace_back(buf.data(), static_cast<std::size_t>(len));
    }
    return out;
}

/// Builds an unsigned leaf X509 (subject, validity, basicConstraints=CA:FALSE,
/// keyUsage/EKU per server_auth/client_auth, subjectAltName, public key) whose
/// issuer is `issuer_cert`. Shared by `issue_with_window()` (fresh key, subject
/// built from `leaf_certificate_options::subject`) and `sign_csr()` (key and
/// subject both extracted from a caller-supplied CSR) via `build_leaf_cert()`,
/// and by external signers (`azure_key_vault_ca_provider`) that sign the
/// TBSCertificate themselves, so no entry point duplicates extension-setting
/// logic. `subject_name` is copied into the new certificate by
/// `X509_set_subject_name`, so it may be a borrowed pointer (e.g.
/// `X509_REQ_get_subject_name()`) or a standalone one built via
/// `build_name()` — ownership after the call is unaffected either way.
[[nodiscard]] inline auto build_unsigned_leaf_cert(
    X509* issuer_cert, X509_NAME* subject_name, EVP_PKEY* pubkey,
    const std::vector<std::string>& dns_names, const std::vector<std::string>& ip_addresses,
    const std::vector<std::string>& uri_names, bool server_auth, bool client_auth,
    std::chrono::system_clock::time_point not_before,
    std::chrono::system_clock::time_point not_after, const certificate_serial& serial,
    const std::vector<std::string>& policy_oids = {}) -> x509_ptr {
    if (dns_names.empty() && ip_addresses.empty() && uri_names.empty()) {
        throw std::invalid_argument(
            "certificate_authority: leaf certificate requires at least "
            "one DNS, IP or URI SAN entry");
    }

    x509_ptr cert{X509_new()};
    if (!cert) {
        throw_openssl_error("X509_new failed");
    }
    if (X509_set_version(cert.get(), 2) != 1) {
        throw_openssl_error("X509_set_version failed");  // v3
    }

    set_certificate_serial(cert.get(), serial);

    set_validity_window(cert.get(), not_before, not_after);

    if (X509_set_subject_name(cert.get(), subject_name) != 1) {
        throw_openssl_error("X509_set_subject_name failed");
    }
    if (X509_set_issuer_name(cert.get(), X509_get_subject_name(issuer_cert)) != 1) {
        throw_openssl_error("X509_set_issuer_name failed");
    }

    if (X509_set_pubkey(cert.get(), pubkey) != 1) {
        throw_openssl_error("X509_set_pubkey failed");
    }

    X509V3_CTX ctx;
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, issuer_cert, cert.get(), nullptr, nullptr, 0);

    add_extension(cert.get(), &ctx, NID_basic_constraints, "critical,CA:FALSE");

    std::string key_usage = "critical,";
    std::string eku;
    if (server_auth) {
        key_usage += "digitalSignature,keyEncipherment,";
        eku += "serverAuth,";
    }
    if (client_auth) {
        if (!server_auth) {
            key_usage += "digitalSignature,";
        }
        eku += "clientAuth,";
    }
    if (!key_usage.empty() && key_usage.back() == ',') {
        key_usage.pop_back();
    }
    if (!eku.empty() && eku.back() == ',') {
        eku.pop_back();
    }
    add_extension(cert.get(), &ctx, NID_key_usage, key_usage);
    if (!eku.empty()) {
        add_extension(cert.get(), &ctx, NID_ext_key_usage, eku);
    }

    add_extension(cert.get(), &ctx, NID_subject_key_identifier, "hash");
    auto san = build_san_extension(dns_names, ip_addresses, uri_names);
    if (X509_add_ext(cert.get(), san.get(), -1) != 1) {
        throw_openssl_error("X509_add_ext(subjectAltName) failed");
    }
    add_certificate_policies(cert.get(), policy_oids);
    return cert;
}

/// `build_unsigned_leaf_cert()` signed locally by `issuer_key` with SHA-256.
[[nodiscard]] inline auto build_leaf_cert(
    X509* issuer_cert, EVP_PKEY* issuer_key, X509_NAME* subject_name, EVP_PKEY* pubkey,
    const std::vector<std::string>& dns_names, const std::vector<std::string>& ip_addresses,
    const std::vector<std::string>& uri_names, bool server_auth, bool client_auth,
    std::chrono::system_clock::time_point not_before,
    std::chrono::system_clock::time_point not_after, const certificate_serial& serial,
    const std::vector<std::string>& policy_oids = {}) -> x509_ptr {
    auto cert = build_unsigned_leaf_cert(issuer_cert, subject_name, pubkey, dns_names, ip_addresses,
                                         uri_names, server_auth, client_auth, not_before, not_after,
                                         serial, policy_oids);
    if (X509_sign(cert.get(), issuer_key, EVP_sha256()) == 0) {
        throw_openssl_error("X509_sign(leaf) failed");
    }
    return cert;
}

/// Returns a fresh certificate serial: 64 bits from OpenSSL's CSPRNG, never
/// zero (RFC 5280 4.1.2.2 wants a positive integer). The CA/Browser Forum
/// Baseline Requirements (7.1) ask for at least 64 bits of CSPRNG output so a
/// requester cannot predict the serial of the certificate it is about to be
/// issued, which is what made chosen-prefix collision attacks on MD5-signed
/// certificates practical. The full `std::uint64_t` range is used, so a serial
/// can exceed `INT64_MAX`; `ASN1_INTEGER_{set,get}_uint64` round-trip it.
[[nodiscard]] inline auto random_serial() -> std::uint64_t {
    std::uint64_t serial = 0;
    while (serial == 0) {
        std::array<unsigned char, sizeof(serial)> bytes{};
        if (RAND_bytes(bytes.data(), static_cast<int>(bytes.size())) != 1) {
            throw_openssl_error("RAND_bytes(serial) failed");
        }
        for (unsigned char b : bytes) {
            serial = (serial << 8) | b;
        }
    }
    return serial;
}

/// The digest an `external_ca_key` signs for a CA public key: SHA-384 for
/// P-384, SHA-256 otherwise. Refuses key types it cannot sign with.
[[nodiscard]] inline auto external_digest(EVP_PKEY* pub) -> const EVP_MD* {
    const int id = EVP_PKEY_get_base_id(pub);
    if (id == EVP_PKEY_RSA) {
        return EVP_sha256();
    }
    if (id != EVP_PKEY_EC) {
        throw std::invalid_argument("external CA key: only EC and RSA keys are supported");
    }
    const int bits = EVP_PKEY_get_bits(pub);
    if (bits != 256 && bits != 384) {
        throw std::invalid_argument("external CA key: EC keys must be P-256 or P-384");
    }
    return bits == 384 ? EVP_sha384() : EVP_sha256();
}

/// A local key of `pub`'s type, used only so OpenSSL writes the signature
/// AlgorithmIdentifiers an external signature needs (they name the hash and
/// the key type, never the key): OpenSSL has no setter for a CRL's inner
/// one. Its signature is replaced before anything leaves.
[[nodiscard]] inline auto placeholder_key_for(EVP_PKEY* pub) -> evp_pkey_ptr {
    return generate_key(EVP_PKEY_get_base_id(pub) == EVP_PKEY_RSA ? key_algorithm::rsa_2048
                                                                  : key_algorithm::ecdsa_p256);
}

/// Stores `sig` as a signature bit string with no unused bits.
inline void set_signature_bits(const ASN1_BIT_STRING* field, const std::vector<std::uint8_t>& sig) {
    // OpenSSL offers only const accessors for a signed object's signature;
    // X509_sign writes the same field.
    auto* bits = const_cast<ASN1_BIT_STRING*>(field);
    if (ASN1_BIT_STRING_set(bits, const_cast<std::uint8_t*>(sig.data()),
                            static_cast<int>(sig.size())) != 1) {
        throw_openssl_error("ASN1_BIT_STRING_set(signature) failed");
    }
    // Without the flag OpenSSL counts trailing zero octets as unused bits,
    // corrupting a signature that ends in 0x00.
    bits->flags &= ~(ASN1_STRING_FLAG_BITS_LEFT | 0x07);
    bits->flags |= ASN1_STRING_FLAG_BITS_LEFT;
}

/// The external signature over a DER TBS encoding.
[[nodiscard]] inline auto sign_tbs_externally(unsigned char* tbs, int tbs_len, EVP_PKEY* pub,
                                              const external_ca_key& key)
    -> std::vector<std::uint8_t> {
    std::array<std::uint8_t, EVP_MAX_MD_SIZE> digest{};
    unsigned int digest_len = 0;
    const int ok = tbs_len > 0 ? EVP_Digest(tbs, static_cast<std::size_t>(tbs_len), digest.data(),
                                            &digest_len, external_digest(pub), nullptr)
                               : 0;
    OPENSSL_free(tbs);
    if (ok != 1) {
        throw_openssl_error("EVP_Digest(TBS) failed");
    }
    return key.sign(std::span<const std::uint8_t>(digest.data(), digest_len));
}

/// Signs `cert` through `key`, checking the result against `pub`.
inline void sign_cert_externally(X509* cert, EVP_PKEY* pub, EVP_PKEY* placeholder,
                                 const external_ca_key& key) {
    if (X509_sign(cert, placeholder, external_digest(pub)) == 0) {
        throw_openssl_error("X509_sign(placeholder) failed");
    }
    unsigned char* tbs = nullptr;
    const int tbs_len = i2d_re_X509_tbs(cert, &tbs);
    const auto sig = sign_tbs_externally(tbs, tbs_len, pub, key);
    const ASN1_BIT_STRING* field = nullptr;
    X509_get0_signature(&field, nullptr, cert);
    set_signature_bits(field, sig);
    if (X509_verify(cert, pub) != 1) {
        ERR_clear_error();
        throw std::invalid_argument(
            "external CA key: the signature does not verify against the CA certificate (is "
            "the key the certificate's?)");
    }
}

/// Signs `crl` through `key`, checking the result against `pub`.
inline void sign_crl_externally(X509_CRL* crl, EVP_PKEY* pub, EVP_PKEY* placeholder,
                                const external_ca_key& key) {
    if (X509_CRL_sign(crl, placeholder, external_digest(pub)) == 0) {
        throw_openssl_error("X509_CRL_sign(placeholder) failed");
    }
    unsigned char* tbs = nullptr;
    const int tbs_len = i2d_re_X509_CRL_tbs(crl, &tbs);
    const auto sig = sign_tbs_externally(tbs, tbs_len, pub, key);
    const ASN1_BIT_STRING* field = nullptr;
    X509_CRL_get0_signature(crl, &field, nullptr);
    set_signature_bits(field, sig);
    if (X509_CRL_verify(crl, pub) != 1) {
        ERR_clear_error();
        throw std::invalid_argument(
            "external CA key: the CRL signature does not verify against the CA certificate (is "
            "the key the certificate's?)");
    }
}

/// An unsigned self-signed CA certificate for `pubkey`.
[[nodiscard]] inline auto build_unsigned_root(const ca_options& options, EVP_PKEY* pubkey,
                                              const certificate_serial& serial) -> x509_ptr {
    x509_ptr cert(X509_new());
    if (!cert) {
        throw_openssl_error("X509_new(root) failed");
    }
    if (X509_set_version(cert.get(), 2) != 1) {
        throw_openssl_error("X509_set_version(root) failed");
    }
    set_certificate_serial(cert.get(), serial);
    // Backdated a minute: see leaf_certificate_options::not_before.
    auto now = std::chrono::system_clock::now();
    set_validity_window(cert.get(), now - std::chrono::minutes(1), now + options.validity);
    X509_NAME* name = X509_get_subject_name(cert.get());
    set_name(name, options.subject);
    if (X509_set_issuer_name(cert.get(), name) != 1) {
        throw_openssl_error("X509_set_issuer_name(root) failed");
    }
    if (X509_set_pubkey(cert.get(), pubkey) != 1) {
        throw_openssl_error("X509_set_pubkey(root) failed");
    }
    X509V3_CTX ctx;
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, cert.get(), cert.get(), nullptr, nullptr, 0);
    add_extension(cert.get(), &ctx, NID_basic_constraints, "critical,CA:TRUE");
    add_extension(cert.get(), &ctx, NID_key_usage, "critical,keyCertSign,cRLSign");
    add_extension(cert.get(), &ctx, NID_subject_key_identifier, "hash");
    return cert;
}

/// An unsigned subordinate CA certificate for `pubkey` named `subject`,
/// issued by `issuer_cert`: basicConstraints CA:TRUE with
/// `options.path_length`, keyCertSign and cRLSign, subject and authority key
/// identifiers, and `options.policy_oids` as certificatePolicies.
/// `options.subject` and `options.algorithm` are not used here.
[[nodiscard]] inline auto build_unsigned_intermediate(
    X509* issuer_cert, X509_NAME* subject, EVP_PKEY* pubkey, const intermediate_options& options,
    std::chrono::system_clock::time_point not_before,
    std::chrono::system_clock::time_point not_after, const certificate_serial& serial) -> x509_ptr {
    if (options.path_length < 0) {
        throw std::invalid_argument("certificate_authority: path_length must not be negative");
    }
    x509_ptr cert(X509_new());
    if (!cert) {
        throw_openssl_error("X509_new(intermediate) failed");
    }
    if (X509_set_version(cert.get(), 2) != 1) {
        throw_openssl_error("X509_set_version(intermediate) failed");
    }
    set_certificate_serial(cert.get(), serial);
    set_validity_window(cert.get(), not_before, not_after);
    if (X509_set_subject_name(cert.get(), subject) != 1) {
        throw_openssl_error("X509_set_subject_name(intermediate) failed");
    }
    if (X509_set_issuer_name(cert.get(), X509_get_subject_name(issuer_cert)) != 1) {
        throw_openssl_error("X509_set_issuer_name(intermediate) failed");
    }
    if (X509_set_pubkey(cert.get(), pubkey) != 1) {
        throw_openssl_error("X509_set_pubkey(intermediate) failed");
    }
    X509V3_CTX ctx;
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, issuer_cert, cert.get(), nullptr, nullptr, 0);
    add_extension(cert.get(), &ctx, NID_basic_constraints,
                  "critical,CA:TRUE,pathlen:" + std::to_string(options.path_length));
    add_extension(cert.get(), &ctx, NID_key_usage, "critical,keyCertSign,cRLSign");
    add_extension(cert.get(), &ctx, NID_subject_key_identifier, "hash");
    add_extension(cert.get(), &ctx, NID_authority_key_identifier, "keyid:always");
    add_certificate_policies(cert.get(), options.policy_oids);
    return cert;
}

/// Parses a PEM CSR and checks its self-signature. Throws
/// `std::invalid_argument` naming `who` when it does not parse, has no
/// public key, or its signature does not verify.
[[nodiscard]] inline auto parse_verified_csr(const std::string& csr_pem, const char* who)
    -> x509_req_ptr {
    auto bio = make_bio();
    BIO_write(bio.get(), csr_pem.data(), static_cast<int>(csr_pem.size()));
    x509_req_ptr req{PEM_read_bio_X509_REQ(bio.get(), nullptr, nullptr, nullptr)};
    if (!req) {
        ERR_clear_error();
        throw std::invalid_argument(std::string("certificate_authority::") + who +
                                    ": unparseable CSR PEM");
    }
    evp_pkey_ptr pubkey{X509_REQ_get_pubkey(req.get())};
    if (!pubkey) {
        ERR_clear_error();
        throw std::invalid_argument(std::string("certificate_authority::") + who +
                                    ": CSR has no public key");
    }
    if (X509_REQ_verify(req.get(), pubkey.get()) != 1) {
        ERR_clear_error();
        throw std::invalid_argument(std::string("certificate_authority::") + who +
                                    ": CSR self-signature does not verify");
    }
    return req;
}

/// An ASN1_TIME as time_t (UTC).
[[nodiscard]] inline auto asn1_time_to_time_t(const ASN1_TIME* time) -> std::time_t {
    std::tm tm{};
    if (ASN1_TIME_to_tm(time, &tm) != 1) {
        throw_openssl_error("ASN1_TIME_to_tm failed");
    }
    return timegm(&tm);
}

/// Parses every certificate in a PEM bundle, in order. Throws
/// `std::invalid_argument` naming `what` when a block does not parse.
[[nodiscard]] inline auto parse_pem_bundle(const std::string& pem, const char* what)
    -> std::vector<x509_ptr> {
    std::vector<x509_ptr> out;
    auto bio = make_bio();
    BIO_write(bio.get(), pem.data(), static_cast<int>(pem.size()));
    while (true) {
        x509_ptr cert{PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr)};
        if (!cert) {
            break;
        }
        out.push_back(std::move(cert));
    }
    // PEM_read_bio_X509 ends the bundle with "no start line"; anything else
    // is a malformed block.
    const auto err = ERR_peek_last_error();
    if (ERR_GET_LIB(err) == ERR_LIB_PEM && ERR_GET_REASON(err) == PEM_R_NO_START_LINE) {
        ERR_clear_error();
    } else if (err != 0) {
        ERR_clear_error();
        throw std::invalid_argument(std::string("certificate_authority: unparseable ") + what);
    }
    return out;
}

}  // namespace raft::testing::detail

namespace raft::testing {

/// Private implementation state for `certificate_authority`. Guards all
/// non-reentrant OpenSSL sequences with `_mutex` so construction and issuance are
/// safe to call concurrently on one instance.
struct certificate_authority::impl {
    /// The CA's private key, or only its public key when `external` signs.
    detail::evp_pkey_ptr ca_key;
    std::optional<external_ca_key> external;
    detail::evp_pkey_ptr placeholder;
    detail::x509_ptr ca_cert;
    std::string root_pem;
    /// The issuers of `ca_cert` up to the root, nearest first; empty for a
    /// root. Appended after `root_pem` in every chain this CA hands out.
    std::string issuer_chain_pem;

    mutable std::mutex mutex;

    std::set<certificate_serial> issued_serials;
    // Any width: a serial replayed through mark_revoked_externally() need not
    // be one this CA issued.
    std::vector<std::pair<certificate_serial, std::time_t>> revoked;

    explicit impl(const ca_options& options) {
        ca_key = detail::generate_key(options.algorithm);
        ca_cert = detail::build_unsigned_root(options, ca_key.get(), next_serial());
        if (X509_sign(ca_cert.get(), ca_key.get(), EVP_sha256()) == 0) {
            detail::throw_openssl_error("X509_sign(root) failed");
        }
        root_pem = detail::serialize_cert(ca_cert.get());
    }

    /// Builds around already-existing root CA material instead of generating a
    /// fresh root (`certificate_authority::from_existing`, Requirement 17.9).
    impl(std::string ca_cert_pem, std::string ca_key_pem) {
        auto cert_bio = detail::make_bio();
        BIO_write(cert_bio.get(), ca_cert_pem.data(), static_cast<int>(ca_cert_pem.size()));
        ca_cert.reset(PEM_read_bio_X509(cert_bio.get(), nullptr, nullptr, nullptr));
        if (!ca_cert) {
            throw std::invalid_argument(
                "certificate_authority::from_existing: unparseable CA certificate PEM");
        }

        auto key_bio = detail::make_bio();
        BIO_write(key_bio.get(), ca_key_pem.data(), static_cast<int>(ca_key_pem.size()));
        ca_key.reset(PEM_read_bio_PrivateKey(key_bio.get(), nullptr, nullptr, nullptr));
        if (!ca_key) {
            throw std::invalid_argument(
                "certificate_authority::from_existing: unparseable CA private key PEM");
        }

        if (X509_check_private_key(ca_cert.get(), ca_key.get()) != 1) {
            throw std::invalid_argument(
                "certificate_authority::from_existing: private key does not match certificate");
        }

        root_pem = detail::serialize_cert(ca_cert.get());
    }

    /// Builds around a root whose key signs elsewhere
    /// (`certificate_authority::from_external`): `ca_key` holds only the
    /// certificate's public key, for checking each signature.
    impl(const std::string& ca_cert_pem, external_ca_key key) : external(std::move(key)) {
        if (!external->sign) {
            throw std::invalid_argument("certificate_authority::from_external: no signer");
        }
        auto cert_bio = detail::make_bio();
        BIO_write(cert_bio.get(), ca_cert_pem.data(), static_cast<int>(ca_cert_pem.size()));
        ca_cert.reset(PEM_read_bio_X509(cert_bio.get(), nullptr, nullptr, nullptr));
        if (!ca_cert) {
            throw std::invalid_argument(
                "certificate_authority::from_external: unparseable CA certificate PEM");
        }
        ca_key.reset(X509_get_pubkey(ca_cert.get()));
        if (!ca_key) {
            throw std::invalid_argument(
                "certificate_authority::from_external: the CA certificate has no public key");
        }
        (void)detail::external_digest(ca_key.get());
        placeholder = detail::placeholder_key_for(ca_key.get());
        root_pem = detail::serialize_cert(ca_cert.get());
    }

    /// Makes this CA an intermediate under `chain_pem` (see
    /// `certificate_authority::from_existing`'s three-argument form).
    void set_issuer_chain(const std::string& chain_pem) {
        auto chain = detail::parse_pem_bundle(chain_pem, "issuer chain PEM");
        if (chain.empty()) {
            throw std::invalid_argument("certificate_authority: empty issuer chain");
        }
        if (X509_check_issued(chain.front().get(), ca_cert.get()) != X509_V_OK) {
            throw std::invalid_argument(
                "certificate_authority: the issuer chain's first certificate did not issue the "
                "CA certificate");
        }
        issuer_chain_pem.clear();
        for (const auto& cert : chain) {
            issuer_chain_pem += detail::serialize_cert(cert.get());
        }
    }

    [[nodiscard]] auto chain_suffix() const -> std::string { return root_pem + issuer_chain_pem; }

    /// Refuses a subordinate CA whose validity would end after this CA's.
    void check_within_own_validity(const intermediate_options& options) const {
        const auto not_after = options.not_before + options.validity;
        const auto own_end = detail::asn1_time_to_time_t(X509_get0_notAfter(ca_cert.get()));
        if (std::chrono::system_clock::to_time_t(not_after) > own_end) {
            throw std::invalid_argument(
                "certificate_authority: an intermediate's validity may not end after the issuing "
                "CA's");
        }
    }

    /// Signs and records a subordinate CA certificate for `pubkey`.
    [[nodiscard]] auto sign_intermediate(X509_NAME* subject, EVP_PKEY* pubkey,
                                         const intermediate_options& options) -> pem_material {
        check_within_own_validity(options);
        std::lock_guard<std::mutex> lock(mutex);
        auto serial = next_serial();
        auto cert = detail::build_unsigned_intermediate(
            ca_cert.get(), subject, pubkey, options, options.not_before,
            options.not_before + options.validity, serial);
        sign_cert(cert.get());

        pem_material out;
        out.certificate_pem = detail::serialize_cert(cert.get());
        out.chain_pem = out.certificate_pem + chain_suffix();
        out.serial = serial;
        issued_serials.insert(serial);
        return out;
    }

    [[nodiscard]] auto issue_intermediate(const intermediate_options& options) -> pem_material {
        check_within_own_validity(options);
        auto key = detail::generate_key(options.algorithm);
        auto subject = detail::build_name(options.subject);
        auto out = sign_intermediate(subject.get(), key.get(), options);
        out.private_key_pem = detail::serialize_key(key.get());
        return out;
    }

    [[nodiscard]] auto sign_intermediate_csr(const std::string& csr_pem,
                                             const intermediate_options& options) -> pem_material {
        auto req = detail::parse_verified_csr(csr_pem, "sign_intermediate_csr");
        detail::evp_pkey_ptr pubkey{X509_REQ_get_pubkey(req.get())};
        return sign_intermediate(X509_REQ_get_subject_name(req.get()), pubkey.get(), options);
    }

    /// Signs a finished certificate with the CA key, wherever it is.
    void sign_cert(X509* cert) const {
        if (external) {
            detail::sign_cert_externally(cert, ca_key.get(), placeholder.get(), *external);
        } else if (X509_sign(cert, ca_key.get(), EVP_sha256()) == 0) {
            detail::throw_openssl_error("X509_sign(leaf) failed");
        }
    }

    // Serials are random (see `detail::random_serial`), so they stay unique
    // across instances and processes — every ca_cluster_node replica signs
    // with the same root — without shared state. A repeat within this
    // instance is astronomically unlikely but would break `revoke()`'s lookup,
    // so it is drawn again. The root's serial is not recorded; it is never
    // revoked through this API. Callers other than the constructor hold `mutex`.
    // Always fits 64 bits (cloud-composite-node-ids Requirement 12.5).
    [[nodiscard]] auto next_serial() -> certificate_serial {
        auto serial = certificate_serial::from_u64(detail::random_serial());
        while (issued_serials.contains(serial)) {
            serial = certificate_serial::from_u64(detail::random_serial());
        }
        return serial;
    }

    [[nodiscard]] auto issue_with_window(leaf_certificate_options options,
                                         std::chrono::system_clock::time_point not_before,
                                         std::chrono::system_clock::time_point not_after)
        -> pem_material {
        std::lock_guard<std::mutex> lock(mutex);

        auto leaf_key = detail::generate_key(options.algorithm);
        auto serial = next_serial();
        auto subject_name = detail::build_name(options.subject);
        auto cert = detail::build_unsigned_leaf_cert(
            ca_cert.get(), subject_name.get(), leaf_key.get(), options.dns_names,
            options.ip_addresses, options.uri_names, options.server_auth, options.client_auth,
            not_before, not_after, serial, options.policy_oids);
        sign_cert(cert.get());

        pem_material out;
        out.certificate_pem = detail::serialize_cert(cert.get());
        out.private_key_pem = detail::serialize_key(leaf_key.get());
        out.chain_pem = out.certificate_pem + chain_suffix();
        out.serial = serial;

        issued_serials.insert(serial);
        return out;
    }

    auto revoke(const pem_material& cert) -> void {
        std::lock_guard<std::mutex> lock(mutex);
        if (issued_serials.find(cert.serial) == issued_serials.end()) {
            throw std::invalid_argument("certificate_authority::revoke: serial " +
                                        cert.serial.to_hex() + " was not issued by this instance");
        }
        revoked.emplace_back(cert.serial, std::time(nullptr));
    }

    // Records `serial` as revoked without requiring that this instance issued
    // it — for callers (ca_cluster_node) replaying revocation history from an
    // externally-persisted/replicated ledger into a signer reconstructed via
    // from_existing(), which has no `issued_serials` record of certificates
    // issued by a different (e.g. prior-term-leader) instance. Idempotent: a
    // serial already present in `revoked` is not duplicated.
    auto mark_revoked_externally(const certificate_serial& serial,
                                 std::chrono::system_clock::time_point revoked_at) -> void {
        std::lock_guard<std::mutex> lock(mutex);
        for (const auto& [existing_serial, _] : revoked) {
            if (existing_serial == serial) {
                return;
            }
        }
        revoked.emplace_back(serial, std::chrono::system_clock::to_time_t(revoked_at));
    }

    [[nodiscard]] auto sign_csr(const std::string& csr_pem, const csr_signing_options& options)
        -> pem_material {
        auto req = detail::parse_verified_csr(csr_pem, "sign_csr");
        detail::evp_pkey_ptr pubkey{X509_REQ_get_pubkey(req.get())};

        std::lock_guard<std::mutex> lock(mutex);

        auto serial = next_serial();
        auto now = std::chrono::system_clock::now();
        auto cert = detail::build_unsigned_leaf_cert(
            ca_cert.get(), X509_REQ_get_subject_name(req.get()), pubkey.get(), options.dns_names,
            options.ip_addresses, options.uri_names, options.server_auth, options.client_auth, now,
            now + options.validity, serial, options.policy_oids);
        sign_cert(cert.get());

        pem_material out;
        out.certificate_pem = detail::serialize_cert(cert.get());
        out.chain_pem = out.certificate_pem + chain_suffix();
        out.serial = serial;

        issued_serials.insert(serial);
        return out;
    }

    [[nodiscard]] auto crl_pem() const -> std::string {
        std::lock_guard<std::mutex> lock(mutex);

        detail::x509_crl_ptr crl{X509_CRL_new()};
        if (!crl) {
            detail::throw_openssl_error("X509_CRL_new failed");
        }
        if (X509_CRL_set_version(crl.get(), 1) != 1) {
            detail::throw_openssl_error("X509_CRL_set_version failed");
        }
        if (X509_CRL_set_issuer_name(crl.get(), X509_get_subject_name(ca_cert.get())) != 1) {
            detail::throw_openssl_error("X509_CRL_set_issuer_name failed");
        }

        for (const auto& [serial, revoked_at] : revoked) {
            X509_REVOKED* rev = X509_REVOKED_new();
            if (rev == nullptr) {
                detail::throw_openssl_error("X509_REVOKED_new failed");
            }
            // X509_REVOKED_set_serialNumber copies the integer.
            auto serial_asn1 = serial_to_asn1(serial);
            X509_REVOKED_set_serialNumber(rev, serial_asn1.get());
            ASN1_TIME* rev_date = ASN1_TIME_set(nullptr, revoked_at);
            X509_REVOKED_set_revocationDate(rev, rev_date);
            ASN1_TIME_free(rev_date);
            // X509_CRL_add0_revoked takes ownership of `rev`.
            X509_CRL_add0_revoked(crl.get(), rev);
        }

        time_t now = std::time(nullptr);
        time_t next = now + std::chrono::seconds(std::chrono::hours(24)).count();
        ASN1_TIME* last_update = ASN1_TIME_set(nullptr, now);
        ASN1_TIME* next_update = ASN1_TIME_set(nullptr, next);
        X509_CRL_set1_lastUpdate(crl.get(), last_update);
        X509_CRL_set1_nextUpdate(crl.get(), next_update);
        ASN1_TIME_free(last_update);
        ASN1_TIME_free(next_update);

        X509_CRL_sort(crl.get());
        if (external) {
            detail::sign_crl_externally(crl.get(), ca_key.get(), placeholder.get(), *external);
        } else if (X509_CRL_sign(crl.get(), ca_key.get(), EVP_sha256()) == 0) {
            detail::throw_openssl_error("X509_CRL_sign failed");
        }

        return detail::serialize_crl(crl.get());
    }
};

}  // namespace raft::testing
