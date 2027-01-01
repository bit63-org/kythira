// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file layer_revocation.hpp
/// @brief The certificates a layer's CA has revoked, read from a CRL file
///        that the operator (or the CA's publisher) replaces while the node
///        runs (.kiro/specs/kinesis-independent-layers/ task 3,
///        Requirement 7.5).
///
/// `layer_route_guard`'s `revoked` hook and a Raft listener's peer binding
/// both ask "is this serial revoked?". A `revocation_list` answers from the
/// PEM CRLs in one file, each of which must be signed by a certificate in
/// the CA bundle the node already trusts for its peers, so a file an
/// attacker could write names nothing the CA did not. The file is read at
/// start (a missing, unreadable, unsigned or malformed file refuses the
/// start) and again whenever its stamp (mtime, inode, size) changes,
/// checked at most once per `recheck`. A later read that fails keeps the
/// list from the last good read and reports why: a CRL being rewritten in
/// place must not unrevoke everything for a moment, and it must not
/// revoke every caller either.
///
/// Serial numbers are compared as `https::detail::serial_hex` writes them
/// (lower-case hex of the serial's big-endian bytes), which is what the
/// HTTPS server puts in `request_context::client_serial_hex`.

#include <raft/file_stamp.hpp>

#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <cctype>
#include <chrono>
#include <cstddef>
#include <fstream>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace kythira::layers {

namespace revocation_detail {

/// `serial` as lower-case hex, the way `https::detail::serial_hex` writes a
/// certificate's.
[[nodiscard]] inline auto serial_text(const ASN1_INTEGER* serial) -> std::string {
    BIGNUM* bn = ASN1_INTEGER_to_BN(serial, nullptr);
    if (bn == nullptr) {
        return {};
    }
    char* hex = BN_bn2hex(bn);
    std::string out = hex != nullptr ? hex : "";
    OPENSSL_free(hex);
    BN_free(bn);
    for (auto& c : out) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return out;
}

/// Every certificate in a PEM bundle.
[[nodiscard]] inline auto read_certificates(std::string_view pem)
    -> std::vector<std::unique_ptr<X509, decltype(&X509_free)>> {
    std::vector<std::unique_ptr<X509, decltype(&X509_free)>> out;
    BIO* bio = BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()));
    if (bio == nullptr) {
        return out;
    }
    while (X509* cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr)) {
        out.emplace_back(cert, &X509_free);
    }
    BIO_free(bio);
    return out;
}

[[nodiscard]] inline auto read_file(const std::string& path) -> std::optional<std::string> {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return std::nullopt;
    }
    std::ostringstream contents;
    contents << in.rdbuf();
    return contents.str();
}

}  // namespace revocation_detail

/// `revoked_serials`' answer: the serials, or why the file was refused.
/// (Not std::expected: clang 18 over libstdc++ 13, the static-analysis
/// setup, does not provide it.)
class revoked_serials_result {
public:
    revoked_serials_result(std::set<std::string> serials)  // NOLINT(google-explicit-constructor)
        : _v(std::move(serials)) {}
    [[nodiscard]] static auto refused(std::string why) -> revoked_serials_result {
        revoked_serials_result r{std::set<std::string>{}};
        r._v = std::move(why);
        return r;
    }

    [[nodiscard]] auto has_value() const -> bool { return _v.index() == 0; }
    explicit operator bool() const { return has_value(); }
    [[nodiscard]] auto operator*() -> std::set<std::string>& { return std::get<0>(_v); }
    [[nodiscard]] auto operator*() const -> const std::set<std::string>& { return std::get<0>(_v); }
    [[nodiscard]] auto operator->() const -> const std::set<std::string>* {
        return &std::get<0>(_v);
    }
    /// Empty when there are serials.
    [[nodiscard]] auto error() const -> std::string {
        return has_value() ? std::string() : std::get<1>(_v);
    }

private:
    std::variant<std::set<std::string>, std::string> _v;
};

/// The serials revoked by the CRLs in `crl_pem`, each of which must be
/// signed by one of the certificates in `ca_pem`. An error names the first
/// CRL that is not, or says there is none: an empty file is a mistake (a
/// CA with nothing revoked still publishes a CRL), not "nothing revoked".
[[nodiscard]] inline auto revoked_serials(std::string_view crl_pem, std::string_view ca_pem)
    -> revoked_serials_result {
    const auto cas = revocation_detail::read_certificates(ca_pem);
    if (cas.empty()) {
        return revoked_serials_result::refused(std::string("the CA bundle holds no certificate"));
    }
    BIO* bio = BIO_new_mem_buf(crl_pem.data(), static_cast<int>(crl_pem.size()));
    if (bio == nullptr) {
        return revoked_serials_result::refused(std::string("out of memory"));
    }
    std::set<std::string> out;
    std::size_t crls = 0;
    std::optional<std::string> fault;
    while (X509_CRL* crl = PEM_read_bio_X509_CRL(bio, nullptr, nullptr, nullptr)) {
        ++crls;
        bool signed_by_ca = false;
        for (const auto& ca : cas) {
            EVP_PKEY* key = X509_get0_pubkey(ca.get());
            if (key != nullptr &&
                X509_NAME_cmp(X509_CRL_get_issuer(crl), X509_get_subject_name(ca.get())) == 0 &&
                X509_CRL_verify(crl, key) == 1) {
                signed_by_ca = true;
                break;
            }
        }
        if (!signed_by_ca) {
            fault =
                "CRL " + std::to_string(crls) + " is not signed by a certificate in the CA bundle";
            X509_CRL_free(crl);
            break;
        }
        STACK_OF(X509_REVOKED)* entries = X509_CRL_get_REVOKED(crl);
        for (int i = 0; i < sk_X509_REVOKED_num(entries); ++i) {
            const X509_REVOKED* entry = sk_X509_REVOKED_value(entries, i);
            auto serial = revocation_detail::serial_text(X509_REVOKED_get0_serialNumber(entry));
            if (!serial.empty()) {
                out.insert(std::move(serial));
            }
        }
        X509_CRL_free(crl);
    }
    BIO_free(bio);
    if (fault) {
        return revoked_serials_result::refused(std::move(*fault));
    }
    if (crls == 0) {
        return revoked_serials_result::refused(std::string("holds no PEM CRL"));
    }
    return out;
}

/// The serial of `cert` as `revoked_serials` lists it; empty for null.
[[nodiscard]] inline auto certificate_serial(X509* cert) -> std::string {
    return cert == nullptr ? std::string()
                           : revocation_detail::serial_text(X509_get0_serialNumber(cert));
}

/// A CRL file, re-read when it changes (see the file comment).
class revocation_list {
public:
    using warn_fn = std::function<void(const std::string&)>;

    /// Reads `path`; throws `std::invalid_argument` naming the fault when
    /// it cannot be read or its CRLs are not all signed by `ca_pem`.
    revocation_list(std::string path, std::string ca_pem,
                    std::chrono::milliseconds recheck = std::chrono::seconds{1}, warn_fn warn = {})
        : _path(std::move(path)),
          _ca_pem(std::move(ca_pem)),
          _recheck(recheck),
          _warn(std::move(warn)) {
        if (auto fault = load()) {
            throw std::invalid_argument(_path + ": " + *fault);
        }
    }

    /// Whether the certificate with this serial has been revoked, by the
    /// list as the file says now (re-read if it changed since the last
    /// check more than `recheck` ago).
    [[nodiscard]] auto revoked(std::string_view serial_hex) const -> bool {
        const std::scoped_lock lock(_mu);
        refresh_locked();
        return _serials.contains(std::string(serial_hex));
    }

    [[nodiscard]] auto revoked(X509* cert) const -> bool {
        return cert != nullptr && revoked(certificate_serial(cert));
    }

    /// How many serials the list holds now.
    [[nodiscard]] auto size() const -> std::size_t {
        const std::scoped_lock lock(_mu);
        refresh_locked();
        return _serials.size();
    }

    /// Reads the file now, whatever its stamp; false (and the old list
    /// kept) when the read failed.
    auto reload() -> bool {
        const std::scoped_lock lock(_mu);
        if (auto fault = load()) {
            report(*fault);
            return false;
        }
        return true;
    }

    [[nodiscard]] auto path() const -> const std::string& { return _path; }

private:
    /// Reads the file into `_serials`; the fault when it could not, with
    /// `_serials` untouched.
    auto load() const -> std::optional<std::string> {
        _checked = std::chrono::steady_clock::now();
        // Taken before the read, so a write landing mid-read moves the
        // stamp past the one recorded and the next check reads again.
        const auto stamp = file_stamp_of(_path);
        const auto text = revocation_detail::read_file(_path);
        if (!text) {
            return std::string("cannot read the file");
        }
        auto serials = revoked_serials(*text, _ca_pem);
        if (!serials) {
            return serials.error();
        }
        _serials = std::move(*serials);
        _stamp = stamp;
        return std::nullopt;
    }

    void refresh_locked() const {
        const auto now = std::chrono::steady_clock::now();
        if (now - _checked < _recheck) {
            return;
        }
        _checked = now;
        const auto stamp = file_stamp_of(_path);
        // A file already refused at this stamp is reported once, not on
        // every check until it is fixed.
        if (stamp == _stamp || (_refused && *_refused == stamp)) {
            return;
        }
        if (auto fault = load()) {
            _refused.emplace(stamp);
            report(*fault);
        } else {
            _refused.reset();
        }
    }

    void report(const std::string& fault) const {
        if (_warn) {
            _warn("revocation list " + _path + ": " + fault + "; keeping the last good list");
        }
    }

    std::string _path;
    std::string _ca_pem;
    std::chrono::milliseconds _recheck;
    warn_fn _warn;
    mutable std::mutex _mu;
    mutable std::set<std::string> _serials;
    mutable std::optional<file_stamp> _stamp;
    /// The stamp of the last file refused (itself nullopt for a missing
    /// file), while nothing good has been read since.
    mutable std::optional<std::optional<file_stamp>> _refused;
    mutable std::chrono::steady_clock::time_point _checked;
};

}  // namespace kythira::layers
