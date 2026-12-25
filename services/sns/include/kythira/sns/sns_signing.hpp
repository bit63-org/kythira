// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file sns_signing.hpp
/// @brief Message signatures (`.kiro/specs/sns-compatible-notifications/`
///        task 7, design "Signatures", Requirements 7.1-7.3).
///
/// SNS signs every JSON document it delivers. The string to sign is the
/// document's members, `Name\nvalue\n` each, in a fixed order:
///
/// - Notification: Message, MessageId, Subject (when present), Timestamp,
///   TopicArn, Type;
/// - SubscriptionConfirmation and UnsubscribeConfirmation: Message,
///   MessageId, SubscribeURL, Timestamp, Token, TopicArn, Type.
///
/// Signature version 1 is SHA1withRSA and version 2 SHA256withRSA, chosen
/// by the topic's `SignatureVersion` attribute (1 unless set), base64. The
/// verifier fetches the PEM certificate at `SigningCertURL`. The recorded
/// real SNS deliveries (`tests/evidence/deliveries/`) verify through
/// `verify_signature` here, which pins the string to sign.
///
/// A `signing_keyring` holds the cluster's keys. The newest is current and
/// signs; adding one retires the previous after an overlap, long enough for
/// every retry of a message it signed to end (24 days by default, past the
/// managed endpoints' 23-day schedule), and until then its certificate is
/// still served (Requirement 7.3). Certificates are served at
/// `<cert base>SimpleNotificationService-<id>.pem`, `<id>` being the first
/// 32 hex digits of the certificate's SHA-256, through the front end's
/// public route (`sns_front_end.hpp`), and the base is configurable, since
/// AWS's validators accept only `sns.<region>.amazonaws.com` (Requirement
/// 7.2; doc/signatures.md shows how to point each SDK at a Kythira host).
///
/// `signing_key::generate` makes an RSA 2048 key and a self-signed
/// certificate. Sealing the key at bootstrap and sharing it across the
/// cluster belong to the daemon's roles (task 9); the keyring only takes
/// PEM in and out.

#include <kythira/sns/sns_delivery.hpp>
#include <kythira/sns/sns_delivery_format.hpp>
#include <kythira/sns/sns_front_end.hpp>
#include <kythira/sns/sns_query.hpp>
#include <kythira/sns/sns_topic_state_machine.hpp>

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <ranges>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::sns {

/// The overlap a retired key's certificate stays served for.
inline constexpr std::int64_t k_default_key_overlap_ms = std::int64_t{24} * 24 * 60 * 60 * 1000;

// ---- strings to sign ------------------------------------------------------

namespace signing_detail {

inline auto member(std::string& out, std::string_view name, std::string_view value) -> void {
    out += name;
    out += '\n';
    out += value;
    out += '\n';
}

}  // namespace signing_detail

[[nodiscard]] inline auto string_to_sign(const notification_fields& f) -> std::string {
    std::string out;
    signing_detail::member(out, "Message", f._message);
    signing_detail::member(out, "MessageId", f._message_id);
    if (f._subject) {
        signing_detail::member(out, "Subject", *f._subject);
    }
    signing_detail::member(out, "Timestamp", sns_timestamp(f._timestamp_ms));
    signing_detail::member(out, "TopicArn", f._topic_arn);
    signing_detail::member(out, "Type", "Notification");
    return out;
}

[[nodiscard]] inline auto string_to_sign(const confirmation_fields& f) -> std::string {
    std::string out;
    signing_detail::member(out, "Message", f._message);
    signing_detail::member(out, "MessageId", f._message_id);
    signing_detail::member(out, "SubscribeURL", f._subscribe_url);
    signing_detail::member(out, "Timestamp", sns_timestamp(f._timestamp_ms));
    signing_detail::member(out, "Token", f._token);
    signing_detail::member(out, "TopicArn", f._topic_arn);
    signing_detail::member(out, "Type", f._type);
    return out;
}

/// The topic's signature version: "2" when its `SignatureVersion` says so,
/// else "1".
[[nodiscard]] inline auto signature_version_of(const topic_record& t) -> std::string {
    const auto it = t._attributes.find("SignatureVersion");
    return it != t._attributes.end() && it->second == "2" ? "2" : "1";
}

// ---- OpenSSL helpers ------------------------------------------------------

namespace signing_detail {

struct pkey_free {
    void operator()(EVP_PKEY* p) const { EVP_PKEY_free(p); }
};
struct x509_free {
    void operator()(X509* p) const { X509_free(p); }
};
struct bio_free {
    void operator()(BIO* p) const { BIO_free(p); }
};
struct md_ctx_free {
    void operator()(EVP_MD_CTX* p) const { EVP_MD_CTX_free(p); }
};
using pkey_ptr = std::unique_ptr<EVP_PKEY, pkey_free>;
using x509_ptr = std::unique_ptr<X509, x509_free>;
using bio_ptr = std::unique_ptr<BIO, bio_free>;

[[noreturn]] inline void fail(const char* what) {
    throw std::runtime_error(std::string("sns signing: ") + what);
}

[[nodiscard]] inline auto bio_text(BIO* b) -> std::string {
    char* data = nullptr;
    const auto n = BIO_get_mem_data(b, &data);
    return n > 0 ? std::string(data, static_cast<std::size_t>(n)) : std::string{};
}

[[nodiscard]] inline auto read_bio(std::string_view pem) -> bio_ptr {
    bio_ptr b(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
    if (!b) {
        fail("BIO_new_mem_buf");
    }
    return b;
}

[[nodiscard]] inline auto digest_for(std::string_view version) -> const EVP_MD* {
    if (version == "1") {
        return EVP_sha1();
    }
    if (version == "2") {
        return EVP_sha256();
    }
    return nullptr;
}

}  // namespace signing_detail

/// Whether `signature` (base64) is `version`'s signature of `data` by the
/// key of the PEM certificate `cert_pem`.
[[nodiscard]] inline auto verify_signature(std::string_view cert_pem, std::string_view data,
                                           std::string_view signature, std::string_view version)
    -> bool {
    using namespace signing_detail;
    const auto* md = digest_for(version);
    const auto raw = kythira::sns::base64_decode(signature);
    if (md == nullptr || !raw) {
        return false;
    }
    auto b = read_bio(cert_pem);
    x509_ptr cert(PEM_read_bio_X509(b.get(), nullptr, nullptr, nullptr));
    if (!cert) {
        return false;
    }
    pkey_ptr key(X509_get_pubkey(cert.get()));
    std::unique_ptr<EVP_MD_CTX, md_ctx_free> ctx(EVP_MD_CTX_new());
    if (!key || !ctx || EVP_DigestVerifyInit(ctx.get(), nullptr, md, nullptr, key.get()) != 1) {
        return false;
    }
    return EVP_DigestVerify(ctx.get(), reinterpret_cast<const unsigned char*>(raw->data()),
                            raw->size(), reinterpret_cast<const unsigned char*>(data.data()),
                            data.size()) == 1;
}

// ---- keys -----------------------------------------------------------------

class signing_key {
public:
    /// An RSA 2048 key with a self-signed certificate for `common_name`,
    /// valid from `now_s` for `valid_days`.
    [[nodiscard]] static auto generate(std::string_view common_name, std::int64_t now_s,
                                       int valid_days = 400) -> signing_key {
        using namespace signing_detail;
        pkey_ptr key(EVP_RSA_gen(2048));
        if (!key) {
            fail("EVP_RSA_gen");
        }
        x509_ptr cert(X509_new());
        if (!cert) {
            fail("X509_new");
        }
        std::array<unsigned char, 16> serial{};
        if (RAND_bytes(serial.data(), static_cast<int>(serial.size())) != 1) {
            fail("RAND_bytes");
        }
        serial[0] &= 0x7FU;
        BIGNUM* bn = BN_bin2bn(serial.data(), static_cast<int>(serial.size()), nullptr);
        ASN1_INTEGER* sn = X509_get_serialNumber(cert.get());
        BN_to_ASN1_INTEGER(bn, sn);
        BN_free(bn);
        X509_set_version(cert.get(), 2);
        ASN1_TIME_set(X509_getm_notBefore(cert.get()), static_cast<time_t>(now_s));
        ASN1_TIME_set(X509_getm_notAfter(cert.get()),
                      static_cast<time_t>(now_s + std::int64_t{valid_days} * 86400));
        X509_set_pubkey(cert.get(), key.get());
        X509_NAME* name = X509_get_subject_name(cert.get());
        const std::string cn(common_name);
        X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_UTF8,
                                   reinterpret_cast<const unsigned char*>(cn.c_str()), -1, -1, 0);
        X509_set_issuer_name(cert.get(), name);
        if (X509_sign(cert.get(), key.get(), EVP_sha256()) == 0) {
            fail("X509_sign");
        }
        return signing_key(std::move(key), std::move(cert));
    }

    /// From PEM, as the daemon stores it. Throws when either does not
    /// parse or they do not match.
    [[nodiscard]] static auto from_pem(std::string_view key_pem, std::string_view cert_pem)
        -> signing_key {
        using namespace signing_detail;
        auto kb = read_bio(key_pem);
        pkey_ptr key(PEM_read_bio_PrivateKey(kb.get(), nullptr, nullptr, nullptr));
        auto cb = read_bio(cert_pem);
        x509_ptr cert(PEM_read_bio_X509(cb.get(), nullptr, nullptr, nullptr));
        if (!key || !cert) {
            fail("cannot read the key or certificate PEM");
        }
        if (X509_check_private_key(cert.get(), key.get()) != 1) {
            fail("the certificate is not the key's");
        }
        return signing_key(std::move(key), std::move(cert));
    }

    [[nodiscard]] auto id() const -> const std::string& { return _id; }
    [[nodiscard]] auto certificate_pem() const -> const std::string& { return _cert_pem; }

    [[nodiscard]] auto private_key_pem() const -> std::string {
        using namespace signing_detail;
        bio_ptr b(BIO_new(BIO_s_mem()));
        if (!b || PEM_write_bio_PrivateKey(b.get(), _key.get(), nullptr, nullptr, 0, nullptr,
                                           nullptr) != 1) {
            fail("PEM_write_bio_PrivateKey");
        }
        return bio_text(b.get());
    }

    /// `version`'s signature of `data`, base64.
    [[nodiscard]] auto sign(std::string_view data, std::string_view version) const -> std::string {
        using namespace signing_detail;
        const auto* md = digest_for(version);
        if (md == nullptr) {
            fail("unknown signature version");
        }
        std::unique_ptr<EVP_MD_CTX, md_ctx_free> ctx(EVP_MD_CTX_new());
        if (!ctx || EVP_DigestSignInit(ctx.get(), nullptr, md, nullptr, _key.get()) != 1) {
            fail("EVP_DigestSignInit");
        }
        std::size_t n = 0;
        const auto* in = reinterpret_cast<const unsigned char*>(data.data());
        if (EVP_DigestSign(ctx.get(), nullptr, &n, in, data.size()) != 1) {
            fail("EVP_DigestSign");
        }
        std::string sig(n, '\0');
        if (EVP_DigestSign(ctx.get(), reinterpret_cast<unsigned char*>(sig.data()), &n, in,
                           data.size()) != 1) {
            fail("EVP_DigestSign");
        }
        sig.resize(n);
        return base64_encode(sig);
    }

private:
    signing_key(signing_detail::pkey_ptr key, signing_detail::x509_ptr cert)
        : _key(std::move(key)) {
        using namespace signing_detail;
        bio_ptr b(BIO_new(BIO_s_mem()));
        if (!b || PEM_write_bio_X509(b.get(), cert.get()) != 1) {
            fail("PEM_write_bio_X509");
        }
        _cert_pem = bio_text(b.get());
        std::array<unsigned char, EVP_MAX_MD_SIZE> md{};
        unsigned int len = 0;
        if (X509_digest(cert.get(), EVP_sha256(), md.data(), &len) != 1) {
            fail("X509_digest");
        }
        static constexpr std::string_view k_hex = "0123456789abcdef";
        for (unsigned i = 0; i < 16 && i < len; ++i) {
            _id.push_back(k_hex.at(md.at(i) >> 4U));
            _id.push_back(k_hex.at(md.at(i) & 0xFU));
        }
    }

    std::shared_ptr<EVP_PKEY> _key;
    std::string _cert_pem;
    std::string _id;
};

// ---- the keyring ----------------------------------------------------------

struct keyring_config {
    /// Where certificates are fetched from, with its trailing `/`: the
    /// gateway's public URL (`delivery_config::endpoint()` by default).
    std::string _cert_base_url{};
    std::int64_t _overlap_ms = k_default_key_overlap_ms;
    /// The clock `sign` compares a key's start against (Unix ms); the
    /// system clock when unset.
    std::function<std::int64_t()> _now_ms{};
};

class signing_keyring {
public:
    static constexpr std::string_view k_cert_prefix = "/SimpleNotificationService-";
    static constexpr std::string_view k_cert_suffix = ".pem";

    explicit signing_keyring(keyring_config config) : _config(std::move(config)) {}

    /// Makes `key` current. The key it replaces keeps being served until
    /// `now_ms + overlap`.
    auto add(signing_key key, std::int64_t now_ms) -> void { add(std::move(key), now_ms, now_ms); }

    /// Serves `key`'s certificate now and signs with it from `sign_from_ms`
    /// on, so every node serves a shared key before any signs with it
    /// (`sns_signing_share.hpp`). Until then the key before it signs; it
    /// keeps being served until `sign_from_ms + overlap`. A key already
    /// here (by id) is left as it is.
    auto add(signing_key key, std::int64_t now_ms, std::int64_t sign_from_ms) -> void {
        const std::scoped_lock lock(_mutex);
        for (const auto& e : _keys) {
            if (e._key.id() == key.id()) {
                return;
            }
        }
        if (!_keys.empty() && _keys.back()._retire_ms == 0) {
            _keys.back()._retire_ms = std::max(now_ms, sign_from_ms) + _config._overlap_ms;
        }
        _keys.push_back({std::move(key), 0, sign_from_ms});
    }

    /// Whether a key with this id is here.
    [[nodiscard]] auto contains(std::string_view id) const -> bool {
        const std::scoped_lock lock(_mutex);
        return std::ranges::any_of(_keys, [id](const entry& e) { return e._key.id() == id; });
    }

    /// Forgets keys whose overlap has passed.
    auto prune(std::int64_t now_ms) -> void {
        const std::scoped_lock lock(_mutex);
        std::erase_if(_keys, [now_ms](const entry& e) {
            return e._retire_ms != 0 && e._retire_ms <= now_ms;
        });
    }

    [[nodiscard]] auto empty() const -> bool {
        const std::scoped_lock lock(_mutex);
        return _keys.empty();
    }

    [[nodiscard]] auto certificate_url(std::string_view id) const -> std::string {
        return _config._cert_base_url + "SimpleNotificationService-" + std::string(id) + ".pem";
    }

    /// Whether a request path has the shape of a certificate's
    /// (`/SimpleNotificationService-<id>.pem`), whether or not this
    /// keyring holds it.
    [[nodiscard]] static auto names_certificate(std::string_view path) -> bool {
        return path.starts_with(k_cert_prefix) && path.ends_with(k_cert_suffix) &&
               path.size() > k_cert_prefix.size() + k_cert_suffix.size();
    }

    /// The certificate a request path names (`/SimpleNotificationService-
    /// <id>.pem`), for the front end's public route.
    [[nodiscard]] auto certificate_for_path(std::string_view path) const
        -> std::optional<std::string> {
        if (!names_certificate(path)) {
            return std::nullopt;
        }
        const auto id = path.substr(k_cert_prefix.size(),
                                    path.size() - k_cert_prefix.size() - k_cert_suffix.size());
        const std::scoped_lock lock(_mutex);
        for (const auto& e : _keys) {
            if (e._key.id() == id) {
                return e._key.certificate_pem();
            }
        }
        return std::nullopt;
    }

    /// The signature members for `data` with the current key; nullopt with
    /// no key.
    [[nodiscard]] auto sign(std::string_view data, std::string_view version) const
        -> std::optional<envelope_signature> {
        std::optional<signing_key> key;
        {
            const std::scoped_lock lock(_mutex);
            if (_keys.empty()) {
                return std::nullopt;
            }
            // The newest key that may sign yet; the oldest when none may
            // (a ring holding only keys not yet started still signs).
            const auto now = now_ms();
            key = _keys.front()._key;
            for (const auto& candidate : std::views::reverse(_keys)) {
                if (candidate._sign_from_ms <= now) {
                    key = candidate._key;
                    break;
                }
            }
        }
        return envelope_signature{std::string(version), key->sign(data, version),
                                  certificate_url(key->id())};
    }

    [[nodiscard]] auto sign(const topic_record& t, const notification_fields& f) const
        -> std::optional<envelope_signature> {
        return sign(string_to_sign(f), signature_version_of(t));
    }

    [[nodiscard]] auto sign(const topic_record& t, const confirmation_fields& f) const
        -> std::optional<envelope_signature> {
        return sign(string_to_sign(f), signature_version_of(t));
    }

private:
    struct entry {
        signing_key _key;
        /// 0 while current or not yet retired.
        std::int64_t _retire_ms = 0;
        /// When it starts signing (Unix ms).
        std::int64_t _sign_from_ms = 0;
    };

    [[nodiscard]] auto now_ms() const -> std::int64_t {
        if (_config._now_ms) {
            return _config._now_ms();
        }
        return std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::system_clock::now().time_since_epoch())
            .count();
    }

    keyring_config _config;
    mutable std::mutex _mutex;
    std::vector<entry> _keys;
};

/// Signs a delivery worker's documents with `ring`, which must outlive it.
inline auto use_keyring(delivery_config& c, const signing_keyring& ring) -> void {
    c._sign = [&ring](const topic_record& t, const notification_fields& f) {
        return ring.sign(t, f);
    };
    c._sign_confirmation = [&ring](const topic_record& t, const confirmation_fields& f) {
        return ring.sign(t, f);
    };
}

/// The front end's public route serving `ring`'s certificates.
[[nodiscard]] inline auto certificate_route(const signing_keyring& ring)
    -> std::function<std::optional<front_end_response>(const front_end_request&)> {
    return [&ring](const front_end_request& req) -> std::optional<front_end_response> {
        auto pem = ring.certificate_for_path(req._path);
        if (!pem) {
            return std::nullopt;
        }
        front_end_response r;
        r._headers = {{"Content-Type", "application/x-x509-ca-cert"}};
        r._body = std::move(*pem);
        return r;
    };
}

}  // namespace kythira::sns
