// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0
#pragma once

/// @file redis_migration_secrets.hpp
/// @brief Passwords for the other side of a migration, kept in the catalog
///        sealed under the cluster's KMS provider
///        (.kiro/specs/redis-migration-tooling/ task 11e, Requirement 10.2's
///        third form).
///
/// `KYTHIRA.MIGRATE SECRET SET <name> <value>` seals the value and stores
/// it in the catalog's migration section under `secret:<name>`, beside the
/// jobs (whose ids never take that form; the job store skips entries it
/// cannot decode). Jobs and the `migration` role then name it as
/// `SECRET <name>`, a reference like `PASSWORD-FILE`, and every worker that
/// resumes the job opens it again. The plain value is never stored or
/// logged.
///
/// A record is text: `1 <sealed unix ms> <key id> <wrapped key> <nonce>
/// <ciphertext+tag>`, each binary field in hex. The value is AES-256-GCM
/// under a fresh data key per seal, which the KMS provider wraps under the
/// configured key with the encryption context
/// `kythira:purpose=redis-migration-secret`, `kythira:secret=<name>`; the
/// name is also the cipher's additional data, so a record copied to
/// another name does not open.

#include <raft/kms_key_provider.hpp>

#include <openssl/crypto.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace kythira::redis_migration_secrets {

/// The catalog name (migration section) a secret is kept under.
inline constexpr std::string_view k_prefix = "secret:";

[[nodiscard]] inline auto catalog_name(std::string_view name) -> std::string {
    return std::string(k_prefix) + std::string(name);
}

/// A secret's name: 1-64 of A-Z a-z 0-9 `_` `-` `.`.
[[nodiscard]] inline auto valid_name(std::string_view name) -> bool {
    if (name.empty() || name.size() > 64) {
        return false;
    }
    for (const char c : name) {
        const bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                        (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
        if (!ok) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] inline auto context_for(std::string_view name) -> kms_provider::encryption_context {
    return {{"kythira:purpose", "redis-migration-secret"}, {"kythira:secret", std::string(name)}};
}

struct sealed {
    std::uint64_t _sealed_ms = 0;
    std::string _key_id;
    std::string _wrapped;
    std::string _nonce;
    std::string _ciphertext;  ///< ciphertext then tag
};

namespace detail {

[[nodiscard]] inline auto hex(std::string_view in) -> std::string {
    static constexpr std::string_view k_digits = "0123456789abcdef";
    std::string out;
    out.reserve(in.size() * 2);
    for (const char c : in) {
        const auto b = static_cast<unsigned char>(c);
        out.push_back(k_digits[b >> 4U]);
        out.push_back(k_digits[b & 0x0FU]);
    }
    return out;
}

[[nodiscard]] inline auto unhex(std::string_view in) -> std::optional<std::string> {
    if (in.size() % 2 != 0) {
        return std::nullopt;
    }
    const auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') {
            return c - '0';
        }
        if (c >= 'a' && c <= 'f') {
            return c - 'a' + 10;
        }
        return -1;
    };
    std::string out;
    out.reserve(in.size() / 2);
    for (std::size_t i = 0; i < in.size(); i += 2) {
        const int hi = nibble(in[i]);
        const int lo = nibble(in[i + 1]);
        if (hi < 0 || lo < 0) {
            return std::nullopt;
        }
        out.push_back(static_cast<char>((hi << 4) | lo));
    }
    return out;
}

}  // namespace detail

[[nodiscard]] inline auto encode(const sealed& s) -> std::string {
    return "1 " + std::to_string(s._sealed_ms) + " " + detail::hex(s._key_id) + " " +
           detail::hex(s._wrapped) + " " + detail::hex(s._nonce) + " " + detail::hex(s._ciphertext);
}

/// A catalog record back into its parts; nullopt for anything else.
[[nodiscard]] inline auto decode(std::string_view text) -> std::optional<sealed> {
    std::vector<std::string_view> f;
    while (!text.empty()) {
        const auto sp = text.find(' ');
        f.push_back(text.substr(0, sp));
        if (sp == std::string_view::npos) {
            break;
        }
        text.remove_prefix(sp + 1);
    }
    if (f.size() != 6 || f[0] != "1") {
        return std::nullopt;
    }
    sealed s;
    try {
        std::size_t used = 0;
        s._sealed_ms = std::stoull(std::string(f[1]), &used);
        if (used != f[1].size()) {
            return std::nullopt;
        }
    } catch (const std::exception&) {
        return std::nullopt;
    }
    auto key = detail::unhex(f[2]);
    auto wrapped = detail::unhex(f[3]);
    auto nonce = detail::unhex(f[4]);
    auto ct = detail::unhex(f[5]);
    if (!key || !wrapped || !nonce || !ct || key->empty() ||
        nonce->size() != kms_provider::detail::k_nonce_len ||
        ct->size() < kms_provider::detail::k_tag_len) {
        return std::nullopt;
    }
    s._key_id = std::move(*key);
    s._wrapped = std::move(*wrapped);
    s._nonce = std::move(*nonce);
    s._ciphertext = std::move(*ct);
    return s;
}

/// `value` sealed for `name` under `key_id`. Throws
/// `kms_provider::kms_error` when the provider refuses.
[[nodiscard]] inline auto seal(const kms_provider::key_provider& kms, const std::string& key_id,
                               std::string_view name, std::string_view value, std::uint64_t now_ms)
    -> sealed {
    auto key = kms.generate_data_key(key_id, context_for(name));
    sealed s;
    s._sealed_ms = now_ms;
    s._key_id = key._key_id.empty() ? key_id : key._key_id;
    s._wrapped = std::move(key._wrapped);
    std::array<unsigned char, kms_provider::detail::k_nonce_len> nonce{};
    kms_provider::detail::random_fill(nonce);
    s._nonce.assign(reinterpret_cast<const char*>(nonce.data()), nonce.size());
    std::vector<std::byte> out;
    kms_provider::detail::gcm_seal(key._plaintext, nonce, name,
                                   std::as_bytes(std::span(value.data(), value.size())), out);
    OPENSSL_cleanse(key._plaintext.data(), key._plaintext.size());
    s._ciphertext.assign(reinterpret_cast<const char*>(out.data()), out.size());
    return s;
}

/// The value `s` holds for `name`, or the reason it cannot be opened.
[[nodiscard]] inline auto open(const kms_provider::key_provider& kms, std::string_view name,
                               const sealed& s) -> std::variant<std::string, std::string> {
    kms_provider::data_key_bytes key{};
    try {
        key = kms.decrypt_data_key(s._key_id, s._wrapped, context_for(name));
    } catch (const std::exception& e) {
        return std::variant<std::string, std::string>(
            std::in_place_index<1>,
            "the KMS provider would not unwrap secret '" + std::string(name) + "': " + e.what());
    }
    const auto* nonce = reinterpret_cast<const unsigned char*>(s._nonce.data());
    auto plain = kms_provider::detail::gcm_open(
        key, std::span(nonce, s._nonce.size()), name,
        std::as_bytes(std::span(s._ciphertext.data(), s._ciphertext.size())));
    OPENSSL_cleanse(key.data(), key.size());
    if (!plain) {
        return std::variant<std::string, std::string>(
            std::in_place_index<1>, "secret '" + std::string(name) + "' does not open (altered?)");
    }
    std::string out(reinterpret_cast<const char*>(plain->data()), plain->size());
    OPENSSL_cleanse(plain->data(), plain->size());
    return std::variant<std::string, std::string>(std::in_place_index<0>, std::move(out));
}

}  // namespace kythira::redis_migration_secrets
