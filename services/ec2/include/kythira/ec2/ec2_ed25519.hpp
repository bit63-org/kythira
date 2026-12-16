// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_ed25519.hpp
/// @brief Pure Ed25519 (RFC 8032) through OpenSSL: a signing key from a raw
///        32-byte secret, and verification under a raw 32-byte public key
///        (`.kiro/specs/ec2-compatible-api/` tasks 1 and 6).
///
/// Every command and frame the controller sends is signed with Ed25519
/// (antikythera controller-interface Requirement 1.1). In production the
/// signature comes from Kythira KMS (`ECC_NIST_EDWARDS25519`) or the
/// virtual HSM; this is the local form, used by the virtual-key signer of
/// task 6, by the simulated backend to check what the controller sends, and
/// by the tests that reproduce antikythera's signing vectors. Ed25519 is
/// deterministic, so a frame re-signed after a leader change has the same
/// bytes (design "Only the data layer signs, and signs before it sends").
///
/// No `std::expected`: this header is used by targets that build on every
/// toolchain.

#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <memory>
#include <optional>
#include <span>
#include <string_view>

namespace kythira::ec2 {

inline constexpr std::size_t k_ed25519_secret_size = 32;
inline constexpr std::size_t k_ed25519_public_size = 32;
inline constexpr std::size_t k_ed25519_signature_size = 64;

using ed25519_secret = std::array<std::byte, k_ed25519_secret_size>;
using ed25519_public = std::array<std::byte, k_ed25519_public_size>;
using ed25519_signature = std::array<std::byte, k_ed25519_signature_size>;

namespace detail {

struct evp_pkey_free {
    auto operator()(EVP_PKEY* k) const noexcept -> void { EVP_PKEY_free(k); }
};
struct evp_md_ctx_free {
    auto operator()(EVP_MD_CTX* c) const noexcept -> void { EVP_MD_CTX_free(c); }
};
using evp_pkey_ptr = std::unique_ptr<EVP_PKEY, evp_pkey_free>;
using evp_md_ctx_ptr = std::unique_ptr<EVP_MD_CTX, evp_md_ctx_free>;

[[nodiscard]] inline auto as_uchar(std::span<const std::byte> b) -> const unsigned char* {
    return reinterpret_cast<const unsigned char*>(b.data());
}

}  // namespace detail

/// An Ed25519 signing key held in memory.
class ed25519_key {
public:
    /// The key for a raw RFC 8032 secret, or nullopt if OpenSSL refuses it.
    [[nodiscard]] static auto from_secret(std::span<const std::byte, k_ed25519_secret_size> secret)
        -> std::optional<ed25519_key> {
        detail::evp_pkey_ptr k{EVP_PKEY_new_raw_private_key(
            EVP_PKEY_ED25519, nullptr, detail::as_uchar(secret), secret.size())};
        if (!k) {
            return std::nullopt;
        }
        return ed25519_key{std::move(k)};
    }

    /// The matching public key.
    [[nodiscard]] auto public_key() const -> ed25519_public {
        ed25519_public out{};
        std::size_t len = out.size();
        EVP_PKEY_get_raw_public_key(_key.get(), reinterpret_cast<unsigned char*>(out.data()), &len);
        return out;
    }

    /// Signs `message`; nullopt only if OpenSSL fails.
    [[nodiscard]] auto sign(std::span<const std::byte> message) const
        -> std::optional<ed25519_signature> {
        const detail::evp_md_ctx_ptr ctx{EVP_MD_CTX_new()};
        ed25519_signature sig{};
        std::size_t len = sig.size();
        if (!ctx || EVP_DigestSignInit(ctx.get(), nullptr, nullptr, nullptr, _key.get()) != 1 ||
            EVP_DigestSign(ctx.get(), reinterpret_cast<unsigned char*>(sig.data()), &len,
                           detail::as_uchar(message), message.size()) != 1 ||
            len != sig.size()) {
            return std::nullopt;
        }
        return sig;
    }

private:
    explicit ed25519_key(detail::evp_pkey_ptr k) : _key{std::move(k)} {}
    detail::evp_pkey_ptr _key;
};

/// True when `signature` is a valid Ed25519 signature of `message` under
/// `public_key`.
[[nodiscard]] inline auto ed25519_verify(std::span<const std::byte, k_ed25519_public_size> key,
                                         std::span<const std::byte> message,
                                         std::span<const std::byte> signature) -> bool {
    if (signature.size() != k_ed25519_signature_size) {
        return false;
    }
    const detail::evp_pkey_ptr k{
        EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, detail::as_uchar(key), key.size())};
    const detail::evp_md_ctx_ptr ctx{EVP_MD_CTX_new()};
    return k && ctx && EVP_DigestVerifyInit(ctx.get(), nullptr, nullptr, nullptr, k.get()) == 1 &&
           EVP_DigestVerify(ctx.get(), detail::as_uchar(signature), signature.size(),
                            detail::as_uchar(message), message.size()) == 1;
}

/// Decodes lower-case or upper-case hex into exactly `N` bytes, or nullopt.
template<std::size_t N>
[[nodiscard]] inline auto fixed_from_hex(std::string_view hex)
    -> std::optional<std::array<std::byte, N>> {
    if (hex.size() != 2 * N) {
        return std::nullopt;
    }
    const auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') {
            return c - '0';
        }
        if (c >= 'a' && c <= 'f') {
            return c - 'a' + 10;
        }
        if (c >= 'A' && c <= 'F') {
            return c - 'A' + 10;
        }
        return -1;
    };
    std::array<std::byte, N> out{};
    for (std::size_t i = 0; i < N; ++i) {
        const int hi = nibble(hex[2 * i]);
        const int lo = nibble(hex[(2 * i) + 1]);
        if (hi < 0 || lo < 0) {
            return std::nullopt;
        }
        out[i] = static_cast<std::byte>((hi << 4) | lo);
    }
    return out;
}

}  // namespace kythira::ec2
