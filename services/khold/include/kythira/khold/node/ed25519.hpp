// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// Controller keys for khold_node (.kiro/specs/khold-block-service/ task 13,
// Requirements 6.3 and 16): the node verifies every VolumeLayout frame's
// Ed25519 signature under the controller key its key_id names before it
// applies the layout. Keys are raw 32-byte Ed25519 public keys, given as
// 64 hex digits or read from a file holding either the raw 32 bytes or
// the hex. KeySigner is for khold_testctl and tests: production layouts
// are signed by the EC2 module's controller.

#include <kythira/khold/khold_proto.hpp>

#include <proto/volume_op.hpp>

#include <openssl/evp.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace kythira::khold::node {

namespace proto = ak::proto;

inline constexpr std::size_t ed25519_key_size = 32;
using Ed25519PublicKey = std::array<std::byte, ed25519_key_size>;
using Ed25519Seed = std::array<std::byte, ed25519_key_size>;

namespace detail {
struct PkeyFree {
    auto operator()(EVP_PKEY* k) const noexcept -> void { EVP_PKEY_free(k); }
};
struct MdCtxFree {
    auto operator()(EVP_MD_CTX* c) const noexcept -> void { EVP_MD_CTX_free(c); }
};
using Pkey = std::unique_ptr<EVP_PKEY, PkeyFree>;
using MdCtx = std::unique_ptr<EVP_MD_CTX, MdCtxFree>;

[[nodiscard]] inline auto hex_value(char c) -> std::optional<std::uint8_t> {
    if (c >= '0' && c <= '9') {
        return static_cast<std::uint8_t>(c - '0');
    }
    if (c >= 'a' && c <= 'f') {
        return static_cast<std::uint8_t>(c - 'a' + 10);
    }
    if (c >= 'A' && c <= 'F') {
        return static_cast<std::uint8_t>(c - 'A' + 10);
    }
    return std::nullopt;
}
}  // namespace detail

// 64 hex digits (surrounding whitespace ignored) as a key.
[[nodiscard]] inline auto parse_key_hex(std::string_view text) -> std::optional<Ed25519PublicKey> {
    while (!text.empty() && (text.front() == ' ' || text.front() == '\n' || text.front() == '\t' ||
                             text.front() == '\r')) {
        text.remove_prefix(1);
    }
    while (!text.empty() && (text.back() == ' ' || text.back() == '\n' || text.back() == '\t' ||
                             text.back() == '\r')) {
        text.remove_suffix(1);
    }
    if (text.size() != ed25519_key_size * 2) {
        return std::nullopt;
    }
    Ed25519PublicKey k{};
    for (std::size_t i = 0; i < k.size(); ++i) {
        const auto hi = detail::hex_value(text[2 * i]);
        const auto lo = detail::hex_value(text[(2 * i) + 1]);
        if (!hi || !lo) {
            return std::nullopt;
        }
        k[i] = static_cast<std::byte>((*hi << 4U) | *lo);
    }
    return k;
}

// A key file: the raw 32 bytes, or 64 hex digits.
[[nodiscard]] inline auto read_key_file(const std::filesystem::path& p)
    -> std::optional<Ed25519PublicKey> {
    std::ifstream in{p, std::ios::binary};
    if (!in) {
        return std::nullopt;
    }
    const std::string bytes{std::istreambuf_iterator<char>{in}, std::istreambuf_iterator<char>{}};
    if (bytes.size() == ed25519_key_size) {
        Ed25519PublicKey k{};
        for (std::size_t i = 0; i < k.size(); ++i) {
            k[i] = static_cast<std::byte>(bytes[i]);
        }
        return k;
    }
    return parse_key_hex(bytes);
}

// The controller keys a node trusts, by key ID.
class KeyRing {
public:
    auto add(proto::KeyId id, const Ed25519PublicKey& key) -> bool {
        detail::Pkey pk{EVP_PKEY_new_raw_public_key(
            EVP_PKEY_ED25519, nullptr, reinterpret_cast<const unsigned char*>(key.data()),
            key.size())};
        if (!pk || id == proto::no_key_id) {
            return false;
        }
        _keys[id] = std::move(pk);
        return true;
    }
    [[nodiscard]] auto contains(proto::KeyId id) const -> bool { return _keys.contains(id); }
    [[nodiscard]] auto size() const -> std::size_t { return _keys.size(); }

    [[nodiscard]] auto verify(proto::KeyId id, std::span<const std::byte> message,
                              std::span<const std::byte> signature) const -> bool {
        const auto it = _keys.find(id);
        if (it == _keys.end() || signature.size() != proto::ed25519_signature_size) {
            return false;
        }
        detail::MdCtx ctx{EVP_MD_CTX_new()};
        if (!ctx ||
            EVP_DigestVerifyInit(ctx.get(), nullptr, nullptr, nullptr, it->second.get()) != 1) {
            return false;
        }
        return EVP_DigestVerify(ctx.get(), reinterpret_cast<const unsigned char*>(signature.data()),
                                signature.size(),
                                reinterpret_cast<const unsigned char*>(message.data()),
                                message.size()) == 1;
    }

    // A signed VolumeLayout frame: its signature checks under its key_id.
    [[nodiscard]] auto verify_layout(std::span<const std::byte> frame,
                                     const proto::VolumeLayout& decoded) const -> bool {
        if (frame.size() < proto::ed25519_signature_size) {
            return false;
        }
        return verify(decoded.key_id, proto::volume_layout_signed_bytes(frame),
                      frame.last(proto::ed25519_signature_size));
    }

    // A signed VolumeOp frame (task 27f): the same rule, over
    // volume_op_signed_bytes.
    [[nodiscard]] auto verify_volume_op(std::span<const std::byte> frame,
                                        const proto::VolumeOp& decoded) const -> bool {
        if (frame.size() < proto::ed25519_signature_size) {
            return false;
        }
        return verify(decoded.key_id, proto::volume_op_signed_bytes(frame),
                      frame.last(proto::ed25519_signature_size));
    }

private:
    std::map<proto::KeyId, detail::Pkey> _keys;
};

// Signs layouts with one controller key (khold_testctl, tests).
class KeySigner {
public:
    explicit KeySigner(const Ed25519Seed& seed)
        : _key{EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr,
                                            reinterpret_cast<const unsigned char*>(seed.data()),
                                            seed.size())} {}

    [[nodiscard]] auto valid() const -> bool { return _key != nullptr; }

    [[nodiscard]] auto public_key() const -> Ed25519PublicKey {
        Ed25519PublicKey k{};
        std::size_t n = k.size();
        if (_key) {
            EVP_PKEY_get_raw_public_key(_key.get(), reinterpret_cast<unsigned char*>(k.data()), &n);
        }
        return k;
    }

    [[nodiscard]] auto sign(std::span<const std::byte> message) const
        -> std::optional<std::array<std::byte, proto::ed25519_signature_size>> {
        std::array<std::byte, proto::ed25519_signature_size> sig{};
        detail::MdCtx ctx{EVP_MD_CTX_new()};
        std::size_t n = sig.size();
        if (!_key || !ctx ||
            EVP_DigestSignInit(ctx.get(), nullptr, nullptr, nullptr, _key.get()) != 1 ||
            EVP_DigestSign(ctx.get(), reinterpret_cast<unsigned char*>(sig.data()), &n,
                           reinterpret_cast<const unsigned char*>(message.data()),
                           message.size()) != 1 ||
            n != sig.size()) {
            return std::nullopt;
        }
        return sig;
    }

    // Encodes `l` and signs it: the frame ak-khold writes for the node.
    [[nodiscard]] auto sign_layout(const proto::VolumeLayout& l) const
        -> std::optional<std::vector<std::byte>> {
        auto frame = proto::encode_volume_layout(l);
        if (!frame) {
            return std::nullopt;
        }
        auto sig = sign(proto::volume_layout_signed_bytes(*frame));
        if (!sig) {
            return std::nullopt;
        }
        proto::set_volume_layout_signature(*frame, *sig);
        return std::move(*frame);
    }

    // Encodes `op` and signs it (khold_testctl's stand-in controller).
    [[nodiscard]] auto sign_volume_op(const proto::VolumeOp& op) const
        -> std::optional<std::vector<std::byte>> {
        auto frame = proto::encode_volume_op(op);
        if (!frame) {
            return std::nullopt;
        }
        auto sig = sign(proto::volume_op_signed_bytes(*frame));
        if (!sig) {
            return std::nullopt;
        }
        proto::set_volume_op_signature(*frame, *sig);
        return std::move(*frame);
    }

private:
    detail::Pkey _key;
};

}  // namespace kythira::khold::node
