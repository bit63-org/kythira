// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// Test support for the EC2 tests that sign or check antikythera frames:
// the RFC 8032 section 7.1 Ed25519 test keys antikythera's vectors use, a
// signer that signs like the controller (pure Ed25519, raw 32-byte secret)
// through kythira::ec2::ed25519_key, and a verifier holding controller keys
// by key_id, standing in for hull's SignatureVerifier, which kythira does
// not link. Only built under KYTHIRA_EC2_FLEET (it includes helm's mailbox
// codec, which needs std::expected).

#include <kythira/ec2/ec2_ed25519.hpp>

#include "helm/mailbox.hpp"
#include "proto/codec.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace kythira::ec2::test {

inline constexpr unsigned unit_timeout_seconds = 120;

// RFC 8032 7.1 TEST 1 and TEST 2 keys.
inline constexpr std::string_view rfc_test1_secret =
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
inline constexpr std::string_view rfc_test1_public =
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
inline constexpr std::string_view rfc_test2_secret =
    "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb";
inline constexpr std::string_view rfc_test2_public =
    "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";

inline auto from_hex(std::string_view hex) -> std::vector<std::byte> {
    const auto nibble = [](char c) -> unsigned {
        if (c >= '0' && c <= '9') {
            return static_cast<unsigned>(c - '0');
        }
        if (c >= 'a' && c <= 'f') {
            return static_cast<unsigned>(c - 'a' + 10);
        }
        throw std::invalid_argument("bad hex digit");
    };
    if (hex.size() % 2 != 0) {
        throw std::invalid_argument("odd hex length");
    }
    std::vector<std::byte> out;
    out.reserve(hex.size() / 2);
    for (std::size_t i = 0; i < hex.size(); i += 2) {
        out.push_back(static_cast<std::byte>((nibble(hex[i]) << 4U) | nibble(hex[i + 1])));
    }
    return out;
}

template<std::size_t N> auto fixed(std::string_view hex) -> std::array<std::byte, N> {
    auto v = fixed_from_hex<N>(hex);
    if (!v) {
        throw std::invalid_argument("bad fixed-size hex");
    }
    return *v;
}

// Signs like the controller does.
class TestSigner {
public:
    explicit TestSigner(std::string_view secret_hex)
        : _key{*ed25519_key::from_secret(fixed<k_ed25519_secret_size>(secret_hex))} {}

    [[nodiscard]] auto sign(std::span<const std::byte> message) const -> ed25519_signature {
        auto sig = _key.sign(message);
        if (!sig) {
            throw std::runtime_error("Ed25519 sign failed");
        }
        return *sig;
    }

    // Encodes a command slot and signs its bytes [0x00, 0xC0).
    [[nodiscard]] auto signed_slot(const ak::helm::mailbox::Header& header,
                                   std::span<const std::byte> body) const
        -> ak::helm::mailbox::Slot {
        const std::array<std::byte, ak::helm::mailbox::signature_size> blank{};
        auto slot = ak::helm::mailbox::encode(header, body, blank);
        if (!slot) {
            throw std::runtime_error("mailbox::encode failed");
        }
        const auto sig =
            sign(std::span<const std::byte>{*slot}.first<ak::helm::mailbox::signature_offset>());
        std::ranges::copy(sig, slot->begin() + ak::helm::mailbox::signature_offset);
        return *slot;
    }

private:
    ed25519_key _key;
};

// What hull's SignatureVerifier answers, enough for the vector tests:
// verify() returns an optional that has a value when the signature verifies
// under the key `key_id` names.
class Verifier {
public:
    auto add(std::uint16_t key_id, std::string_view public_hex) -> void {
        _keys[key_id] = fixed<k_ed25519_public_size>(public_hex);
    }

    [[nodiscard]] auto verify(std::span<const std::byte> message,
                              std::span<const std::byte> signature, std::uint16_t key_id) const
        -> std::optional<bool> {
        const auto it = _keys.find(key_id);
        if (it == _keys.end() || !ed25519_verify(it->second, message, signature)) {
            return std::nullopt;
        }
        return true;
    }

    // A command slot: its bytes [0x00, 0xC0) under the key the header names.
    [[nodiscard]] auto verify_slot(std::span<const std::byte, ak::helm::mailbox::slot_size> slot,
                                   std::uint16_t key_id) const -> std::optional<bool> {
        return verify(slot.first<ak::helm::mailbox::signature_offset>(),
                      slot.subspan<ak::helm::mailbox::signature_offset>(), key_id);
    }

private:
    std::map<std::uint16_t, ed25519_public> _keys;
};

}  // namespace kythira::ec2::test
