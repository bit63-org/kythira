// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file sns_signing_share.hpp
/// @brief One message-signing key for every node, sealed in the topic state
///        (`.kiro/specs/sns-compatible-notifications/` task 9, Requirement
///        7.3).
///
/// A front end serves the certificate of the key a delivery node signs
/// with, so every front end and delivery node must hold the same keys.
/// `SNS_SIGNING_KEY_FILE` gives one to every node by hand; without it, a
/// cluster with a forward secret shares one through the topic group:
///
/// - The first node that finds no key generates one, seals it, and commits
///   it (`add_signing_key_command`). The command names how many keys were
///   ever added, so when several nodes start at once only one key goes in
///   and the others read it back.
/// - The key and certificate PEM are sealed with AES-256-GCM under a key
///   derived from `SNS_FORWARD_SECRET` (HMAC-SHA256 over a fixed label),
///   with the key id as associated data: the Raft log, the snapshots and
///   the data nodes' query answers never carry the private key in the
///   clear, and a sealed key cannot be passed off under another id.
/// - Each node adds every key in the state to its keyring, oldest first.
///   A key after the first starts signing `activation` after it was added,
///   so every node serves its certificate before any notification names it;
///   the key it replaces stays served for the keyring's overlap.
/// - With a rotation period, the node that sees the newest key reach that
///   age commits the next one (the same count check keeps it to one).

#include <kythira/sns/sns_codec.hpp>
#include <kythira/sns/sns_signing.hpp>
#include <kythira/sns/sns_topic_state_machine.hpp>

#include <raft/kms_key_provider.hpp>

#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <set>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::sns {

namespace signing_share_detail {

inline constexpr std::string_view k_label = "kythira/sns/signing-key/v1";

/// The sealing key: HMAC-SHA256 of the label under the forward secret.
[[nodiscard]] inline auto sealing_key(std::string_view secret) -> kms_provider::data_key_bytes {
    if (secret.empty()) {
        throw std::invalid_argument("sns: sharing the signing key needs SNS_FORWARD_SECRET");
    }
    kms_provider::data_key_bytes out{};
    unsigned int len = 0;
    if (HMAC(EVP_sha256(), secret.data(), static_cast<int>(secret.size()),
             reinterpret_cast<const unsigned char*>(k_label.data()), k_label.size(), out.data(),
             &len) == nullptr ||
        len != out.size()) {
        throw std::runtime_error("sns: deriving the signing key's sealing key failed");
    }
    return out;
}

[[nodiscard]] inline auto aad(std::string_view id) -> std::string {
    return std::string(k_label) + ":" + std::string(id);
}

}  // namespace signing_share_detail

/// `key` sealed for the topic state under `secret`.
[[nodiscard]] inline auto seal_signing_key(const signing_key& key, std::int64_t added_ms,
                                           std::string_view secret) -> shared_signing_key {
    namespace kd = kms_provider::detail;
    const auto sk = signing_share_detail::sealing_key(secret);
    codec::writer w;
    w.str(key.private_key_pem()).str(key.certificate_pem());
    const auto plain = w.take();
    std::array<unsigned char, kd::k_nonce_len> nonce{};
    kd::random_fill(nonce);
    shared_signing_key out;
    out._id = key.id();
    out._added_ms = added_ms;
    out._sealed.resize(nonce.size());
    for (std::size_t i = 0; i < nonce.size(); ++i) {
        out._sealed[i] = static_cast<std::byte>(nonce.at(i));
    }
    kd::gcm_seal(sk, nonce, signing_share_detail::aad(out._id), plain, out._sealed);
    return out;
}

/// The key a sealed entry holds; nullopt when it does not open under
/// `secret` (another cluster's, or altered) or is not the key its id names.
[[nodiscard]] inline auto open_signing_key(const shared_signing_key& k, std::string_view secret)
    -> std::optional<signing_key> {
    namespace kd = kms_provider::detail;
    if (k._sealed.size() < kd::k_nonce_len + kd::k_tag_len) {
        return std::nullopt;
    }
    const auto sk = signing_share_detail::sealing_key(secret);
    std::array<unsigned char, kd::k_nonce_len> nonce{};
    for (std::size_t i = 0; i < nonce.size(); ++i) {
        nonce.at(i) = static_cast<unsigned char>(k._sealed[i]);
    }
    const auto plain = kd::gcm_open(sk, nonce, signing_share_detail::aad(k._id),
                                    std::span<const std::byte>(k._sealed).subspan(kd::k_nonce_len));
    if (!plain) {
        return std::nullopt;
    }
    try {
        codec::reader r(*plain);
        const auto key_pem = r.str();
        const auto cert_pem = r.str();
        r.expect_end("signing key");
        auto key = signing_key::from_pem(key_pem, cert_pem);
        if (key.id() != k._id) {
            return std::nullopt;
        }
        return key;
    } catch (const std::exception&) {
        return std::nullopt;
    }
}

struct signing_share_config {
    /// `SNS_FORWARD_SECRET`.
    std::string _secret{};
    /// The certificates' common name.
    std::string _common_name{};
    /// How long a key signs before the next is made; 0 never rotates.
    std::int64_t _rotate_ms = 0;
    /// How long after it is added a key other than the first starts
    /// signing: well past the time every node takes to read it.
    std::int64_t _activation_ms = std::int64_t{60} * 1000;
};

/// Keeps a keyring in line with the shared keys in the topic state. Not
/// thread-safe: one thread calls `step`.
class signing_key_sync {
public:
    using read_fn = std::function<signing_key_list()>;
    using submit_fn = std::function<std::optional<apply_result>(const topic_command&)>;
    using now_fn = std::function<std::int64_t()>;
    using generate_fn = std::function<signing_key(std::int64_t now_ms)>;

    signing_key_sync(signing_keyring& ring, signing_share_config config, read_fn read,
                     submit_fn submit, now_fn now, generate_fn generate = {})
        : _ring(ring),
          _config(std::move(config)),
          _read(std::move(read)),
          _submit(std::move(submit)),
          _now(std::move(now)),
          _generate(std::move(generate)) {
        if (!_generate) {
            _generate = [cn = _config._common_name](std::int64_t now_ms) {
                return signing_key::generate(cn, now_ms / 1000);
            };
        }
    }

    /// One round: commits a key when there is none (or the newest is due
    /// for rotation), then adopts what the state holds. True once the ring
    /// has a key.
    auto step() -> bool {
        const auto now = _now();
        auto list = _read();
        if (due(list, now)) {
            const auto key = _generate(now);
            const auto r = _submit(add_signing_key_command{
                ._expect_adds = list._adds, ._key = seal_signing_key(key, now, _config._secret)});
            if (r && r->_status == apply_status::ok) {
                ++_committed;
            }
            // Ours or another node's: read back what went in.
            list = _read();
        }
        adopt(list, now);
        _ring.prune(now);
        return !_ring.empty();
    }

    /// Keys this node committed.
    [[nodiscard]] auto committed() const -> std::uint64_t { return _committed; }
    /// Keys in the state this node could not open (another secret).
    [[nodiscard]] auto unopened() const -> std::uint64_t { return _unopened; }

private:
    [[nodiscard]] auto due(const signing_key_list& list, std::int64_t now) const -> bool {
        if (list._keys.empty()) {
            return true;
        }
        return _config._rotate_ms > 0 && now - list._keys.back()._added_ms >= _config._rotate_ms;
    }

    void adopt(const signing_key_list& list, std::int64_t now) {
        for (const auto& k : list._keys) {
            // Each key once: one the ring has since pruned is not
            // brought back after the key that replaced it.
            if (!_seen.insert(k._id).second || _ring.contains(k._id)) {
                continue;
            }
            auto key = open_signing_key(k, _config._secret);
            if (!key) {
                ++_unopened;
                continue;
            }
            // The first key a node holds signs at once (nothing else
            // could); later ones wait until every node has read them.
            const auto from = _ring.empty() ? k._added_ms : k._added_ms + _config._activation_ms;
            _ring.add(std::move(*key), now, from);
        }
    }

    signing_keyring& _ring;
    signing_share_config _config;
    read_fn _read;
    submit_fn _submit;
    now_fn _now;
    generate_fn _generate;
    std::set<std::string> _seen;
    std::uint64_t _committed = 0;
    std::uint64_t _unopened = 0;
};

}  // namespace kythira::sns
