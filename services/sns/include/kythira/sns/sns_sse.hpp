// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file sns_sse.hpp
/// @brief Server-side encryption of published messages
///        (`.kiro/specs/sns-compatible-notifications/` task 8, design
///        "Encryption", Requirements 9.1 and 9.2).
///
/// A topic with `KmsMasterKeyId` set has each message sealed by the front
/// end before the publish is proposed. The Raft log, the publish log's
/// segments, snapshots and every data node then hold only ciphertext, and
/// the data layer never needs a key. Delivery workers open the message
/// before they filter and deliver it.
///
/// Keys are envelope keys from the shared `kms_key_provider` (Kythira's
/// KMS, AWS KMS, a PKCS#11 token or the local passphrase provider). A front
/// end asks for a 256-bit data key per (topic, key id) and reuses it for
/// `_reuse_ms` (five minutes, as SNS caches its data keys), then asks
/// again. Every sealed message carries its data key wrapped, so any
/// delivery node opens any message, and changing a topic's key leaves
/// what is already in the log readable. A delivery node keeps unwrapped
/// keys for the same period, so a busy topic costs one provider call per
/// period on each side. The encryption context is SNS's
/// (`aws:sns:topicArn` = the topic's ARN), which a KMS key policy can
/// condition on.
///
/// A sealed payload is:
///
///     0xFF 'S' 0x01 | str key id | str wrapped key | 12-byte nonce |
///     ciphertext | 16-byte tag
///
/// where `str` is a u32 length (big-endian) and the bytes. A plaintext
/// payload starts with `published_message`'s version byte (1), so the two
/// never collide and one topic's log may hold both. The additional data
/// binds the format, the key id, the topic ARN and the message id, so a
/// sealed payload copied onto another message or topic does not open.
///
/// Delivery to an encrypted SQS queue (Requirement 9.2) needs nothing
/// here: Kythira SQS seals what it receives under the queue's own key, and
/// real SQS does the same with the delivery node's credentials, whose KMS
/// permissions stand in for the queue key policy that admits
/// `sns.amazonaws.com`.

#include <kythira/sns/sns_errors.hpp>

#include <raft/kms_key_provider.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::sns {

/// A sealed payload whose key could not be had: retry later (a KMS outage,
/// throttling), unlike a payload that does not decode.
class payload_unavailable : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

/// A payload that will never open (wrong topic, tampered, bad format).
class payload_corrupt : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

struct sse_config {
    kms_provider::key_provider _provider{};
    std::int64_t _reuse_ms = 300'000;
    /// The most unwrapped keys a delivery node keeps.
    std::size_t _max_cached_keys = 1024;
    std::function<std::int64_t()> _now_ms = [] {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::system_clock::now().time_since_epoch())
            .count();
    };
};

/// The SNS error a KMS failure answers to a publisher.
[[nodiscard]] inline auto kms_publish_error(const kms_provider::kms_error& e) -> sns_error {
    using kms_provider::kms_failure;
    switch (e.failure()) {
        case kms_failure::access_denied:
            return model_error("KMSAccessDeniedException", e.what());
        case kms_failure::disabled:
            return model_error("KMSDisabledException", e.what());
        case kms_failure::invalid_state:
            return model_error("KMSInvalidStateException", e.what());
        case kms_failure::throttling:
            return model_error("KMSThrottlingException", e.what());
        case kms_failure::opt_in_required:
            return model_error("KMSOptInRequired", e.what());
        case kms_failure::not_found:
        case kms_failure::unavailable:
            break;
    }
    return model_error("KMSNotFoundException", e.what());
}

namespace sse_detail {

inline constexpr std::byte k_marker{0xFF};
inline constexpr std::byte k_tag{'S'};
inline constexpr std::byte k_version{0x01};

inline auto put_str(std::vector<std::byte>& out, std::string_view s) -> void {
    const auto n = static_cast<std::uint32_t>(s.size());
    for (int shift = 24; shift >= 0; shift -= 8) {
        out.push_back(static_cast<std::byte>((n >> static_cast<unsigned>(shift)) & 0xFFU));
    }
    for (const char c : s) {
        out.push_back(static_cast<std::byte>(c));
    }
}

[[nodiscard]] inline auto get_str(std::span<const std::byte>& in) -> std::optional<std::string> {
    if (in.size() < 4) {
        return std::nullopt;
    }
    std::uint32_t n = 0;
    for (int i = 0; i < 4; ++i) {
        n = (n << 8U) | std::to_integer<std::uint32_t>(in[static_cast<std::size_t>(i)]);
    }
    in = in.subspan(4);
    if (in.size() < n) {
        return std::nullopt;
    }
    std::string s(reinterpret_cast<const char*>(in.data()), n);
    in = in.subspan(n);
    return s;
}

[[nodiscard]] inline auto aad(std::string_view key_id, std::string_view topic_arn,
                              std::string_view message_id) -> std::string {
    std::vector<std::byte> b{k_marker, k_tag, k_version};
    put_str(b, key_id);
    put_str(b, topic_arn);
    put_str(b, message_id);
    return {reinterpret_cast<const char*>(b.data()), b.size()};
}

[[nodiscard]] inline auto context(std::string_view topic_arn) -> kms_provider::encryption_context {
    return {{"aws:sns:topicArn", std::string(topic_arn)}};
}

}  // namespace sse_detail

/// Whether a record payload is sealed.
[[nodiscard]] inline auto is_sealed_payload(std::span<const std::byte> p) -> bool {
    return p.size() >= 3 && p[0] == sse_detail::k_marker && p[1] == sse_detail::k_tag;
}

class sns_sse {
public:
    explicit sns_sse(sse_config config) : _config(std::move(config)) {}

    [[nodiscard]] auto configured() const -> bool { return static_cast<bool>(_config._provider); }

    /// Seals `plaintext` for `message_id` on the topic `topic_arn` under
    /// `key_id`. Throws `kms_error` when the provider refuses.
    [[nodiscard]] auto seal(std::string_view topic_arn, const std::string& key_id,
                            std::string_view message_id, std::span<const std::byte> plaintext)
        -> std::vector<std::byte> {
        const auto key = current_key(topic_arn, key_id);
        std::array<unsigned char, kms_provider::detail::k_nonce_len> nonce{};
        kms_provider::detail::random_fill(nonce);
        std::vector<std::byte> out{sse_detail::k_marker, sse_detail::k_tag, sse_detail::k_version};
        sse_detail::put_str(out, key._key_id);
        sse_detail::put_str(out, key._wrapped);
        for (const auto b : nonce) {
            out.push_back(static_cast<std::byte>(b));
        }
        kms_provider::detail::gcm_seal(key._plaintext, nonce,
                                       sse_detail::aad(key._key_id, topic_arn, message_id),
                                       plaintext, out);
        return out;
    }

    /// The plaintext of a payload: itself when not sealed. Throws
    /// `payload_unavailable` when the key cannot be had now and
    /// `payload_corrupt` when it will never open.
    [[nodiscard]] auto open(std::string_view topic_arn, std::string_view message_id,
                            std::span<const std::byte> payload) -> std::vector<std::byte> {
        if (!is_sealed_payload(payload)) {
            return {payload.begin(), payload.end()};
        }
        if (payload[2] != sse_detail::k_version) {
            throw payload_corrupt("sns sse: unknown sealed payload version");
        }
        auto in = payload.subspan(3);
        const auto key_id = sse_detail::get_str(in);
        const auto wrapped = key_id ? sse_detail::get_str(in) : std::nullopt;
        if (!wrapped || in.size() < kms_provider::detail::k_nonce_len) {
            throw payload_corrupt("sns sse: truncated sealed payload");
        }
        std::array<unsigned char, kms_provider::detail::k_nonce_len> nonce{};
        for (std::size_t i = 0; i < nonce.size(); ++i) {
            nonce.at(i) = std::to_integer<unsigned char>(in[i]);
        }
        in = in.subspan(nonce.size());
        const auto key = unwrapped(topic_arn, *key_id, *wrapped);
        auto out = kms_provider::detail::gcm_open(
            key, nonce, sse_detail::aad(*key_id, topic_arn, message_id), in);
        if (!out) {
            throw payload_corrupt("sns sse: the sealed payload does not open");
        }
        return std::move(*out);
    }

private:
    auto current_key(std::string_view topic_arn, const std::string& key_id)
        -> kms_provider::generated_data_key {
        const auto now = _config._now_ms();
        const auto k = std::pair{std::string(topic_arn), key_id};
        {
            const std::scoped_lock lock(_mutex);
            if (const auto it = _current.find(k); it != _current.end() && it->second.first > now) {
                return it->second.second;
            }
        }
        auto g = _config._provider.generate_data_key(key_id, sse_detail::context(topic_arn));
        const std::scoped_lock lock(_mutex);
        _current.insert_or_assign(k, std::pair{now + _config._reuse_ms, g});
        return g;
    }

    auto unwrapped(std::string_view topic_arn, const std::string& key_id,
                   const std::string& wrapped) -> kms_provider::data_key_bytes {
        const auto now = _config._now_ms();
        auto k = std::tuple{std::string(topic_arn), key_id, wrapped};
        {
            const std::scoped_lock lock(_mutex);
            if (const auto it = _opened.find(k); it != _opened.end() && it->second.first > now) {
                return it->second.second;
            }
        }
        if (!_config._provider) {
            throw payload_unavailable("sns sse: no key provider on this node");
        }
        kms_provider::data_key_bytes key{};
        try {
            key =
                _config._provider.decrypt_data_key(key_id, wrapped, sse_detail::context(topic_arn));
        } catch (const kms_provider::kms_error& e) {
            throw payload_unavailable(std::string("sns sse: ") + e.what());
        }
        const std::scoped_lock lock(_mutex);
        if (_opened.size() >= _config._max_cached_keys) {
            std::erase_if(_opened, [now](const auto& e) { return e.second.first <= now; });
            if (_opened.size() >= _config._max_cached_keys) {
                _opened.clear();
            }
        }
        _opened.insert_or_assign(std::move(k), std::pair{now + _config._reuse_ms, key});
        return key;
    }

    sse_config _config;
    std::mutex _mutex;
    std::map<std::pair<std::string, std::string>,
             std::pair<std::int64_t, kms_provider::generated_data_key>>
        _current;
    std::map<std::tuple<std::string, std::string, std::string>,
             std::pair<std::int64_t, kms_provider::data_key_bytes>>
        _opened;
};

}  // namespace kythira::sns
