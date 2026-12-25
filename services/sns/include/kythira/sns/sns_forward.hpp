// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file sns_forward.hpp
/// @brief Node-to-node calls of the durable SNS module
///        (`.kiro/specs/sns-compatible-notifications/` task 9): commands
///        forwarded to the topic group's leader, and publish log segments
///        fetched from a peer.
///
/// Any node takes any request. A command (a handler's, or a delivery
/// worker's lease or cursor commit) that this node cannot propose because it
/// does not lead the group goes to the leader's SNS listener, which proposes
/// it and answers what `apply()` returned together with its applied index.
/// The forwarding node then waits until its own replica has applied that
/// far before it answers, so the handler that reads back what it just wrote
/// (Subscribe's new subscription, CreateTopic's ARN) reads it here. A
/// forwarded command is never forwarded again: a node that has stopped
/// leading answers 503, and the first node fails the request as retryable.
///
/// A replica that installs a snapshot needs the publish log segments the
/// snapshot names and it lacks; it fetches them from a peer's listener
/// (`record_segment_store::fetch_segment` checks size and SHA-256).
///
/// Both endpoints sit on the SNS listener and carry no SigV4. They are
/// authenticated with an HMAC-SHA256 over a timestamp and the body, under
/// the secret every node shares (`SNS_FORWARD_SECRET`); a request more than
/// 60 seconds old or new is refused. The scheme is the SQS and Kinesis
/// modules' (header `x-kythira-forward: <unix seconds>:<hex HMAC>`), so
/// operators read one; the module boundary keeps the code apart.
///
/// Wire:
/// - `POST /_kythira/sns/v1/propose`: the encoded command. 200 answers
///   u64 applied index (big-endian) then the result bytes; 503 means not
///   committed here.
/// - `POST /_kythira/sns/v1/segment`: u32 stream length, stream, u64
///   first sequence, u64 length. 200 answers the segment file's first
///   `length` bytes; 404 means this node has no such segment.

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace kythira::sns::forward {

inline constexpr std::string_view k_propose_path = "/_kythira/sns/v1/propose";
inline constexpr std::string_view k_segment_path = "/_kythira/sns/v1/segment";
/// A data node's calls to its publish log volume on a segment node
/// (`segment_volume_service`'s requests, Requirement 10.2).
inline constexpr std::string_view k_volume_path = "/_kythira/sns/v1/volume";
/// The data role's membership calls (`sns_membership.hpp`, task 10).
inline constexpr std::string_view k_membership_prefix = "/_kythira/sns/v1/membership/";
inline constexpr std::string_view k_header = "x-kythira-forward";
inline constexpr std::chrono::seconds k_max_skew{60};

namespace detail {

inline void put_u32(std::string& out, std::uint32_t v) {
    for (int shift = 24; shift >= 0; shift -= 8) {
        out.push_back(static_cast<char>((v >> static_cast<unsigned>(shift)) & 0xFFU));
    }
}

inline void put_u64(std::string& out, std::uint64_t v) {
    for (int shift = 56; shift >= 0; shift -= 8) {
        out.push_back(static_cast<char>((v >> static_cast<unsigned>(shift)) & 0xFFU));
    }
}

[[nodiscard]] inline auto get_u(std::string_view in, std::size_t at, std::size_t width)
    -> std::uint64_t {
    std::uint64_t v = 0;
    for (std::size_t i = 0; i < width; ++i) {
        v = (v << 8U) | static_cast<unsigned char>(in[at + i]);
    }
    return v;
}

[[nodiscard]] inline auto to_bytes(std::string_view s) -> std::vector<std::byte> {
    std::vector<std::byte> out;
    out.reserve(s.size());
    for (const char c : s) {
        out.push_back(static_cast<std::byte>(c));
    }
    return out;
}

}  // namespace detail

/// What the leader answers a forwarded command.
struct committed {
    std::uint64_t _applied_index = 0;
    std::vector<std::byte> _result;
};

[[nodiscard]] inline auto encode_committed(const committed& c) -> std::string {
    std::string out;
    detail::put_u64(out, c._applied_index);
    for (const auto b : c._result) {
        out.push_back(static_cast<char>(b));
    }
    return out;
}

[[nodiscard]] inline auto decode_committed(std::string_view body) -> std::optional<committed> {
    if (body.size() < 8) {
        return std::nullopt;
    }
    committed c;
    c._applied_index = detail::get_u(body, 0, 8);
    c._result = detail::to_bytes(body.substr(8));
    return c;
}

/// A peer's segment, as `record_segment_store`'s fetch transport names it.
struct segment_request {
    std::string _stream;
    std::uint64_t _first_seq = 0;
    std::uint64_t _length = 0;
};

[[nodiscard]] inline auto encode_segment_request(const segment_request& r) -> std::string {
    std::string out;
    detail::put_u32(out, static_cast<std::uint32_t>(r._stream.size()));
    out += r._stream;
    detail::put_u64(out, r._first_seq);
    detail::put_u64(out, r._length);
    return out;
}

[[nodiscard]] inline auto decode_segment_request(std::string_view body)
    -> std::optional<segment_request> {
    if (body.size() < 4) {
        return std::nullopt;
    }
    const auto n = detail::get_u(body, 0, 4);
    if (n == 0 || n > 4096 || body.size() != 4 + n + 16) {
        return std::nullopt;
    }
    segment_request r;
    r._stream = std::string(body.substr(4, n));
    r._first_seq = detail::get_u(body, 4 + n, 8);
    r._length = detail::get_u(body, 4 + n + 8, 8);
    return r;
}

[[nodiscard]] inline auto mac_hex(std::string_view secret, std::int64_t unix_seconds,
                                  std::string_view body) -> std::string {
    const auto message = std::to_string(unix_seconds) + "\n" + std::string(body);
    std::array<unsigned char, EVP_MAX_MD_SIZE> mac{};
    unsigned int len = 0;
    HMAC(EVP_sha256(), secret.data(), static_cast<int>(secret.size()),
         reinterpret_cast<const unsigned char*>(message.data()),  // NOLINT
         message.size(), mac.data(), &len);
    static constexpr std::string_view hex = "0123456789abcdef";
    std::string out;
    out.reserve(static_cast<std::size_t>(len) * 2);
    for (unsigned int i = 0; i < len; ++i) {
        out.push_back(hex[(mac.at(i) >> 4U) & 0xFU]);
        out.push_back(hex[mac.at(i) & 0xFU]);
    }
    return out;
}

/// The `x-kythira-forward` value for `body` at `now`.
[[nodiscard]] inline auto sign(std::string_view secret, std::string_view body,
                               std::chrono::system_clock::time_point now) -> std::string {
    const auto t = std::chrono::duration_cast<std::chrono::seconds>(now.time_since_epoch()).count();
    return std::to_string(t) + ":" + mac_hex(secret, t, body);
}

/// What a volume call's signature covers: the path, then the body, so a
/// signed volume request cannot be replayed on another route.
[[nodiscard]] inline auto volume_signed_text(std::string_view body) -> std::string {
    std::string out(k_volume_path);
    out.push_back('\n');
    out.append(body);
    return out;
}

/// What a request to `target` is signed over: the body, or for the volume
/// and membership routes the path and the body (a membership call's body
/// is small JSON that one route would otherwise take as another's).
[[nodiscard]] inline auto signed_text(std::string_view target, std::string_view body)
    -> std::string {
    if (target == k_volume_path) {
        return volume_signed_text(body);
    }
    if (target.starts_with(k_membership_prefix)) {
        std::string out(target);
        out.push_back('\n');
        out.append(body);
        return out;
    }
    return std::string(body);
}

/// True when `header` signs `body` under `secret` within the skew window.
/// An empty secret verifies nothing.
[[nodiscard]] inline auto verify(std::string_view secret, std::string_view header,
                                 std::string_view body, std::chrono::system_clock::time_point now)
    -> bool {
    if (secret.empty()) {
        return false;
    }
    const auto colon = header.find(':');
    if (colon == std::string_view::npos || colon == 0 || colon > 18) {
        return false;
    }
    std::int64_t t = 0;
    for (const char c : header.substr(0, colon)) {
        if (c < '0' || c > '9') {
            return false;
        }
        t = t * 10 + (c - '0');
    }
    const auto now_s =
        std::chrono::duration_cast<std::chrono::seconds>(now.time_since_epoch()).count();
    if (std::llabs(now_s - t) > k_max_skew.count()) {
        return false;
    }
    const auto want = mac_hex(secret, t, body);
    const auto got = header.substr(colon + 1);
    return got.size() == want.size() && CRYPTO_memcmp(got.data(), want.data(), want.size()) == 0;
}

}  // namespace kythira::sns::forward
