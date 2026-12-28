// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_forward.hpp
/// @brief Commands a member forwards to a data group's leader
///        (`.kiro/specs/ec2-compatible-api/` task 12a-1).
///
/// Any member takes any EC2 request. A command for a group this member
/// does not lead goes to the leader's EC2 listener, which proposes it and
/// answers what it applied to with its applied index; the forwarding member
/// then waits until its own replica has applied that far, so the handler
/// that reads back what it wrote (CreateVpc's VPC, CreateKeyPair's key)
/// reads it there. A forwarded command is never forwarded again: a member
/// that has stopped leading answers 503 and the first member fails the
/// call as retryable.
///
/// The endpoint carries no SigV4: it is authenticated with an HMAC-SHA256
/// over a timestamp, the path and the body under the secret every member
/// shares (`EC2_FORWARD_SECRET`), refused 60 seconds either side of now.
/// The header is `x-kythira-forward: <unix seconds>:<hex HMAC>`, the SNS,
/// SQS and Kinesis modules' scheme (the module boundary keeps the code
/// apart). A command is idempotent by its own rules (a ClientToken, an ID
/// allocated first, a version), so a replay inside the window changes
/// nothing a retry would not.
///
/// Wire: `POST /_kythira/ec2/v1/propose`, body u64 local group ID
/// (big-endian) then the command. 200 answers u64 applied index then the
/// result; 503 means nothing was committed here; 404 names a group this
/// member does not hold; 403 a bad or missing signature.

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace kythira::ec2::forward {

inline constexpr std::string_view k_propose_path = "/_kythira/ec2/v1/propose";
inline constexpr std::string_view k_header = "x-kythira-forward";
inline constexpr std::chrono::seconds k_max_skew{60};

namespace detail {

inline void put_u64(std::string& out, std::uint64_t v) {
    for (int shift = 56; shift >= 0; shift -= 8) {
        out.push_back(static_cast<char>((v >> static_cast<unsigned>(shift)) & 0xFFU));
    }
}

[[nodiscard]] inline auto get_u64(std::string_view in) -> std::uint64_t {
    std::uint64_t v = 0;
    for (std::size_t i = 0; i < 8; ++i) {
        v = (v << 8U) | static_cast<unsigned char>(in[i]);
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

/// A command for a group, as the forwarding member sends it.
struct proposal {
    std::uint64_t _group = 0;  ///< the module's local group ID
    std::vector<std::byte> _command;
};

[[nodiscard]] inline auto encode_proposal(std::uint64_t group, std::span<const std::byte> command)
    -> std::string {
    std::string out;
    out.reserve(8 + command.size());
    detail::put_u64(out, group);
    for (const auto b : command) {
        out.push_back(static_cast<char>(b));
    }
    return out;
}

[[nodiscard]] inline auto decode_proposal(std::string_view body) -> std::optional<proposal> {
    if (body.size() < 9) {
        return std::nullopt;
    }
    return proposal{._group = detail::get_u64(body), ._command = detail::to_bytes(body.substr(8))};
}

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
    return committed{._applied_index = detail::get_u64(body),
                     ._result = detail::to_bytes(body.substr(8))};
}

/// The HMAC of `path` and `body` at `unix_seconds`, in hex.
[[nodiscard]] inline auto mac_hex(std::string_view secret, std::int64_t unix_seconds,
                                  std::string_view path, std::string_view body) -> std::string {
    std::string message = std::to_string(unix_seconds);
    message.push_back('\n');
    message.append(path);
    message.push_back('\n');
    message.append(body);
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

/// The `x-kythira-forward` value for a request to `path` with `body`.
[[nodiscard]] inline auto sign(std::string_view secret, std::string_view path,
                               std::string_view body, std::chrono::system_clock::time_point now)
    -> std::string {
    const auto t = std::chrono::duration_cast<std::chrono::seconds>(now.time_since_epoch()).count();
    return std::to_string(t) + ":" + mac_hex(secret, t, path, body);
}

/// True when `header` signs `path` and `body` under `secret` within the
/// skew window. An empty secret verifies nothing.
[[nodiscard]] inline auto verify(std::string_view secret, std::string_view header,
                                 std::string_view path, std::string_view body,
                                 std::chrono::system_clock::time_point now) -> bool {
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
    const auto want = mac_hex(secret, t, path, body);
    const auto got = header.substr(colon + 1);
    return got.size() == want.size() && CRYPTO_memcmp(got.data(), want.data(), want.size()) == 0;
}

}  // namespace kythira::ec2::forward
