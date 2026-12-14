// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file kinesis_forward.hpp
/// @brief Gateway-to-gateway forwarding of proposals to a group's leader
///        (`.kiro/specs/kinesis-compatible-streams/` task 6, design
///        "forward writes to the group leader").
///
/// Any node takes any request. A write whose group this node does not lead
/// is proposed by the leader instead: this node sends the encoded
/// `stream_command` to the leader's gateway, which proposes it locally and
/// answers the encoded `apply_result`. Only the command crosses, not the
/// client's request, so the leader neither re-authenticates the client nor
/// re-parses its body, and the answer the client gets is still worded by
/// the node it called.
///
/// The endpoint is `POST /_kythira/kinesis/v1/propose` on the gateway's own
/// listener. It is not an AWS operation: it carries no SigV4 and is
/// authenticated with an HMAC-SHA256 over a timestamp, the key and the
/// command, under a secret every gateway of the cluster shares
/// (`KINESIS_FORWARD_SECRET`). A request more than 60 seconds old or new is
/// refused, so a captured one cannot be replayed later. A forwarded
/// proposal is never forwarded again: a node that has stopped leading
/// answers 503 and the first node fails the write as unavailable, which the
/// client retries.
///
/// Wire: body = u32 key length (big-endian), key bytes, one admission byte
/// (`kinesis_throttle.hpp`: whether the leader applies its write buckets,
/// under the MAC so a caller cannot strip it), command bytes.
/// Header `x-kythira-forward: <unix seconds>:<hex HMAC>`.
///
/// A proposal also carries its deadline (`proposal_timing`) in
/// `x-kythira-deadline: <unix milliseconds>`, here and on the data-layer
/// API's propose route. The leader submits nothing after it and answers a
/// late one 409 (nothing proposed), as it answers "not the leader". It is
/// a header, outside the MAC, so a node without deadlines ignores it and a
/// sender without them is still served: a captured request replayed
/// within the signature's minute could already be submitted twice, so
/// stripping the header gives an attacker nothing new.

#include <kythira/kinesis/kinesis_stream_state_machine.hpp>
#include <kythira/kinesis/kinesis_throttle.hpp>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace kythira::kinesis {

/// How long a proposal may still be submitted to its group.
///
/// A proposal that a hop gave up on (a forward or data-layer call that
/// timed out, an answer lost on the way back) may still be running on the
/// node it reached, or still be on its way there: the forwarding signature
/// is good for a minute. A node that submits it late puts it in the log
/// after every write the client made since it retried the 503 it got, so a
/// late `AddTagsToStream`, retention change, resource policy or lease put
/// undoes a newer one that was acknowledged, a late `CreateStream` brings
/// back a stream the client deleted, and a late append lands as a
/// duplicate after records written after it. So every proposal carries a
/// deadline, `budget` after the node that took the client's call started
/// it, on that node's wall clock: no node submits it after the deadline,
/// and a caller that cannot tell whether a hop submitted it (no answer, or
/// a 503) reports the failure only once `clock_skew` more has passed, when
/// no node, its clock up to `clock_skew` behind, can still submit it. An
/// entry submitted in time commits in log order, before anything submitted
/// after it, so only the submission needs the bound, not the commit.
struct proposal_timing {
    /// Covers the local submission (`raft_stream_cluster`'s command
    /// timeout, 5 s by default) and one forward, or a front end's rounds of
    /// route correction.
    std::chrono::milliseconds budget{10'000};
    /// How far apart two nodes' wall clocks may be.
    std::chrono::milliseconds clock_skew{5'000};
    /// Wall clock in Unix milliseconds; empty means the system clock.
    std::function<std::uint64_t()> now_ms;

    [[nodiscard]] auto now() const -> std::uint64_t {
        if (now_ms) {
            return now_ms();
        }
        return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                              std::chrono::system_clock::now().time_since_epoch())
                                              .count());
    }

    /// A new proposal's deadline.
    [[nodiscard]] auto deadline() const -> std::uint64_t {
        return now() + static_cast<std::uint64_t>(budget.count());
    }

    /// Whether a proposal with this deadline may no longer be submitted;
    /// 0 is no deadline (a sender that predates them).
    [[nodiscard]] auto expired(std::uint64_t deadline_ms) const -> bool {
        return deadline_ms != 0 && now() > deadline_ms;
    }

    /// Blocks until no node can submit a proposal with this deadline any
    /// more.
    void settle(std::uint64_t deadline_ms) const {
        if (deadline_ms == 0) {
            return;
        }
        const auto until = deadline_ms + static_cast<std::uint64_t>(clock_skew.count());
        for (auto t = now(); t < until; t = now()) {
            std::this_thread::sleep_for(
                std::chrono::milliseconds{std::min<std::uint64_t>(until - t, 50)});
        }
    }
};

/// What a forwarded proposal came to, as the node that forwarded it knows.
struct forward_answer {
    enum class kind : std::uint8_t {
        /// Committed; `_result` is its result.
        committed,
        /// Nothing was submitted, and nothing will be: the peer does not
        /// lead the group, holds no replica, refused the request, or got it
        /// after its deadline. Or the request was never sent.
        not_proposed,
        /// The peer may have submitted it, or may still: no answer, or a
        /// 503 after it was submitted and not seen committed in time.
        unknown,
    };
    kind _kind = kind::not_proposed;
    std::optional<apply_result> _result{};
};

}  // namespace kythira::kinesis

namespace kythira::kinesis::forward {

inline constexpr std::string_view k_path = "/_kythira/kinesis/v1/propose";
inline constexpr std::string_view k_header = "x-kythira-forward";
inline constexpr std::chrono::seconds k_max_skew{60};
/// A proposal's deadline, Unix milliseconds (`proposal_timing`).
inline constexpr std::string_view k_deadline_header = "x-kythira-deadline";

/// The deadline header's value; 0 (no deadline) when absent or malformed.
[[nodiscard]] inline auto parse_deadline(std::string_view value) -> std::uint64_t {
    if (value.empty() || value.size() > 19) {
        return 0;
    }
    std::uint64_t out = 0;
    for (const char c : value) {
        if (c < '0' || c > '9') {
            return 0;
        }
        out = out * 10 + static_cast<std::uint64_t>(c - '0');
    }
    return out;
}

struct proposal {
    std::string _key;
    std::vector<std::byte> _command;
    admission _admission = admission::none;
};

[[nodiscard]] inline auto encode_body(const proposal& p) -> std::string {
    std::string out;
    const auto n = static_cast<std::uint32_t>(p._key.size());
    out.push_back(static_cast<char>((n >> 24U) & 0xFFU));
    out.push_back(static_cast<char>((n >> 16U) & 0xFFU));
    out.push_back(static_cast<char>((n >> 8U) & 0xFFU));
    out.push_back(static_cast<char>(n & 0xFFU));
    out += p._key;
    out.push_back(static_cast<char>(p._admission));
    for (const auto b : p._command) {
        out.push_back(static_cast<char>(b));
    }
    return out;
}

[[nodiscard]] inline auto decode_body(std::string_view body) -> std::optional<proposal> {
    if (body.size() < 4) {
        return std::nullopt;
    }
    const auto byte = [&body](std::size_t i) {
        return static_cast<std::uint32_t>(static_cast<unsigned char>(body[i]));
    };
    const auto n = (byte(0) << 24U) | (byte(1) << 16U) | (byte(2) << 8U) | byte(3);
    if (body.size() - 4 <= n) {
        return std::nullopt;
    }
    proposal p;
    p._key = std::string(body.substr(4, n));
    const auto mode = static_cast<unsigned char>(body[4 + n]);
    if (mode > static_cast<unsigned char>(admission::shard_limits)) {
        return std::nullopt;
    }
    p._admission = static_cast<admission>(mode);
    const auto rest = body.substr(4 + n + 1);
    p._command.reserve(rest.size());
    for (const char c : rest) {
        p._command.push_back(static_cast<std::byte>(c));
    }
    return p;
}

/// Resharding transactions (task 11): a transaction op another gateway sends
/// to the leader of the group owning `_keys`, which submits it with
/// `submit_txn` and answers the encoded `txn_result`. Signed like a proposal.
inline constexpr std::string_view k_txn_path = "/_kythira/kinesis/v1/txn";

struct txn_op {
    std::vector<std::string> _keys;
    std::vector<std::byte> _envelope;
};

/// A key count, then each key as a 4-byte length and its bytes, then the
/// envelope to the end.
[[nodiscard]] inline auto encode_txn_body(const txn_op& op) -> std::string {
    std::string out;
    const auto put32 = [&out](std::size_t v) {
        const auto n = static_cast<std::uint32_t>(v);
        out.push_back(static_cast<char>((n >> 24U) & 0xFFU));
        out.push_back(static_cast<char>((n >> 16U) & 0xFFU));
        out.push_back(static_cast<char>((n >> 8U) & 0xFFU));
        out.push_back(static_cast<char>(n & 0xFFU));
    };
    put32(op._keys.size());
    for (const auto& k : op._keys) {
        put32(k.size());
        out += k;
    }
    for (const auto b : op._envelope) {
        out.push_back(static_cast<char>(b));
    }
    return out;
}

[[nodiscard]] inline auto decode_txn_body(std::string_view body) -> std::optional<txn_op> {
    std::size_t at = 0;
    const auto get32 = [&]() -> std::optional<std::uint32_t> {
        if (body.size() - at < 4) {
            return std::nullopt;
        }
        std::uint32_t v = 0;
        for (int i = 0; i < 4; ++i) {
            v = (v << 8U) | static_cast<unsigned char>(body[at++]);
        }
        return v;
    };
    const auto count = get32();
    // A key takes at least its 4-byte length: refuse a count the body cannot
    // hold before reserving anything.
    if (!count || *count == 0 || *count > (body.size() - at) / 4) {
        return std::nullopt;
    }
    txn_op op;
    op._keys.reserve(*count);
    for (std::uint32_t i = 0; i < *count; ++i) {
        const auto n = get32();
        if (!n || body.size() - at < *n) {
            return std::nullopt;
        }
        op._keys.emplace_back(body.substr(at, *n));
        at += *n;
    }
    if (at == body.size()) {
        return std::nullopt;
    }
    for (const char c : body.substr(at)) {
        op._envelope.push_back(static_cast<std::byte>(c));
    }
    return op;
}

[[nodiscard]] inline auto mac_hex(std::string_view secret, std::int64_t unix_seconds,
                                  std::string_view body) -> std::string {
    const auto message = std::to_string(unix_seconds) + "\n" + std::string(body);
    std::array<unsigned char, EVP_MAX_MD_SIZE> mac{};
    unsigned int len = 0;
    HMAC(EVP_sha256(), secret.data(), static_cast<int>(secret.size()),
         reinterpret_cast<const unsigned char*>(message.data()), message.size(), mac.data(), &len);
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

/// True when `header` signs `body` under `secret` within the skew window.
/// An empty secret verifies nothing.
[[nodiscard]] inline auto verify(std::string_view secret, std::string_view header,
                                 std::string_view body, std::chrono::system_clock::time_point now)
    -> bool {
    if (secret.empty()) {
        return false;
    }
    const auto colon = header.find(':');
    if (colon == std::string_view::npos || colon == 0 || colon > 19) {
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

}  // namespace kythira::kinesis::forward
