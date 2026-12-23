// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_client_token.hpp
/// @brief ClientToken idempotency for the EC2 operations that take one
///        (Requirement 4.3), over the catalog's token index: a retry with
///        the same parameters gets the first answer, one with other
///        parameters `IdempotentParameterMismatch`.

#include <kythira/ec2/ec2_catalog.hpp>
#include <kythira/ec2/ec2_front_end.hpp>

#include <raft/aws_ec2_protocol.hpp>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>

namespace kythira::ec2 {

/// The catalog as the services reach it: its allocators and its
/// ClientToken index. A call that cannot be committed in time answers
/// nullopt, which a service turns into a retryable InternalError.
class catalog_store {
public:
    catalog_store() = default;
    catalog_store(const catalog_store&) = delete;
    catalog_store(catalog_store&&) = delete;
    auto operator=(const catalog_store&) -> catalog_store& = delete;
    auto operator=(catalog_store&&) -> catalog_store& = delete;
    virtual ~catalog_store() = default;

    virtual auto catalog(const catalog_command& c) -> std::optional<catalog_result> = 0;
    [[nodiscard]] virtual auto find_token(std::string_view account, std::string_view operation,
                                          std::string_view token, std::int64_t now_ms) const
        -> std::optional<token_record> = 0;
};

namespace vpc_detail {

/// EC2 takes ClientTokens of up to 64 ASCII characters.
[[nodiscard]] inline auto check_client_token(std::string_view token)
    -> std::optional<aws_ec2::error> {
    if (token.size() > 64 || std::ranges::any_of(token, [](char c) {
            return static_cast<unsigned char>(c) < 0x20 || static_cast<unsigned char>(c) > 0x7E;
        })) {
        return aws_ec2::make_error(
            aws_ec2::codes::invalid_parameter_value,
            "The ClientToken must be at most 64 printable ASCII characters.");
    }
    return std::nullopt;
}

/// A stable digest (FNV-1a 64, hex) of the operation and its parameters,
/// less the ClientToken and the request's envelope, as the ClientToken
/// index compares them. Stable across builds, since every replica of the
/// catalog compares fingerprints that other front ends computed.
[[nodiscard]] inline auto request_fingerprint(std::string_view operation, const aws_ec2::params& p)
    -> std::string {
    std::uint64_t h = 0xcbf29ce484222325ULL;
    const auto mix = [&h](std::string_view s) {
        for (const char c : s) {
            h ^= static_cast<unsigned char>(c);
            h *= 0x100000001b3ULL;
        }
        h ^= 0xFFU;  // separator no text byte can fake
        h *= 0x100000001b3ULL;
    };
    mix(operation);
    for (const auto& [k, v] : p.all()) {  // a sorted map: order is canonical
        if (k == "ClientToken" || k == "Action" || k == "Version" || k == "DryRun") {
            continue;
        }
        mix(k);
        mix(v);
    }
    static constexpr std::string_view hex = "0123456789abcdef";
    std::string out(16, '0');
    for (std::size_t i = 0; i < 16; ++i) {
        out.at(15 - i) = hex[(h >> (4U * i)) & 0xFU];
    }
    return out;
}

[[nodiscard]] inline auto idempotent_parameter_mismatch() -> aws_ec2::error {
    return aws_ec2::make_error(aws_ec2::codes::idempotent_parameter_mismatch,
                               "The client token you provided is associated with a resource "
                               "that was created with different parameters.");
}

}  // namespace vpc_detail

/// Runs `fn` once per ClientToken (when the request carries one).
inline auto run_once(catalog_store& store, const call_context& ctx, const aws_ec2::params& p,
                     std::int64_t retention_ms,
                     const std::function<aws_ec2::result<std::string>()>& fn)
    -> aws_ec2::result<std::string> {
    const auto token = p.get("ClientToken");
    if (!token) {
        return fn();
    }
    if (auto e = vpc_detail::check_client_token(*token)) {
        return *e;
    }
    const auto fp = vpc_detail::request_fingerprint(ctx._operation, p);
    const auto now = std::chrono::duration_cast<std::chrono::milliseconds>(
                         std::chrono::system_clock::now().time_since_epoch())
                         .count();
    if (const auto t = store.find_token(ctx._principal.account, ctx._operation, *token, now)) {
        if (t->_fingerprint != fp) {
            return vpc_detail::idempotent_parameter_mismatch();
        }
        return t->_result;
    }
    auto answer = fn();
    if (!answer) {
        return answer;
    }
    const auto r =
        store.catalog(record_token_command{ctx._principal.account, std::string(ctx._operation),
                                           std::string(*token), fp, *answer, now, retention_ms});
    if (r && r->_status == catalog_status::duplicate) {
        return r->_result;  // a racing retry committed first
    }
    if (r && r->_status == catalog_status::mismatch) {
        return vpc_detail::idempotent_parameter_mismatch();
    }
    return answer;
}

}  // namespace kythira::ec2
