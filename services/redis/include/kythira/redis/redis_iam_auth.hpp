// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_iam_auth.hpp
/// IAM authentication tokens for ElastiCache and MemoryDB
/// (.kiro/specs/redis-migration-tooling/ task 8; Requirement 10.2).
///
///     ... USER user-id IAM elasticache|elasticache-serverless|memorydb
///         region name TLS
///
/// An IAM-enabled user logs in with `AUTH user-id <token>`, where the
/// token is a SigV4-presigned `GET` of
///
///     http://<name>/?Action=connect&User=<user-id>
///                   [&ResourceType=ServerlessCache]
///
/// for the service `elasticache` (`name` is the replication group or
/// serverless cache, lower case) or `memorydb` (the cluster name), valid
/// for 900 seconds, written without its `http://`. The worker makes a new
/// one from the gateway's AWS credentials (`AWS_ACCESS_KEY_ID`,
/// `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`) before every connection,
/// so a reconnect hours into a job never sends an expired token, and the
/// job record holds only the service, region and name. The services
/// require TLS for IAM users.

#include <raft/sigv4_verifier.hpp>

#include <algorithm>
#include <chrono>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira {

/// The AWS credentials a token is signed with.
struct redis_aws_credentials {
    std::string _access_key_id;
    std::string _secret_access_key;
    std::string _session_token;  ///< empty for long-term keys
};

inline constexpr std::int64_t k_redis_iam_token_seconds = 900;

/// Whether `service` is one `IAM` takes.
[[nodiscard]] inline auto redis_iam_service_known(std::string_view service) noexcept -> bool {
    return service == "elasticache" || service == "elasticache-serverless" || service == "memorydb";
}

/// The token for `user` on `name` at `now`.
[[nodiscard]] inline auto redis_iam_token(std::string_view service, const std::string& region,
                                          std::string_view name, const std::string& user,
                                          const redis_aws_credentials& creds,
                                          std::chrono::sys_seconds now) -> std::string {
    namespace d = sigv4::detail;
    std::string host(name);
    std::ranges::transform(host, host.begin(), [](char c) {
        return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
    });
    const bool serverless = service == "elasticache-serverless";
    sigv4::credential_scope scope;
    const auto amz_date = d::format_amz_date(now);
    scope.date = amz_date.substr(0, 8);
    scope.region = region;
    scope.service = service == "memorydb" ? "memorydb" : "elasticache";

    std::vector<std::pair<std::string, std::string>> q{
        {"Action", "connect"},
        {"User", user},
        {"X-Amz-Algorithm", std::string(sigv4::k_algorithm)},
        {"X-Amz-Credential", creds._access_key_id + "/" + scope.text()},
        {"X-Amz-Date", amz_date},
        {"X-Amz-Expires", std::to_string(k_redis_iam_token_seconds)},
        {"X-Amz-SignedHeaders", "host"},
    };
    if (serverless) {
        q.emplace_back("ResourceType", "ServerlessCache");
    }
    if (!creds._session_token.empty()) {
        q.emplace_back("X-Amz-Security-Token", creds._session_token);
    }
    std::vector<std::pair<std::string, std::string>> enc;
    enc.reserve(q.size());
    for (const auto& [k, v] : q) {
        enc.emplace_back(d::uri_encode(k, false), d::uri_encode(v, false));
    }
    std::ranges::sort(enc);
    std::string query;
    for (const auto& [k, v] : enc) {
        if (!query.empty()) {
            query += '&';
        }
        query += k + "=" + v;
    }
    const std::string canonical =
        "GET\n/\n" + query + "\nhost:" + host + "\n\nhost\n" + std::string(sigv4::k_empty_sha256);
    const std::string to_sign = std::string(sigv4::k_algorithm) + "\n" + amz_date + "\n" +
                                scope.text() + "\n" + d::sha256_hex(canonical);
    const auto key = sigv4::derive_signing_key(creds._secret_access_key, scope);
    const auto signature = d::to_hex(d::hmac_sha256(key, to_sign));
    return host + "/?" + query + "&X-Amz-Signature=" + signature;
}

/// The gateway's AWS credentials from the standard variables, read through
/// `getenv`; nullopt when the key or secret is missing.
template<typename Getenv>
[[nodiscard]] auto redis_aws_credentials_from(const Getenv& getenv)
    -> std::optional<redis_aws_credentials> {
    auto id = getenv(std::string("AWS_ACCESS_KEY_ID"));
    auto secret = getenv(std::string("AWS_SECRET_ACCESS_KEY"));
    if (!id || !secret || id->empty() || secret->empty()) {
        return std::nullopt;
    }
    redis_aws_credentials c;
    c._access_key_id = std::move(*id);
    c._secret_access_key = std::move(*secret);
    if (auto token = getenv(std::string("AWS_SESSION_TOKEN"))) {
        c._session_token = std::move(*token);
    }
    return c;
}

}  // namespace kythira
