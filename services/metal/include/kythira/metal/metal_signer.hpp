// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file metal_signer.hpp
/// @brief Signing an admin API request with SigV4, for the
///        `kythira-metal` CLI and the tests (.kiro/specs/metal-host-lifecycle/
///        task 3, Requirement 2.4).
///
/// The same request shape `metal_api` takes: `POST /`, the operation in
/// `X-Amz-Target`, every header the API reads signed.

#include <kythira/metal/metal_actions.hpp>

#include <raft/sigv4_verifier.hpp>

#include <chrono>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::metal {

struct api_credentials {
    std::string access_key_id;
    std::string secret_access_key;
    /// Temporary credentials only.
    std::string session_token;
};

struct signed_api_request {
    std::vector<std::pair<std::string, std::string>> headers;
    std::string body;
};

/// `body` for `operation` ("RegisterHost"), signed at `now` for `host`
/// (the `Host` header: "host:port") in `region`. Throws
/// `std::invalid_argument` when the credentials cannot sign.
[[nodiscard]] inline auto sign_api_request(std::string_view operation, std::string body,
                                           const api_credentials& creds, std::string_view region,
                                           std::string_view host,
                                           std::chrono::system_clock::time_point now)
    -> signed_api_request {
    const auto t = std::chrono::floor<std::chrono::seconds>(now);
    const auto date = sigv4::detail::format_amz_date(t);
    signed_api_request out;
    out.body = std::move(body);
    out.headers = {
        {"Host", std::string(host)},
        {"Content-Type", std::string(api_content_type)},
        {"X-Amz-Date", date},
        {"X-Amz-Target", std::string(api_target_prefix) + std::string(operation)},
    };
    std::string signed_names = "content-type;host;x-amz-date;x-amz-target";
    if (!creds.session_token.empty()) {
        out.headers.emplace_back("X-Amz-Security-Token", creds.session_token);
        signed_names += ";x-amz-security-token";
    }
    const sigv4::credential_scope scope{date.substr(0, 8), std::string(region),
                                        std::string(api_service)};
    out.headers.emplace_back("Authorization", "AWS4-HMAC-SHA256 Credential=" + creds.access_key_id +
                                                  "/" + scope.text() +
                                                  ", SignedHeaders=" + signed_names +
                                                  ", Signature=" + std::string(64, '0'));
    sigv4::service_rules rules;
    rules.service = std::string(api_service);
    rules.protocol = sigv4::error_protocol::json;
    const auto parsed =
        sigv4::parse(sigv4::request{"POST", "/", "", out.headers, out.body}, rules, t);
    if (!parsed) {
        throw std::invalid_argument("metal: cannot sign: " + parsed.error().message);
    }
    const auto sig = sigv4::compute_signature(
        *parsed, sigv4::derive_signing_key(creds.secret_access_key, scope));
    auto& auth = out.headers.back().second;
    auth.replace(auth.size() - 64, 64, sig);
    return out;
}

}  // namespace kythira::metal
