// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// How a boot node fetches an image into its S3 image cache (Requirement
// 15.3): a path-style GET of the image record's bucket and key, signed
// with SigV4 as the boot node's own S3 identity, over HTTPS. The cache
// (`s3_image_cache`) keeps the bytes only once their SHA-256 matches the
// record, so the signature authenticates the boot node to S3 and the digest
// authenticates the image to the boot node.

#include <kythira/metal/boot_uplink_wire.hpp>

#include <raft/mtls_https_client.hpp>
#include <raft/sigv4_verifier.hpp>

#include <chrono>
#include <filesystem>
#include <fstream>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::metal {

struct s3_image_source {
    /// "https://host[:port]" (or "http://" for tests), path-style.
    std::string endpoint;
    std::string region = "us-east-1";
    std::string access_key_id;
    std::string secret_access_key;
};

/// The headers of a signed GET of `bucket`/`key` at `now`, Host first.
/// Payload `UNSIGNED-PAYLOAD`: a GET has none.
[[nodiscard]] inline auto sign_s3_get(const s3_image_source& src, std::string_view host,
                                      std::string_view target,
                                      std::chrono::system_clock::time_point now)
    -> std::vector<std::pair<std::string, std::string>> {
    const auto t = std::chrono::floor<std::chrono::seconds>(now);
    const auto date = sigv4::detail::format_amz_date(t);
    std::vector<std::pair<std::string, std::string>> headers = {
        {"Host", std::string(host)},
        {"X-Amz-Content-Sha256", "UNSIGNED-PAYLOAD"},
        {"X-Amz-Date", date},
    };
    const sigv4::credential_scope scope{date.substr(0, 8), src.region, "s3"};
    headers.emplace_back("Authorization",
                         "AWS4-HMAC-SHA256 Credential=" + src.access_key_id + "/" + scope.text() +
                             ", SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=" +
                             std::string(64, '0'));
    sigv4::service_rules rules;
    rules.service = "s3";
    rules.s3_path_rules = true;
    rules.protocol = sigv4::error_protocol::s3;
    const auto parsed =
        sigv4::parse(sigv4::request{"GET", target, "", headers, std::nullopt}, rules, t);
    if (!parsed) {
        throw std::invalid_argument("cannot sign the S3 request: " + parsed.error().message);
    }
    const auto sig =
        sigv4::compute_signature(*parsed, sigv4::derive_signing_key(src.secret_access_key, scope));
    auto& auth = headers.back().second;
    auth.replace(auth.size() - 64, 64, sig);
    return headers;
}

/// "host[:port]" of "scheme://host[:port][/...]", or nothing.
[[nodiscard]] inline auto s3_endpoint_host(std::string_view url) -> std::optional<std::string> {
    const auto scheme = url.find("://");
    if (scheme == std::string_view::npos) {
        return std::nullopt;
    }
    auto rest = url.substr(scheme + 3);
    rest = rest.substr(0, rest.find('/'));
    if (rest.empty()) {
        return std::nullopt;
    }
    return std::string(rest);
}

/// The path-style target of `bucket`/`key`, each segment percent-encoded.
[[nodiscard]] inline auto s3_object_target(std::string_view bucket, std::string_view key)
    -> std::string {
    return "/" + sigv4::detail::uri_encode(bucket, false) + "/" +
           sigv4::detail::uri_encode(key, true);
}

/// The cache's fetch over `client` (which verifies S3's certificate and
/// presents none).
[[nodiscard]] inline auto make_s3_fetch(s3_image_source src, const mtls::client& client)
    -> s3_object_fetch {
    return [src = std::move(src), &client](
               const std::string& bucket, const std::string& key,
               const std::filesystem::path& to) -> std::optional<std::string> {
        const auto host = s3_endpoint_host(src.endpoint);
        if (!host) {
            return "the S3 endpoint " + src.endpoint + " is not a URL";
        }
        const auto target = s3_object_target(bucket, key);
        std::vector<std::pair<std::string, std::string>> headers;
        try {
            headers = sign_s3_get(src, *host, target, std::chrono::system_clock::now());
        } catch (const std::exception& e) {
            return e.what();
        }
        headers.erase(headers.begin());  // the client sends Host itself
        const auto r =
            client.request("GET", src.endpoint, target, {}, {}, "kythira-metal-boot", headers);
        const auto where = "s3://" + bucket + "/" + key;
        if (!r) {
            return where + ": " + src.endpoint + " did not answer";
        }
        if (r->first != 200U) {
            return where + ": HTTP " + std::to_string(r->first);
        }
        std::ofstream out(to, std::ios::binary | std::ios::trunc);
        out.write(r->second.data(), static_cast<std::streamsize>(r->second.size()));
        if (!out.flush()) {
            return where + ": cannot write " + to.string();
        }
        return std::nullopt;
    };
}

}  // namespace kythira::metal
