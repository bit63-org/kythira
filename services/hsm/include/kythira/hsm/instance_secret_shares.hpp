// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// Node-unseal shares held as instance secrets (.kiro/specs/az-cold-start/
// Requirement 3.3, task 9). A pinned HSM replica in the bootstrap tier
// restarts from its host's standing record with no controller up. Its
// share may then be nowhere on its own disk, so the host's helm delivers
// it as an instance secret: sealed to the host's secure element, kept in
// helm's sealed store, and served to the instance only, on the
// token-guarded metadata route
//
//   GET /latest/instance-secrets/hsm-share-<check value, 16 hex digits>
//
// (antikythera cold-start Requirement 5.4). Naming the secret by the
// master key's check value lets a rekey's new share sit beside the old
// one until the rekey commits, as share files do.
//
// share_store consults this source when it holds no file for a key, so
// both this node's own unseal and its answers to peers' share requests
// work from an instance secret. Operator unseal stays the break-glass
// path, and node unseal from share files keeps working as before.
//
// Putting the shares in place is the EC2 controller's work (az-cold-start
// task 5: a pinned instance's instance secrets are part of its standing
// record). Here they are only read.

#include <kythira/hsm/mtls_client.hpp>
#include <kythira/hsm/secret_bytes.hpp>
#include <kythira/hsm/shamir.hpp>

#include <openssl/crypto.h>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::hsm {

inline constexpr std::string_view instance_secret_share_prefix = "hsm-share-";

/// The instance secret's name for the share of the key with check value
/// `check`.
[[nodiscard]] inline auto instance_secret_share_name(std::span<const std::uint8_t, 8> check)
    -> std::string {
    static constexpr std::string_view digits = "0123456789abcdef";
    std::string name{instance_secret_share_prefix};
    for (const auto b : check) {
        name += digits[b >> 4U];
        name += digits[b & 0x0FU];
    }
    return name;
}

/// Reads instance secrets by name: the value, or nothing when it is not
/// there or cannot be had.
using instance_secret_fetch = std::function<std::optional<secret_bytes>(std::string_view name)>;

/// The share of the key with check value `check` from `fetch`, if it
/// decodes and is a share of that key; nothing otherwise. A value that is
/// not a share is ignored, never trusted.
[[nodiscard]] inline auto find_instance_secret_share(const instance_secret_fetch& fetch,
                                                     std::span<const std::uint8_t, 8> check)
    -> std::optional<shamir_share> {
    if (!fetch) {
        return std::nullopt;
    }
    auto value = fetch(instance_secret_share_name(check));
    if (!value) {
        return std::nullopt;
    }
    auto share = shamir_decode_binary(value->view());
    if (!share || !constant_time_equal(share->check_value, check)) {
        return std::nullopt;
    }
    return std::move(*share);
}

struct imds_config {
    /// The instance metadata service, "http://host:port".
    std::string endpoint{"http://169.254.169.254:80"};
    /// Each request: the token PUT, then the read.
    std::chrono::milliseconds timeout{2000};
    /// The session token's lifetime, in seconds. A token is fetched per
    /// read: a read is rare (a sealed node, every few seconds at most).
    unsigned token_ttl_seconds = 60;
};

/// Reads instance secrets from the instance metadata service, IMDSv2
/// style: PUT /latest/api/token, then GET /latest/instance-secrets/<name>
/// with the token. Instance secrets always need the token. Only names of
/// up to 64 letters, digits, '-', '_' and '.' are asked for, as the
/// standing set allows (antikythera proto::valid_secret_name), so a name
/// cannot change the path.
class imds_instance_secrets {
public:
    static constexpr std::size_t max_name_size = 64;

    explicit imds_instance_secrets(imds_config config)
        : _config(std::move(config)),
          _client(kythira::mtls::client_config{.plaintext = true,
                                               .timeout = _config.timeout,
                                               .max_body_bytes = std::uint64_t{64} << 10U,
                                               .client_certificate = false}) {}

    [[nodiscard]] auto operator()(std::string_view name) const -> std::optional<secret_bytes> {
        if (!valid_name(name)) {
            return std::nullopt;
        }
        auto token = _client.request(
            "PUT", _config.endpoint, "/latest/api/token", {}, "text/plain", agent,
            {{"X-aws-ec2-metadata-token-ttl-seconds", std::to_string(_config.token_ttl_seconds)}});
        if (!token || token->first != 200 || token->second.empty()) {
            return std::nullopt;
        }
        auto res = _client.request(
            "GET", _config.endpoint, "/latest/instance-secrets/" + std::string(name), {},
            "text/plain", agent, {{"X-aws-ec2-metadata-token", token->second}});
        OPENSSL_cleanse(token->second.data(), token->second.size());
        if (!res) {
            return std::nullopt;
        }
        std::optional<secret_bytes> out;
        if (res->first == 200) {
            out.emplace(std::span<const std::uint8_t>(
                reinterpret_cast<const std::uint8_t*>(res->second.data()), res->second.size()));
        }
        OPENSSL_cleanse(res->second.data(), res->second.size());
        return out;
    }

    [[nodiscard]] static auto valid_name(std::string_view name) -> bool {
        if (name.empty() || name.size() > max_name_size) {
            return false;
        }
        for (const char c : name) {
            const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                            (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.';
            if (!ok) {
                return false;
            }
        }
        return name != "." && name != "..";
    }

private:
    static constexpr std::string_view agent = "kythira-hsm-unseal";

    imds_config _config;
    kythira::mtls::client _client;
};

}  // namespace kythira::hsm
