// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file sns_kms.hpp
/// @brief The daemon's key provider for SSE topics
///        (`.kiro/specs/sns-compatible-notifications/` tasks 8 and 9,
///        Requirement 9.1).
///
/// A topic with `KmsMasterKeyId` has its messages sealed by the front end
/// and opened by delivery workers (`sns_sse.hpp`) under data keys from one
/// shared `kms_provider::key_provider`. `SNS_KMS` picks it:
///
/// - `local`: `local_kms_provider` over a passphrase file. Every front end
///   and delivery node must read the same passphrase, since a data key one
///   wraps another unwraps. For development and single-site clusters.
/// - `aws`: AWS KMS, signed with this node's `SNS_KMS_*` credentials
///   (never the delivery credentials: a front end holds no
///   `SNS_AWS_*`, Requirement 10.5).
/// - `kythira`: a Kythira KMS on another cluster, as its trusted service.
///
/// Off, a publish to an SSE topic answers `KMSNotFound`, and a delivery
/// node keeps a sealed message back until a node that can open it takes
/// the partition.

#include <kythira/sns/sns_node_options.hpp>

#include <raft/kms_https_client.hpp>
#include <raft/kms_key_provider.hpp>
#include <raft/kms_key_provider_aws.hpp>
#include <raft/kms_key_provider_kythira.hpp>

#include <functional>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

namespace kythira::sns {

/// Reads a secret file whole; throws naming `what` when it cannot.
using secret_reader = std::function<std::string(const std::string& path, std::string_view what)>;

/// The provider `k` asks for; an empty one when `SNS_KMS=off`.
/// @throws std::invalid_argument or std::runtime_error for a file that
///         cannot be read or a provider that refuses its settings.
[[nodiscard]] inline auto make_sns_kms_provider(const sns_kms_options& k, const secret_reader& read)
    -> kms_provider::key_provider {
    if (!k.enabled()) {
        return {};
    }
    if (k._provider == "local") {
        auto passphrase = read(k._passphrase_file, "SNS_KMS_PASSPHRASE_FILE");
        while (!passphrase.empty() && (passphrase.back() == '\n' || passphrase.back() == '\r')) {
            passphrase.pop_back();
        }
        return kms_provider::key_provider(kms_provider::local_kms_provider(std::move(passphrase)));
    }
    const auto secret = read(k._secret_key_file, "SNS_KMS_SECRET_KEY_FILE");
    const auto token = k._session_token_file.empty()
                           ? std::string()
                           : read(k._session_token_file, "SNS_KMS_SESSION_TOKEN_FILE");
    const auto trimmed = [](std::string s) {
        while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ')) {
            s.pop_back();
        }
        return s;
    };
    if (k._provider == "aws") {
        kms_provider::aws_kms_config kc;
        kc._region = k._region;
        kc._endpoint = k._endpoint;
        kc._ca_path = k._ca;
        kc._credentials = [creds = kms_provider::aws_kms_credentials{
                               k._access_key_id, trimmed(secret), trimmed(token)}] {
            return creds;
        };
        return kms_provider::key_provider(kms_provider::aws_kms_provider(std::move(kc)));
    }
    if (k._provider == "kythira") {
        service_node::kms_https_config kc;
        kc.endpoint = "https://" + k._endpoint;
        kc.region = k._region;
        kc.access_key_id = k._access_key_id;
        kc.secret_access_key = trimmed(secret);
        kc.session_token = trimmed(token);
        kc.tls.ca_path = k._ca;
        kc.tls.client_certificate = false;
        auto client = std::make_shared<service_node::kms_https_endpoint>(std::move(kc));
        return kms_provider::key_provider(kms_provider::kythira_kms_provider(
            [client]() -> std::shared_ptr<service_node::kms_endpoint> { return client; }, "sns"));
    }
    throw std::invalid_argument("SNS_KMS: unknown provider '" + k._provider + "'");
}

}  // namespace kythira::sns
