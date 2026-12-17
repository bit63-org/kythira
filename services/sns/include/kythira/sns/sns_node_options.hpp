// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file sns_node_options.hpp
/// @brief `sns_node`'s settings from its environment
///        (`.kiro/specs/sns-compatible-notifications/` task 9).
///
// clang-format off
/// | Variable | Default | Meaning |
/// |---|---|---|
/// | `SNS_LISTEN` | `0.0.0.0:9911` | the API listener, `host:port` (port 0 picks one) |
/// | `SNS_TLS_CERT`, `SNS_TLS_KEY` | | the listener's certificate chain and key |
/// | `SNS_ALLOW_PLAINTEXT` | off | serve HTTP instead of HTTPS (development only) |
/// | `SNS_ENDPOINT` | `http(s)://localhost:<port>` | the public URL that `SubscribeURL`, `UnsubscribeURL` and `SigningCertURL` name |
/// | `SNS_REGION` | `us-east-1` | the region SigV4 scopes and ARNs name |
/// | `SNS_PARTITION` | `aws` | the ARN partition |
/// | `SNS_STATIC_KEYS_FILE` | required | static access keys (core's `static_keys_file.hpp`) |
/// | `SNS_SIGNING_KEY_FILE`, `SNS_SIGNING_CERT_FILE` | | the message-signing key and its certificate, PEM (`doc/signatures.md`); both or neither, and without them a key is generated at start |
/// | `SNS_HTTP_CA` | system store | the roots HTTPS subscription endpoints must chain to |
/// | `SNS_SQS_ENDPOINT` | | Kythira SQS's API, `scheme://host[:port]`, for every queue not in `SNS_AWS_SQS_ACCOUNTS` |
/// | `SNS_SQS_ACCESS_KEY_ID`, `SNS_SQS_SECRET_KEY_FILE` | | the key SNS signs those sends with |
/// | `SNS_SQS_CA` | system store | the roots Kythira SQS's certificate chains to |
/// | `SNS_AWS_SQS_ACCOUNTS` | | accounts whose queues are real Amazon SQS queues, comma-separated |
/// | `SNS_AWS_ACCESS_KEY_ID`, `SNS_AWS_SECRET_KEY_FILE`, `SNS_AWS_SESSION_TOKEN_FILE` | | the AWS credentials for those sends; required with `SNS_AWS_SQS_ACCOUNTS` |
/// | `SNS_SMTP_RELAY` | | `host:port` of the relay for `email` and `email-json`; unset turns email off |
/// | `SNS_SMTP_TLS` | `starttls` | `starttls`, `implicit` (port 465) or `none` |
/// | `SNS_SMTP_USERNAME`, `SNS_SMTP_PASSWORD_FILE` | | `AUTH PLAIN` |
/// | `SNS_SMTP_FROM` | `no-reply@sns.kythira` | the envelope sender and `From:` |
/// | `SNS_COMPAT` | | compatibility switches, `name=value` comma-separated (`sns_compat_profile.hpp`) |
/// | `SNS_MAX_BODY_BYTES` | 4194304 | the largest request body the listener reads |
/// | `SNS_DELIVERY_IDLE_MS` | 200 | how long the delivery thread waits after a pass that delivered nothing |
/// | `SNS_FORWARD_SECRET` | | the cluster's shared secret, at least 16 bytes: followers forward commands to the leader and fetch publish log segments from peers signed with it (`sns_forward.hpp`) |
/// | `KYTHIRA_SNS_ROLES` | `gateway,front_end,data,delivery` | the layers this node runs: `gateway` takes clients' requests and checks their signatures, `front_end` runs the API, `data` holds a replica, `delivery` runs delivery workers and holds the delivery credentials (`doc/configuration.md`) |
/// | `SNS_DATA_ENDPOINTS` | | base URLs of the data nodes' SNS listeners, comma-separated; required by a front end or delivery node without the `data` role |
/// | `SNS_FRONT_END_ENDPOINTS` | | base URLs of the front ends' SNS listeners, comma-separated; required by a gateway without the `front_end` role |
/// | `SNS_DELIVERY_ENDPOINTS` | | base URLs of the delivery nodes' SNS listeners, comma-separated; required by a front end without the `delivery` role, which hands them Subscribe's confirmations |
/// | `SNS_MEMBERSHIP_INTERVAL_MS` | 5000 | how often a delivery node reports its backlog and latency to the delivery layer's member list and reads its drain state (`sns_delivery_membership.hpp`) |
/// | `SNS_PLACEMENT_GROUP` | | the placement group (zone, rack) a delivery node reports, which the capacity controller spreads members over |
/// | `SNS_IDENTITY_CLUSTER` | `default` | the cluster part of the layer identities this node accepts over TLS (`sns_layers.hpp`) |
// clang-format on
///
/// Everything is checked here, before a port is bound; a refusal names the
/// variable. Secrets are read from files, never from the environment.

#include <raft/layer_roles.hpp>

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace kythira::sns {

struct sns_node_options {
    std::string _listen_host = "0.0.0.0";
    std::uint16_t _listen_port = 9911;
    std::string _tls_cert_path;
    std::string _tls_key_path;
    bool _allow_plaintext = false;
    /// Empty: derived from the listener once its port is known.
    std::string _endpoint;
    std::string _region = "us-east-1";
    std::string _partition = "aws";
    std::string _static_keys_file;
    std::string _signing_key_file;
    std::string _signing_cert_file;
    std::string _http_ca;
    std::string _sqs_endpoint;
    std::string _sqs_access_key_id;
    std::string _sqs_secret_key_file;
    std::string _sqs_ca;
    std::vector<std::string> _aws_sqs_accounts;
    std::string _aws_access_key_id;
    std::string _aws_secret_key_file;
    std::string _aws_session_token_file;
    std::string _smtp_relay;
    /// `starttls`, `implicit` or `none`.
    std::string _smtp_tls = "starttls";
    std::string _smtp_username;
    std::string _smtp_password_file;
    std::string _smtp_from = "no-reply@sns.kythira";
    std::vector<std::pair<std::string, std::string>> _compat;
    std::uint64_t _max_body_bytes = std::uint64_t{4} * 1024 * 1024;
    std::uint64_t _delivery_idle_ms = 200;
    std::string _forward_secret;
    layers::role_set _roles{layers::role::gateway, layers::role::front_end, layers::role::data,
                            layers::role::delivery};
    std::vector<std::string> _data_endpoints;
    std::vector<std::string> _front_end_endpoints;
    std::vector<std::string> _delivery_endpoints;
    std::uint64_t _membership_interval_ms = 5000;
    std::string _placement_group;
    std::string _identity_cluster = "default";

    [[nodiscard]] auto has(layers::role r) const -> bool { return _roles.has(r); }
};

/// Reads one variable; nullopt when unset.
using sns_env = std::function<std::optional<std::string>(std::string_view)>;

namespace node_options_detail {

[[nodiscard]] inline auto parse_u64(std::string_view s) -> std::optional<std::uint64_t> {
    if (s.empty() || s.size() > 19) {
        return std::nullopt;
    }
    std::uint64_t v = 0;
    for (const char c : s) {
        if (c < '0' || c > '9') {
            return std::nullopt;
        }
        v = v * 10 + static_cast<std::uint64_t>(c - '0');
    }
    return v;
}

[[nodiscard]] inline auto parse_flag(std::string_view s) -> std::optional<bool> {
    if (s == "1" || s == "true" || s == "on" || s == "yes") {
        return true;
    }
    if (s.empty() || s == "0" || s == "false" || s == "off" || s == "no") {
        return false;
    }
    return std::nullopt;
}

/// `host:port`, with an IPv6 host in brackets; nullopt when malformed.
[[nodiscard]] inline auto parse_host_port(std::string_view v)
    -> std::optional<std::pair<std::string, std::uint16_t>> {
    const auto colon = v.rfind(':');
    if (colon == std::string_view::npos || colon == 0) {
        return std::nullopt;
    }
    const auto port = parse_u64(v.substr(colon + 1));
    if (!port || *port > 65535) {
        return std::nullopt;
    }
    std::string host(v.substr(0, colon));
    if (host.size() > 2 && host.front() == '[' && host.back() == ']') {
        host = host.substr(1, host.size() - 2);
    }
    return std::pair{std::move(host), static_cast<std::uint16_t>(*port)};
}

[[nodiscard]] inline auto is_base_url(std::string_view v) -> bool {
    return (v.starts_with("http://") || v.starts_with("https://")) && !v.ends_with("/") &&
           v.find("://") + 3 < v.size();
}

[[nodiscard]] inline auto split_list(std::string_view v) -> std::vector<std::string> {
    std::vector<std::string> out;
    while (!v.empty()) {
        const auto comma = v.find(',');
        if (const auto item = v.substr(0, comma); !item.empty()) {
            out.emplace_back(item);
        }
        v = comma == std::string_view::npos ? std::string_view() : v.substr(comma + 1);
    }
    return out;
}

[[nodiscard]] inline auto is_account(std::string_view v) -> bool {
    return v.size() == 12 && v.find_first_not_of("0123456789") == std::string_view::npos;
}

}  // namespace node_options_detail

/// The options, or the refusal to print.
[[nodiscard]] inline auto sns_node_options_from_env(const sns_env& env)
    -> std::variant<sns_node_options, std::string> {
    using namespace node_options_detail;
    sns_node_options o;
    const auto get = [&](std::string_view name) { return env(name); };
    const auto get_or = [&](std::string_view name, const std::string& fallback) {
        return get(name).value_or(fallback);
    };
    if (const auto v = get("SNS_LISTEN")) {
        const auto hp = parse_host_port(*v);
        if (!hp) {
            return std::string("SNS_LISTEN must be host:port, got '" + *v + "'");
        }
        o._listen_host = hp->first;
        o._listen_port = hp->second;
    }
    if (const auto v = get("SNS_ALLOW_PLAINTEXT")) {
        const auto f = parse_flag(*v);
        if (!f) {
            return std::string("SNS_ALLOW_PLAINTEXT must be on or off");
        }
        o._allow_plaintext = *f;
    }
    o._tls_cert_path = get_or("SNS_TLS_CERT", "");
    o._tls_key_path = get_or("SNS_TLS_KEY", "");
    if (!o._allow_plaintext && (o._tls_cert_path.empty() || o._tls_key_path.empty())) {
        return std::string(
            "SNS_TLS_CERT and SNS_TLS_KEY are required unless SNS_ALLOW_PLAINTEXT=on");
    }
    o._endpoint = get_or("SNS_ENDPOINT", "");
    if (!o._endpoint.empty() && !is_base_url(o._endpoint)) {
        return std::string("SNS_ENDPOINT must be http(s)://host[:port] with no trailing slash");
    }
    o._region = get_or("SNS_REGION", o._region);
    o._partition = get_or("SNS_PARTITION", o._partition);
    if (o._region.empty() || o._partition.empty()) {
        return std::string("SNS_REGION and SNS_PARTITION must not be empty");
    }
    o._static_keys_file = get_or("SNS_STATIC_KEYS_FILE", "");
    if (o._static_keys_file.empty()) {
        return std::string("SNS_STATIC_KEYS_FILE is required");
    }
    o._signing_key_file = get_or("SNS_SIGNING_KEY_FILE", "");
    o._signing_cert_file = get_or("SNS_SIGNING_CERT_FILE", "");
    if (o._signing_key_file.empty() != o._signing_cert_file.empty()) {
        return std::string("SNS_SIGNING_KEY_FILE and SNS_SIGNING_CERT_FILE go together");
    }
    o._http_ca = get_or("SNS_HTTP_CA", "");

    o._sqs_endpoint = get_or("SNS_SQS_ENDPOINT", "");
    if (!o._sqs_endpoint.empty() && !is_base_url(o._sqs_endpoint)) {
        return std::string("SNS_SQS_ENDPOINT must be http(s)://host[:port] with no trailing slash");
    }
    o._sqs_access_key_id = get_or("SNS_SQS_ACCESS_KEY_ID", "");
    o._sqs_secret_key_file = get_or("SNS_SQS_SECRET_KEY_FILE", "");
    o._sqs_ca = get_or("SNS_SQS_CA", "");
    if (!o._sqs_endpoint.empty() &&
        (o._sqs_access_key_id.empty() || o._sqs_secret_key_file.empty())) {
        return std::string(
            "SNS_SQS_ENDPOINT needs SNS_SQS_ACCESS_KEY_ID and SNS_SQS_SECRET_KEY_FILE");
    }

    if (const auto v = get("SNS_AWS_SQS_ACCOUNTS")) {
        o._aws_sqs_accounts = split_list(*v);
        for (const auto& a : o._aws_sqs_accounts) {
            if (!is_account(a)) {
                return std::string("SNS_AWS_SQS_ACCOUNTS items must be 12-digit accounts, got '" +
                                   a + "'");
            }
        }
    }
    o._aws_access_key_id = get_or("SNS_AWS_ACCESS_KEY_ID", "");
    o._aws_secret_key_file = get_or("SNS_AWS_SECRET_KEY_FILE", "");
    o._aws_session_token_file = get_or("SNS_AWS_SESSION_TOKEN_FILE", "");
    if (!o._aws_sqs_accounts.empty() &&
        (o._aws_access_key_id.empty() || o._aws_secret_key_file.empty())) {
        return std::string(
            "SNS_AWS_SQS_ACCOUNTS needs SNS_AWS_ACCESS_KEY_ID and SNS_AWS_SECRET_KEY_FILE");
    }

    o._smtp_relay = get_or("SNS_SMTP_RELAY", "");
    if (!o._smtp_relay.empty() && !parse_host_port(o._smtp_relay)) {
        return std::string("SNS_SMTP_RELAY must be host:port");
    }
    o._smtp_tls = get_or("SNS_SMTP_TLS", o._smtp_tls);
    if (o._smtp_tls != "starttls" && o._smtp_tls != "implicit" && o._smtp_tls != "none") {
        return std::string("SNS_SMTP_TLS must be starttls, implicit or none");
    }
    o._smtp_username = get_or("SNS_SMTP_USERNAME", "");
    o._smtp_password_file = get_or("SNS_SMTP_PASSWORD_FILE", "");
    if (o._smtp_username.empty() != o._smtp_password_file.empty()) {
        return std::string("SNS_SMTP_USERNAME and SNS_SMTP_PASSWORD_FILE go together");
    }
    o._smtp_from = get_or("SNS_SMTP_FROM", o._smtp_from);
    if (o._smtp_from.find('@') == std::string::npos) {
        return std::string("SNS_SMTP_FROM must be an email address");
    }

    if (const auto v = get("SNS_COMPAT"); v && !v->empty()) {
        for (const auto& item : split_list(*v)) {
            const auto eq = item.find('=');
            if (eq == std::string::npos || eq == 0) {
                return std::string("SNS_COMPAT items must be name=value");
            }
            o._compat.emplace_back(item.substr(0, eq), item.substr(eq + 1));
        }
    }
    if (const auto v = get("SNS_MAX_BODY_BYTES")) {
        const auto n = parse_u64(*v);
        if (!n || *n < 1024) {
            return std::string("SNS_MAX_BODY_BYTES must be a number of at least 1024");
        }
        o._max_body_bytes = *n;
    }
    if (const auto v = get("SNS_DELIVERY_IDLE_MS")) {
        const auto n = parse_u64(*v);
        if (!n || *n < 10 || *n > 60'000) {
            return std::string("SNS_DELIVERY_IDLE_MS must be from 10 to 60000");
        }
        o._delivery_idle_ms = *n;
    }
    if (const auto v = get("SNS_MEMBERSHIP_INTERVAL_MS")) {
        const auto n = parse_u64(*v);
        if (!n || *n < 100 || *n > 600'000) {
            return std::string("SNS_MEMBERSHIP_INTERVAL_MS must be from 100 to 600000");
        }
        o._membership_interval_ms = *n;
    }
    o._placement_group = get_or("SNS_PLACEMENT_GROUP", "");
    o._forward_secret = get_or("SNS_FORWARD_SECRET", "");
    if (!o._forward_secret.empty() && o._forward_secret.size() < 16) {
        return std::string("SNS_FORWARD_SECRET must be at least 16 bytes");
    }
    if (const auto v = get("KYTHIRA_SNS_ROLES")) {
        try {
            o._roles = layers::role_set::parse(
                *v,
                layers::role_set{layers::role::gateway, layers::role::front_end, layers::role::data,
                                 layers::role::segments, layers::role::delivery});
        } catch (const std::invalid_argument& e) {
            return std::string("KYTHIRA_SNS_ROLES: ") + e.what();
        }
        if (o._roles.has(layers::role::segments)) {
            // The publish log on segment volumes is a later part of task 9.
            return std::string("KYTHIRA_SNS_ROLES: segments is not served yet");
        }
        if (o._roles.empty()) {
            return std::string(
                "KYTHIRA_SNS_ROLES must name at least one of gateway, front_end, "
                "data, delivery");
        }
    }
    for (const auto* name :
         {"SNS_DATA_ENDPOINTS", "SNS_FRONT_END_ENDPOINTS", "SNS_DELIVERY_ENDPOINTS"}) {
        const std::string_view n(name);
        auto& into = n == "SNS_DATA_ENDPOINTS"        ? o._data_endpoints
                     : n == "SNS_FRONT_END_ENDPOINTS" ? o._front_end_endpoints
                                                      : o._delivery_endpoints;
        for (const auto& url : split_list(get_or(name, ""))) {
            if (!is_base_url(url)) {
                return std::string(name) +
                       " items must be scheme://host:port with no trailing slash";
            }
            into.push_back(url);
        }
    }
    if ((o.has(layers::role::front_end) || o.has(layers::role::delivery)) &&
        !o.has(layers::role::data) && o._data_endpoints.empty()) {
        return std::string(
            "SNS_DATA_ENDPOINTS is required by a front end or delivery node without the data "
            "role");
    }
    if (o.has(layers::role::front_end) && !o.has(layers::role::delivery) &&
        o._delivery_endpoints.empty()) {
        return std::string(
            "SNS_DELIVERY_ENDPOINTS is required by a front end without the delivery role: it "
            "hands Subscribe's confirmations to a delivery node");
    }
    if (!o.has(layers::role::delivery)) {
        // Requirement 10.5: the credentials for real SQS, Kythira SQS and
        // SMTP live on delivery nodes alone.
        for (const auto* name :
             {"SNS_SQS_ENDPOINT", "SNS_SQS_ACCESS_KEY_ID", "SNS_SQS_SECRET_KEY_FILE",
              "SNS_AWS_SQS_ACCOUNTS", "SNS_AWS_ACCESS_KEY_ID", "SNS_AWS_SECRET_KEY_FILE",
              "SNS_AWS_SESSION_TOKEN_FILE", "SNS_SMTP_RELAY", "SNS_SMTP_USERNAME",
              "SNS_SMTP_PASSWORD_FILE"}) {
            if (const auto v = get(name); v && !v->empty()) {
                return std::string(name) +
                       " is set on a node without the delivery role: delivery credentials "
                       "belong on delivery nodes alone";
            }
        }
    }
    if (o.has(layers::role::gateway) && !o.has(layers::role::front_end) &&
        o._front_end_endpoints.empty()) {
        return std::string(
            "SNS_FRONT_END_ENDPOINTS is required by a gateway without the front_end role");
    }
    if (!o.has(layers::role::data) && o._forward_secret.empty()) {
        return std::string(
            "SNS_FORWARD_SECRET is required without the data role: every call to the data "
            "layer is signed with it");
    }
    if (o.has(layers::role::gateway) != o.has(layers::role::front_end) &&
        o._forward_secret.empty()) {
        return std::string(
            "SNS_FORWARD_SECRET is required when gateways and front ends run apart: a gateway's "
            "calls to a front end are signed with it");
    }
    if (o.has(layers::role::front_end) != o.has(layers::role::delivery) &&
        o._forward_secret.empty()) {
        return std::string(
            "SNS_FORWARD_SECRET is required when front ends and delivery nodes run apart: "
            "confirmations are handed over signed with it");
    }
    o._identity_cluster = get_or("SNS_IDENTITY_CLUSTER", o._identity_cluster);
    if (o._identity_cluster.empty() || o._identity_cluster.size() > 128 ||
        o._identity_cluster.find_first_not_of("abcdefghijklmnopqrstuvwxyz"
                                              "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~") !=
            std::string::npos) {
        return std::string(
            "SNS_IDENTITY_CLUSTER must be 1-128 letters, digits, '-', '.', '_' or '~'");
    }
    return o;
}

}  // namespace kythira::sns
