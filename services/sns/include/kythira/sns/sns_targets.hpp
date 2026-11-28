// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file sns_targets.hpp
/// @brief Where a delivery goes (`.kiro/specs/sns-compatible-notifications/`
///        task 6, design "Delivery", Requirements 6.3-6.6).
///
/// A delivery worker (`sns_delivery.hpp`) turns each message into one
/// request per matching subscription: an SQS send, an HTTP POST or an
/// email. This header holds those requests and the `delivery_targets` that
/// carry them out. The targets are plain functions so the module stays
/// transport-free and testable; the daemon binds them:
///
/// - `_kythira_sqs`: Kythira SQS, in-process when SQS runs in the same
///   daemon and through its API otherwise (Requirement 6.3). The SNS module
///   never links the SQS module (`boundary-allow.txt`), so the daemon
///   supplies the call.
/// - `_aws_sqs`: real Amazon SQS with configured credentials. A queue goes
///   here when its ARN's account is one of `_aws_sqs_accounts`; every other
///   queue is Kythira's. An explicit list, not a guess from the region,
///   because a Kythira cluster usually uses AWS's region names.
/// - `_http`: one POST to an HTTP or HTTPS endpoint, with the timeout SNS
///   uses (15 seconds).
/// - `_smtp`: an SMTP relay. Unset means email is off (Requirement 6.5):
///   such deliveries are refused, and go to the dead-letter queue when the
///   subscription has one.
///
/// Every target answers a `delivery_result`: delivered, retry (the delivery
/// policy decides when), or refused, which SNS does not retry and sends
/// straight to the dead-letter queue (an SQS queue that does not exist or
/// refuses for permissions, design "Error handling").

#include <kythira/sns/sns_delivery_format.hpp>
#include <kythira/sns/sns_query.hpp>

#include <algorithm>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace kythira::sns {

enum class delivery_outcome : std::uint8_t {
    delivered,
    /// Try again by the delivery policy.
    retry,
    /// Never succeeds as sent: straight to the dead-letter queue.
    refused,
};

struct delivery_result {
    delivery_outcome _outcome = delivery_outcome::delivered;
    /// Why it failed, for the dead-letter message and the logs.
    std::string _error_code{};
    std::string _error_message{};

    [[nodiscard]] static auto ok() -> delivery_result { return {}; }
    [[nodiscard]] static auto retry(std::string code, std::string message = {}) -> delivery_result {
        return {delivery_outcome::retry, std::move(code), std::move(message)};
    }
    [[nodiscard]] static auto refused(std::string code, std::string message = {})
        -> delivery_result {
        return {delivery_outcome::refused, std::move(code), std::move(message)};
    }
};

/// One message to one SQS queue: the SNS envelope or, with raw delivery,
/// the message itself with its attributes as SQS message attributes.
struct sqs_delivery {
    std::string _queue_arn{};
    std::string _body{};
    message_attributes _attributes{};
    /// FIFO topics deliver only to FIFO queues and pass both ids on.
    std::string _group_id{};
    std::string _dedup_id{};

    friend auto operator==(const sqs_delivery&, const sqs_delivery&) -> bool = default;
};

/// One POST to an HTTP or HTTPS endpoint.
struct http_delivery {
    std::string _url{};
    header_list _headers{};
    std::string _body{};

    friend auto operator==(const http_delivery&, const http_delivery&) -> bool = default;
};

/// One email through the SMTP relay.
struct email_delivery {
    std::string _to{};
    std::string _subject{};
    std::string _body{};
    /// `email-json` sends the envelope as JSON; `email` sends text.
    bool _json = false;

    friend auto operator==(const email_delivery&, const email_delivery&) -> bool = default;
};

using delivery_request = std::variant<sqs_delivery, http_delivery, email_delivery>;

/// The timeout SNS gives an HTTP endpoint to answer.
inline constexpr std::int64_t k_http_delivery_timeout_ms = 15'000;

/// What an HTTP answer means for the delivery. 2xx is delivered. 429 and
/// 5xx are retried, as is no answer at all (pass 0). Any other status is a
/// client-side error SNS does not retry; the message goes to the
/// dead-letter queue. Task 12's recordings confirm the 4xx rule against
/// real SNS.
[[nodiscard]] inline auto http_status_result(int status) -> delivery_result {
    if (status >= 200 && status < 300) {
        return delivery_result::ok();
    }
    const auto code =
        status == 0 ? std::string("ConnectionFailure") : "HttpStatus" + std::to_string(status);
    if (status == 0 || status == 429 || status >= 500) {
        return delivery_result::retry(code);
    }
    return delivery_result::refused(code);
}

struct delivery_targets {
    std::function<delivery_result(const sqs_delivery&)> _kythira_sqs{};
    std::function<delivery_result(const sqs_delivery&)> _aws_sqs{};
    std::function<delivery_result(const http_delivery&)> _http{};
    std::function<delivery_result(const email_delivery&)> _smtp{};
    /// Accounts whose queues are real Amazon SQS queues.
    std::vector<std::string> _aws_sqs_accounts{};

    /// Whether a queue ARN names a real Amazon SQS queue.
    [[nodiscard]] auto is_aws_queue(std::string_view queue_arn) const -> bool {
        // arn:<partition>:sqs:<region>:<account>:<name>
        std::string_view rest = queue_arn;
        for (int i = 0; i < 4; ++i) {
            const auto colon = rest.find(':');
            if (colon == std::string_view::npos) {
                return false;
            }
            rest.remove_prefix(colon + 1);
        }
        const auto account = rest.substr(0, rest.find(':'));
        return std::ranges::find(_aws_sqs_accounts, account) != _aws_sqs_accounts.end();
    }

    /// Carries out one request on the target its kind and address pick.
    [[nodiscard]] auto deliver(const delivery_request& r) const -> delivery_result {
        if (const auto* q = std::get_if<sqs_delivery>(&r)) {
            const auto& f = is_aws_queue(q->_queue_arn) ? _aws_sqs : _kythira_sqs;
            if (!f) {
                return delivery_result::refused("NoTarget", "no SQS target for " + q->_queue_arn);
            }
            return f(*q);
        }
        if (const auto* h = std::get_if<http_delivery>(&r)) {
            if (!_http) {
                return delivery_result::refused("NoTarget", "HTTP delivery is not configured");
            }
            return _http(*h);
        }
        const auto& e = std::get<email_delivery>(r);
        if (!_smtp) {
            return delivery_result::refused("NoTarget", "no SMTP relay is configured");
        }
        return _smtp(e);
    }
};

}  // namespace kythira::sns
