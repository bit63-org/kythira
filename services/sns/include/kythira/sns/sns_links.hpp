// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file sns_links.hpp
/// @brief The unsigned links SNS's documents carry
///        (`.kiro/specs/sns-compatible-notifications/` task 9, the gap task 7
///        left): a `SubscribeURL` confirms and an `UnsubscribeURL`
///        unsubscribes without a signature.
///
/// A `SubscriptionConfirmation` hands the endpoint owner a `SubscribeURL`,
/// `<endpoint>?Action=ConfirmSubscription&TopicArn=<arn>&Token=<token>`,
/// which they open in a browser or with `curl`: no AWS credentials, no
/// signature. On SNS the token is the authorization, valid three days. The
/// front end sends every request to SigV4, so this route is set as its
/// public route (`front_end::set_public_route`), tried for unsigned GETs
/// before authentication:
///
/// - only a `GET` of `/` whose query names `Action=ConfirmSubscription`
///   and carries neither an `Authorization` header nor any `X-Amz-*`
///   parameter (a presigned URL goes through SigV4 as before, so a signed
///   request is never weakened to the token check);
/// - the topic comes from `TopicArn` as the front end would resolve it, and
///   `sns_service::confirm_subscription` does the rest, so the answer is the
///   same `ConfirmSubscriptionResponse` (or error) a signed call gets.
///
/// A `SubscribeURL` never sets `AuthenticateOnUnsubscribe`: SNS honours it
/// only on a signed call, so the route drops it.
///
/// Every notification carries an `UnsubscribeURL`,
/// `<endpoint>?Action=Unsubscribe&SubscriptionArn=<arn>`. Opened unsigned
/// (the same checks), it unsubscribes unless the subscription was confirmed
/// with `AuthenticateOnUnsubscribe=true`; then, or when the subscription is
/// not found, the request goes on to SigV4, which refuses it unsigned.

#include <kythira/sns/sns_errors.hpp>
#include <kythira/sns/sns_front_end.hpp>
#include <kythira/sns/sns_operations.hpp>
#include <kythira/sns/sns_query.hpp>
#include <kythira/sns/sns_service.hpp>
#include <kythira/sns/sns_topic_policy.hpp>

#include <raft/aws_query_protocol.hpp>

#include <exception>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::sns {

/// A route for the front end's unsigned GETs: answers the ones it serves,
/// nullopt for the rest.
using public_route = std::function<std::optional<front_end_response>(const front_end_request&)>;

namespace links_detail {

[[nodiscard]] inline auto answer(unsigned status, std::string body, const std::string& id)
    -> front_end_response {
    front_end_response r;
    r._status = status;
    r._headers = {{"Content-Type", "text/xml"}, {"x-amzn-RequestId", id}};
    r._body = std::move(body);
    return r;
}

/// The parameters of an unsigned `GET /`, or nullopt for any other
/// request: signed by header or presigned, SigV4 decides.
[[nodiscard]] inline auto unsigned_link(const front_end_request& req) -> std::optional<param_map> {
    if (req._method != "GET" || req._path != "/" ||
        !front_end_detail::header_value(req, "authorization").empty()) {
        return std::nullopt;
    }
    const auto form = aws_query::form::parse(req._query);
    if (!form) {
        return std::nullopt;
    }
    param_map all;
    for (const auto& [k, v] : form->params()) {
        if (front_end_detail::is_signature_param(k)) {
            return std::nullopt;  // presigned: SigV4 decides
        }
        all.emplace(k, v);
    }
    return all;
}

/// A call context for a link: the token or the link is the
/// authorization, so nothing else is checked.
[[nodiscard]] inline auto link_context(std::string operation, const std::string& id,
                                       const std::string& region, const std::string& partition)
    -> call_context {
    call_context ctx;
    ctx._operation = std::move(operation);
    ctx._request_id = id;
    ctx._region = region;
    ctx._partition = partition;
    ctx._authorize = [](const aws_auth::authz_request&) -> std::optional<sns_error> {
        return std::nullopt;
    };
    ctx._authorized = true;
    return ctx;
}

}  // namespace links_detail

/// The route that confirms a subscription from its `SubscribeURL`.
/// `service` outlives the route; `region` and `partition` are the front
/// end's, so a link for a topic elsewhere names no topic here.
[[nodiscard]] inline auto subscription_link_route(sns_service& service, std::string region,
                                                  std::string partition) -> public_route {
    return [&service, region = std::move(region), partition = std::move(partition)](
               const front_end_request& req) -> std::optional<front_end_response> {
        auto all = links_detail::unsigned_link(req);
        if (!all) {
            return std::nullopt;
        }
        // Honoured on signed calls only.
        all->erase("AuthenticateOnUnsubscribe");
        const params in(*all);
        if (in.get("Action") != std::optional<std::string_view>("ConfirmSubscription")) {
            return std::nullopt;
        }
        const auto id = front_end_detail::new_request_id();
        if (const auto v = in.get("Version"); v && *v != api_version) {
            const auto e = invalid_action("ConfirmSubscription");
            return links_detail::answer(e._status, error_document(e, id), id);
        }
        auto ctx = links_detail::link_context("ConfirmSubscription", id, region, partition);
        const auto arn = in.get("TopicArn");
        if (arn) {
            ctx._topic = parse_topic_arn(*arn);
            ctx._topic_arn = std::string(*arn);
        }
        if (!ctx._topic) {
            const auto e = invalid_parameter("TopicArn");
            return links_detail::answer(e._status, error_document(e, id), id);
        }
        try {
            auto out = service.confirm_subscription(ctx, in);
            if (!out) {
                return links_detail::answer(out.error()._status, error_document(out.error(), id),
                                            id);
            }
            return links_detail::answer(
                200, aws_query::response_xml("ConfirmSubscription", xml_namespace, *out, id), id);
        } catch (const std::exception&) {
            const auto e = internal_error();
            return links_detail::answer(e._status, error_document(e, id), id);
        }
    };
}

/// The route that unsubscribes from an `UnsubscribeURL`, under the same
/// terms as `subscription_link_route`.
[[nodiscard]] inline auto unsubscribe_link_route(sns_service& service, std::string region,
                                                 std::string partition) -> public_route {
    return [&service, region = std::move(region), partition = std::move(partition)](
               const front_end_request& req) -> std::optional<front_end_response> {
        const auto all = links_detail::unsigned_link(req);
        if (!all) {
            return std::nullopt;
        }
        const params in(*all);
        if (in.get("Action") != std::optional<std::string_view>("Unsubscribe")) {
            return std::nullopt;
        }
        const auto id = front_end_detail::new_request_id();
        if (const auto v = in.get("Version"); v && *v != api_version) {
            const auto e = invalid_action("Unsubscribe");
            return links_detail::answer(e._status, error_document(e, id), id);
        }
        auto ctx = links_detail::link_context("Unsubscribe", id, region, partition);
        const auto arn = in.get("SubscriptionArn");
        if (arn) {
            // The topic is the subscription ARN without its last part.
            const auto topic_arn = arn->substr(0, arn->rfind(':'));
            ctx._topic = parse_topic_arn(topic_arn);
            ctx._topic_arn = std::string(topic_arn);
        }
        if (!arn || !ctx._topic) {
            const auto e = invalid_parameter("SubscriptionArn");
            return links_detail::answer(e._status, error_document(e, id), id);
        }
        try {
            auto out = service.unsubscribe_unsigned(ctx, in);
            if (!out) {
                return std::nullopt;  // authenticated only: SigV4 decides
            }
            if (!*out) {
                return links_detail::answer(out->error()._status, error_document(out->error(), id),
                                            id);
            }
            return links_detail::answer(
                200, aws_query::response_xml("Unsubscribe", xml_namespace, **out, id), id);
        } catch (const std::exception&) {
            const auto e = internal_error();
            return links_detail::answer(e._status, error_document(e, id), id);
        }
    };
}

/// Tries each route in turn; the first answer wins.
[[nodiscard]] inline auto chain_routes(std::vector<public_route> routes) -> public_route {
    return [routes = std::move(routes)](
               const front_end_request& req) -> std::optional<front_end_response> {
        for (const auto& r : routes) {
            if (r) {
                if (auto out = r(req)) {
                    return out;
                }
            }
        }
        return std::nullopt;
    };
}

}  // namespace kythira::sns
