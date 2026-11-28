// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file s3_gateway.hpp
/// @brief The S3 gateway apart from the front end
///        (.kiro/specs/s3-compatible-storage/ task 17; Requirements 13.2,
///        14.3-14.5).
///
/// `s3_gateway::serve` is the client-facing half of `s3_service::serve`
/// for a node with the `gateway` role and no front end of its own, or one
/// that spreads requests over several front ends:
///
/// 1. **Classify.** A website request, a CORS preflight and a browser POST
///    upload are not authenticated by SigV4 headers or a presigned URL;
///    they go to the front end as `unauthenticated` calls, which it serves
///    as a co-located node does (a POST upload's signature is a form field
///    inside the body).
/// 2. **Route** by the pinned model, so a request no operation matches is
///    refused here, and find the bucket and key the rate counts against.
/// 3. **Authenticate** (`s3_auth.hpp`): SigV4 header or query, or
///    anonymous. Whatever fails here never reaches a front end.
/// 4. **Verify the body** through `payload_reader`: chunk signatures are
///    checked as the body is read, and the payload hash once it ends. A
///    body that fails is answered here and no front end sees any of it, so
///    nothing can be committed from it (Requirement 14.4).
/// 5. **Hand over** the `authenticated_call` with the verified body and
///    its trailers to the front end its prefix maps to
///    (`front_end_link`), and pass the answer on unchanged.
///
/// The gateway holds an access key resolver (the authorizer) but makes no
/// access decision; the front end owns authorization, rate buckets and
/// everything stored.
///
/// The verified body is collected before the call is sent, up to
/// `max_body_bytes`: the listeners read whole bodies today, so streaming
/// it on would buy nothing until they stream (task 17b), and a body
/// collected first is one a failed front end can be given again. The wire
/// already carries the body as frames for that change.

#include <kythira/s3/s3_auth.hpp>
#include <kythira/s3/s3_authenticated_call.hpp>
#include <kythira/s3/s3_context.hpp>
#include <kythira/s3/s3_http.hpp>
#include <kythira/s3/s3_post_policy.hpp>
#include <kythira/s3/s3_routes.hpp>
#include <kythira/s3/s3_website.hpp>

#include <raft/aws_request_authorizer.hpp>
#include <raft/aws_rest_xml_protocol.hpp>
#include <raft/sigv4_verifier.hpp>

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::s3 {

struct gateway_options {
    /// The region SigV4 scopes must name; empty takes any.
    std::string region = "us-east-1";
    aws_rest_xml::addressing_config addressing;
    /// Hosts served as websites (`service_options::website_domains`).
    std::vector<std::string> website_domains;
    /// The largest body handed to a front end.
    std::uint64_t max_body_bytes = std::uint64_t{256} * 1024 * 1024;
    /// The clock signatures are judged by; the system clock when empty.
    std::function<std::chrono::system_clock::time_point()> clock;
};

template<aws_auth::aws_request_authorizer A> class s3_gateway {
public:
    s3_gateway(A& authorizer, gateway_options options, front_end_link& link)
        : _options(std::move(options)),
          _authorizer(&authorizer),
          _link(&link),
          _rules(s3_rules({_options.region})) {}

    s3_gateway(const s3_gateway&) = delete;
    auto operator=(const s3_gateway&) -> s3_gateway& = delete;
    s3_gateway(s3_gateway&&) = delete;
    auto operator=(s3_gateway&&) -> s3_gateway& = delete;
    ~s3_gateway() = default;

    auto serve(http_request in) -> s3_response {
        authenticated_call call;
        call.request_id = new_request_id();
        auto out = serve_inner(in, call);
        if (!out.header("x-amz-request-id")) {
            out.set("x-amz-request-id", call.request_id);
            out.set("x-amz-id-2", call.request_id);
        }
        return out;
    }

    [[nodiscard]] auto options() const noexcept -> const gateway_options& { return _options; }

private:
    [[nodiscard]] auto now_seconds() const -> std::chrono::sys_seconds {
        return std::chrono::floor<std::chrono::seconds>(
            _options.clock ? _options.clock() : std::chrono::system_clock::now());
    }

    [[nodiscard]] auto too_large() const -> aws_rest_xml::error {
        auto e = aws_rest_xml::errors::make(
            400, "EntityTooLarge", "Your proposed upload exceeds the maximum allowed size");
        e.extra.emplace_back("MaxSizeAllowed", std::to_string(_options.max_body_bytes));
        return e;
    }

    /// The whole body as `src` gives it, or why not.
    [[nodiscard]] auto collect(const body_source& src) const -> aws_rest_xml::result<std::string> {
        return read_all(src, static_cast<std::size_t>(_options.max_body_bytes), too_large());
    }

    auto serve_inner(http_request& in, authenticated_call& call) -> s3_response {
        const bool head = in.method == "HEAD";
        const auto fail = [&](const aws_rest_xml::error& e) {
            return error_response(e, call.request_id, head);
        };
        call.method = in.method;
        call.host = in.host;
        call.target = in.target;
        call.headers = in.headers;
        call.source_ip = in.source_ip;
        call.secure_transport = in.secure_transport;

        const auto qmark = in.target.find('?');
        const std::string_view path = std::string_view(in.target).substr(0, qmark);

        // 1. Requests the front end authenticates itself, or not at all.
        // A website read counts against its key's prefix, as the same read
        // through the API does; a POST upload's key is inside the form, so
        // it goes by bucket alone.
        std::optional<std::string> passthrough;
        if (auto site = website_resource(in.host, in.target, _options.website_domains)) {
            passthrough = *site ? affinity_key((*site)->bucket, (*site)->key) : std::string{};
        } else if (in.method == "OPTIONS" ||
                   (in.method == "POST" && qmark == std::string::npos &&
                    form_boundary(find_header(in.headers, "Content-Type").value_or("")))) {
            auto resource = aws_rest_xml::parse_resource(in.host, path, _options.addressing);
            passthrough = resource ? affinity_key(resource->bucket, {}) : std::string{};
        }
        if (passthrough) {
            auto body = collect(in.body);
            if (!body) {
                return fail(body.error());
            }
            call.kind = call_kind::unauthenticated;
            return _link->call(call, *body, {}, *passthrough);
        }

        // 2. Route.
        const auto has_header = [&](std::string_view name) {
            return find_header(in.headers, name).has_value();
        };
        auto routed = route_request(in.method, in.host, in.target, _options.addressing, has_header);
        if (!routed) {
            return fail(routed.error());
        }

        // 3. Authenticate.
        const std::string_view raw_query = qmark == std::string::npos
                                               ? std::string_view{}
                                               : std::string_view(in.target).substr(qmark + 1);
        const sigv4::request signed_view{in.method, path, raw_query, in.headers, std::nullopt};
        auto auth = authenticate(*_authorizer, signed_view, _rules, now_seconds());
        if (!auth) {
            return fail(auth.error());
        }

        // 4. The body as the signature vouches for it.
        auto reader = std::make_shared<payload_reader>(*auth, signed_view);
        auto body = collect(signed_body(reader, std::move(in.body)));
        if (!body) {
            return fail(body.error());
        }

        // 5. Hand over.
        call.kind = call_kind::authenticated;
        call.auth = auth->kind;
        call.who = auth->who;
        call.signature_age_ms = auth->signature_age_ms;
        const auto& r = routed->resource;
        const auto affinity = affinity_key(
            r.bucket, !r.key.empty() ? r.key : routed->query.get("prefix").value_or(""));
        return _link->call(call, *body, reader->trailers(), affinity);
    }

    gateway_options _options;
    A* _authorizer;
    front_end_link* _link;
    sigv4::service_rules _rules;
};

}  // namespace kythira::s3
