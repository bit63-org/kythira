// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file sns_gateway.hpp
/// @brief The gateway layer's hand-off to front ends
///        (`.kiro/specs/sns-compatible-notifications/` task 9,
///        Requirements 10.1 and 10.5).
///
/// A node with the gateway role and without the front-end role checks a
/// client's SigV4 signature itself (`front_end::admit`) and hands the
/// request on as an *authenticated call*:
///
/// - `POST /_kythira/sns/v1/call` on a front end, signed like every internal
///   call (`sns_forward.hpp`), whose body is the client's request as it
///   arrived (method, path, query, headers, body, source address, whether
///   TLS carried it) and who signed it, in the module's binary codec.
/// - The front end runs everything after authentication on it
///   (`front_end::handle_as`) and answers the client's response (status,
///   headers, body), which the gateway relays as it is.
///
/// The front end trusts the principal because only a holder of the
/// cluster's secret, or a certificate with the gateway's identity, can make
/// the call. The source address and transport travel with it, so
/// `aws:SourceIp` and `aws:SecureTransport` still see the client.
///
/// An unsigned GET (a `SubscribeURL` or `UnsubscribeURL` opened by its
/// recipient, a `SigningCertURL` fetched by a validator) carries no
/// signature to check here: it goes on with no principal, and the front end
/// runs the whole request, its unsigned routes and SigV4 included.
///
/// A call that fails in transit is not retried on another front end: the
/// request may have run. The client gets SNS's retryable InternalError, and
/// its SDK retries as it would any 5xx (FIFO topics deduplicate a retried
/// publish). The next request starts at the next front end.

#include <kythira/sns/sns_codec.hpp>
#include <kythira/sns/sns_errors.hpp>
#include <kythira/sns/sns_front_end.hpp>
#include <kythira/sns/sns_remote_store.hpp>

#include <raft/aws_request_authorizer.hpp>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::sns {

inline constexpr std::string_view k_call_path = "/_kythira/sns/v1/call";

/// One authenticated call: the client's request and who signed it (none
/// for an unsigned GET, which the front end authenticates itself).
struct authenticated_call {
    front_end_request _request;
    std::optional<aws_auth::principal_context> _principal;
};

namespace gateway_wire {

inline void put_pairs(codec::writer& w, const std::vector<std::pair<std::string, std::string>>& v) {
    w.u32(static_cast<std::uint32_t>(v.size()));
    for (const auto& [k, x] : v) {
        w.str(k).str(x);
    }
}

[[nodiscard]] inline auto get_pairs(codec::reader& r)
    -> std::vector<std::pair<std::string, std::string>> {
    std::vector<std::pair<std::string, std::string>> out;
    const auto n = r.count(8);
    out.reserve(n);
    for (std::uint32_t i = 0; i < n; ++i) {
        auto k = r.str();
        auto v = r.str();
        out.emplace_back(std::move(k), std::move(v));
    }
    return out;
}

inline void put_strings(codec::writer& w, const std::vector<std::string>& v) {
    w.u32(static_cast<std::uint32_t>(v.size()));
    for (const auto& x : v) {
        w.str(x);
    }
}

[[nodiscard]] inline auto get_strings(codec::reader& r) -> std::vector<std::string> {
    std::vector<std::string> out;
    const auto n = r.count(4);
    out.reserve(n);
    for (std::uint32_t i = 0; i < n; ++i) {
        out.push_back(r.str());
    }
    return out;
}

inline void put_time(codec::writer& w,
                     const std::optional<std::chrono::system_clock::time_point>& t) {
    w.boolean(t.has_value());
    if (t) {
        w.i64(std::chrono::duration_cast<std::chrono::milliseconds>(t->time_since_epoch()).count());
    }
}

[[nodiscard]] inline auto get_time(codec::reader& r)
    -> std::optional<std::chrono::system_clock::time_point> {
    if (!r.boolean()) {
        return std::nullopt;
    }
    return std::chrono::system_clock::time_point(std::chrono::milliseconds(r.i64()));
}

inline void put_principal(codec::writer& w, const aws_auth::principal_context& p) {
    w.u8(static_cast<std::uint8_t>(p.type)).str(p.account).str(p.arn).str(p.userid);
    w.str(p.username).str(p.access_key_id).str(p.role_arn).str(p.role_name).str(p.session_name);
    w.str(p.user_arn);
    put_pairs(w, p.tags);
    put_time(w, p.token_issue_time);
    put_time(w, p.expires);
    w.str(p.source_identity);
    put_strings(w, p.session_policies);
    put_strings(w, p.transitive_tag_keys);
    w.boolean(p.session_token);
}

[[nodiscard]] inline auto get_principal(codec::reader& r) -> aws_auth::principal_context {
    aws_auth::principal_context p;
    p.type = r.enumeration<aws_auth::principal_type>(
        static_cast<std::uint8_t>(aws_auth::principal_type::federated_user));
    p.account = r.str();
    p.arn = r.str();
    p.userid = r.str();
    p.username = r.str();
    p.access_key_id = r.str();
    p.role_arn = r.str();
    p.role_name = r.str();
    p.session_name = r.str();
    p.user_arn = r.str();
    p.tags = get_pairs(r);
    p.token_issue_time = get_time(r);
    p.expires = get_time(r);
    p.source_identity = r.str();
    p.session_policies = get_strings(r);
    p.transitive_tag_keys = get_strings(r);
    p.session_token = r.boolean();
    if (p.account.empty()) {
        throw sns_codec_error("sns call: a principal without an account");
    }
    return p;
}

[[nodiscard]] inline auto to_string(std::vector<std::byte> bytes) -> std::string {
    return {reinterpret_cast<const char*>(bytes.data()), bytes.size()};
}

[[nodiscard]] inline auto as_bytes(std::string_view s) -> std::span<const std::byte> {
    return {reinterpret_cast<const std::byte*>(s.data()), s.size()};
}

}  // namespace gateway_wire

[[nodiscard]] inline auto encode_call(const authenticated_call& c) -> std::string {
    codec::writer w;
    const auto& q = c._request;
    w.str(q._method).str(q._path).str(q._query);
    gateway_wire::put_pairs(w, q._headers);
    w.str(q._body).str(q._source_ip).boolean(q._secure);
    w.boolean(c._principal.has_value());
    if (c._principal) {
        gateway_wire::put_principal(w, *c._principal);
    }
    return gateway_wire::to_string(w.take());
}

/// @throws sns_codec_error for anything but one whole call.
[[nodiscard]] inline auto decode_call(std::string_view in) -> authenticated_call {
    codec::reader r(gateway_wire::as_bytes(in));
    authenticated_call c;
    auto& q = c._request;
    q._method = r.str();
    q._path = r.str();
    q._query = r.str();
    q._headers = gateway_wire::get_pairs(r);
    q._body = r.str();
    q._source_ip = r.str();
    q._secure = r.boolean();
    if (r.boolean()) {
        c._principal = gateway_wire::get_principal(r);
    }
    r.expect_end("call");
    if (q._method.empty() || q._path.empty()) {
        throw sns_codec_error("sns call: no method or path");
    }
    return c;
}

[[nodiscard]] inline auto encode_call_answer(const front_end_response& a) -> std::string {
    codec::writer w;
    w.u32(a._status);
    gateway_wire::put_pairs(w, a._headers);
    w.str(a._body);
    return gateway_wire::to_string(w.take());
}

/// @throws sns_codec_error for anything but one whole answer.
[[nodiscard]] inline auto decode_call_answer(std::string_view in) -> front_end_response {
    codec::reader r(gateway_wire::as_bytes(in));
    front_end_response a;
    a._status = r.u32();
    a._headers = gateway_wire::get_pairs(r);
    a._body = r.str();
    r.expect_end("call answer");
    if (a._status < 100 || a._status > 599) {
        throw sns_codec_error("sns call answer: bad status");
    }
    return a;
}

/// What a front end answers an authenticated call: the whole request when
/// it carries no principal, everything after authentication when it does.
template<typename FrontEnd>
[[nodiscard]] auto serve_call(FrontEnd& front_end, const authenticated_call& c)
    -> front_end_response {
    return c._principal ? front_end.handle_as(c._request, *c._principal)
                        : front_end.handle(c._request);
}

/// The gateway's side: authenticates each client request and sends it to
/// the front ends in turn.
class gateway_forwarder {
public:
    /// @param front_ends Base URLs of the front ends' SNS listeners.
    /// @throws std::invalid_argument without a front end or a transport.
    gateway_forwarder(std::vector<std::string> front_ends, peer_call call)
        : _endpoints(std::move(front_ends)), _call(std::move(call)) {
        if (_endpoints.empty() || !_call) {
            throw std::invalid_argument("gateway_forwarder: no front end, or no transport");
        }
    }

    /// The client's answer to `req`: refused here when its signature fails,
    /// otherwise the front end's (InternalError when the call failed in
    /// transit).
    template<typename FrontEnd>
    auto serve(FrontEnd& front_end, const front_end_request& req) -> front_end_response {
        authenticated_call call{._request = req};
        if (!unsigned_get(req)) {
            auto a = front_end.admit(req);
            if (auto* answered = std::get_if<front_end_response>(&a)) {
                return std::move(*answered);
            }
            call._principal = std::get<aws_auth::principal_context>(std::move(a));
        }
        const auto at = _next.fetch_add(1, std::memory_order_relaxed) % _endpoints.size();
        const auto r = _call(_endpoints[at], k_call_path, encode_call(call));
        if (r && r->_status == 200) {
            try {
                ++_calls;
                return decode_call_answer(r->_body);
            } catch (const sns_codec_error&) {  // NOLINT(bugprone-empty-catch)
                // Answered as a transit failure below.
            }
        }
        ++_failures;
        front_end_response out;
        const auto e = internal_error();
        out._status = e._status;
        out._headers = {{"Content-Type", "text/xml"}};
        out._body = error_document(e, "");
        return out;
    }

    [[nodiscard]] auto calls() const -> std::uint64_t { return _calls.load(); }
    [[nodiscard]] auto failures() const -> std::uint64_t { return _failures.load(); }

    /// A GET with no signature in it: a link or certificate a front end
    /// serves unsigned, or a request it will refuse itself.
    [[nodiscard]] static auto unsigned_get(const front_end_request& req) -> bool {
        if (req._method != "GET") {
            return false;
        }
        for (const auto& [k, v] : req._headers) {
            if (front_end_detail::iequals(k, "authorization")) {
                return false;
            }
        }
        return req._query.find("X-Amz-Signature=") == std::string::npos &&
               req._query.find("X-Amz-Credential=") == std::string::npos;
    }

private:
    std::vector<std::string> _endpoints;
    peer_call _call;
    std::atomic<std::size_t> _next{0};
    std::atomic<std::uint64_t> _calls{0};
    std::atomic<std::uint64_t> _failures{0};
};

}  // namespace kythira::sns
