// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file sns_listener.hpp
/// @brief The SNS API over core's Beast HTTPS server
///        (`.kiro/specs/sns-compatible-notifications/` task 9).
///
/// `sns_http_handler` is the `https::handler` an SNS listener runs: it turns
/// a Beast request into the transport-free `front_end_request` (the target
/// split into path and query, every header, the peer address for
/// `aws:SourceIp`, whether TLS carried it) and the front end's answer back
/// into a Beast response. Signed API calls, the signing certificates and
/// the `SubscribeURL` links all arrive here; the front end's public route
/// tells the unsigned ones apart.

#include <kythira/sns/sns_front_end.hpp>

#include <raft/beast_https_server.hpp>

#include <string>
#include <string_view>

namespace kythira::sns {

namespace listener_detail {

[[nodiscard]] inline auto to_front_end_request(const https::request& req,
                                               const https::request_context& ctx)
    -> front_end_request {
    front_end_request out;
    out._method = std::string(req.method_string());
    const std::string_view target = req.target();
    const auto q = target.find('?');
    out._path = std::string(target.substr(0, q));
    if (q != std::string_view::npos) {
        out._query = std::string(target.substr(q + 1));
    }
    for (const auto& field : req) {
        out._headers.emplace_back(std::string(field.name_string()), std::string(field.value()));
    }
    out._body = req.body();
    out._source_ip = ctx.peer_address;
    out._secure = ctx.tls;
    return out;
}

[[nodiscard]] inline auto to_beast(const front_end_response& r, unsigned version)
    -> https::response {
    https::response out{static_cast<boost::beast::http::status>(r._status), version};
    for (const auto& [k, v] : r._headers) {
        out.set(k, v);
    }
    out.body() = r._body;
    out.prepare_payload();
    return out;
}

}  // namespace listener_detail

/// The handler of an SNS listener. `FrontEnd` is `front_end<A>`, which
/// outlives the handler.
template<typename FrontEnd> class sns_http_handler {
public:
    explicit sns_http_handler(FrontEnd& front_end) : _front_end(front_end) {}

    auto operator()(const https::request& req, const https::request_context& ctx)
        -> https::response {
        return listener_detail::to_beast(
            _front_end.handle(listener_detail::to_front_end_request(req, ctx)), req.version());
    }

private:
    FrontEnd& _front_end;
};

}  // namespace kythira::sns
