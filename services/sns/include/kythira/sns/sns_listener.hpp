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
///
/// A durable node's listener also serves its peers (`sns_forward.hpp`),
/// once `set_internal` gives it the shared secret: forwarded commands at
/// `/_kythira/sns/v1/propose`, publish log segments at
/// `/_kythira/sns/v1/segment` and, on a data node that `set_query` gives a
/// replica, the named reads of nodes without one at
/// `/_kythira/sns/v1/query` (`sns_data_access.hpp`). The caller is checked
/// before the body is used: by the HMAC, or by `set_peer_check` (layer
/// identities, `sns_layers.hpp`) when one is set. A node without the secret
/// answers 404 there. `set_client_api(false)` answers 404 to everything
/// else, on a node that serves no clients.
///
/// Gateways and front ends apart (`sns_gateway.hpp`): a front end that
/// `set_calls` opens runs gateways' authenticated calls at
/// `/_kythira/sns/v1/call`, checked like the other internal routes; a
/// gateway that `set_gateway` gives a forwarder hands every client request
/// to it instead of the front end here.
///
/// Delivery apart (`sns_confirm_handoff.hpp`): a delivery node that
/// `set_confirmations` opens takes front ends' confirmation hand-offs at
/// `/_kythira/sns/v1/confirm`, checked like the other internal routes, and
/// answers 202 once the job is queued.

#include <kythira/sns/sns_confirm_handoff.hpp>
#include <kythira/sns/sns_data_access.hpp>
#include <kythira/sns/sns_forward.hpp>
#include <kythira/sns/sns_front_end.hpp>
#include <kythira/sns/sns_gateway.hpp>

#include <raft/beast_https_server.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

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

/// Proposes a forwarded command here; what it committed, or nullopt.
using local_proposer =
    std::function<std::optional<forward::committed>(const std::vector<std::byte>& command)>;

/// A local segment's first bytes, or nullopt when it is not here.
using segment_reader = std::function<std::optional<std::vector<std::byte>>(
    const std::string& stream, std::uint64_t first_seq, std::uint64_t length)>;

/// Answers a named read (an encoded `data_read`); nullopt when this node
/// cannot answer it at the index it asks for.
using query_answerer = std::function<std::optional<std::string>(std::string_view body)>;

/// A gateway's answer to a client request (`gateway_forwarder::serve`).
using gateway_fn = std::function<front_end_response(const front_end_request&)>;

/// Queues one confirmation hand-off; false when it cannot be taken now.
using confirm_fn = std::function<bool(const confirm_request&)>;

/// Handles one volume API request (`segment_volume_service::handle`).
using volume_fn = std::function<std::vector<std::byte>(const std::vector<std::byte>&)>;

/// Answers one data-role membership call (`membership::serve`): the
/// status and the JSON body.
using membership_fn =
    std::function<std::pair<unsigned, std::string>(std::string_view path, std::string_view body)>;

/// Why the caller of an internal path is refused; empty when it may call.
using peer_check_fn =
    std::function<std::string(const https::request&, const https::request_context&)>;

/// The handler of an SNS listener. `FrontEnd` is `front_end<A>`, which
/// outlives the handler.
template<typename FrontEnd> class sns_http_handler {
public:
    using clock_fn = std::function<std::chrono::system_clock::time_point()>;

    explicit sns_http_handler(
        FrontEnd& front_end, clock_fn clock = [] { return std::chrono::system_clock::now(); })
        : _front_end(front_end), _clock(std::move(clock)) {}

    /// Serves the peer endpoints under `secret` (set before serving).
    void set_internal(std::string secret, local_proposer propose, segment_reader segments) {
        _secret = std::move(secret);
        _propose = std::move(propose);
        _segments = std::move(segments);
    }

    /// Serves named reads from this node's replica (set before serving).
    void set_query(query_answerer answer) { _query = std::move(answer); }

    /// Checks internal callers with `check` instead of the HMAC alone.
    void set_peer_check(peer_check_fn check) { _peer_check = std::move(check); }

    /// false: only the internal endpoints answer (set before serving).
    void set_client_api(bool on) { _client_api = on; }

    /// Runs gateways' authenticated calls, signed with `secret`, on the
    /// front end here (set before serving).
    void set_calls(std::string secret) {
        _secret = std::move(secret);
        _calls = true;
    }

    /// Hands every client request to `gateway` (set before serving).
    void set_gateway(gateway_fn gateway) { _gateway = std::move(gateway); }

    /// Takes front ends' confirmation hand-offs, signed with `secret`, into
    /// `confirm` (set before serving).
    void set_confirmations(std::string secret, confirm_fn confirm) {
        _secret = std::move(secret);
        _confirm = std::move(confirm);
    }

    /// Serves data nodes' publish log volumes, signed with `secret` (set
    /// before serving; a segment node).
    void set_volumes(std::string secret, volume_fn volumes) {
        _secret = std::move(secret);
        _volumes = std::move(volumes);
    }

    /// Serves the data role's membership calls, signed with `secret` (set
    /// before serving; a data node).
    void set_membership(std::string secret, membership_fn membership) {
        _secret = std::move(secret);
        _membership = std::move(membership);
    }

    auto operator()(const https::request& req, const https::request_context& ctx)
        -> https::response {
        const std::string_view target = req.target();
        if (target.starts_with(forward::k_membership_prefix)) {
            return internal(req, ctx, route::membership);
        }
        if (target == forward::k_volume_path) {
            return internal(req, ctx, route::volume);
        }
        if (target == forward::k_propose_path) {
            return internal(req, ctx, route::propose);
        }
        if (target == forward::k_segment_path) {
            return internal(req, ctx, route::segment);
        }
        if (target == data_wire::k_query_path) {
            return internal(req, ctx, route::query);
        }
        if (target == k_call_path) {
            return internal(req, ctx, route::call);
        }
        if (target == k_confirm_path) {
            return internal(req, ctx, route::confirm);
        }
        if (!_client_api) {
            return plain(404, "", req.version());
        }
        auto client = listener_detail::to_front_end_request(req, ctx);
        return listener_detail::to_beast(_gateway ? _gateway(client) : _front_end.handle(client),
                                         req.version());
    }

private:
    FrontEnd& _front_end;
    clock_fn _clock;
    std::string _secret;
    local_proposer _propose;
    segment_reader _segments;
    query_answerer _query;
    peer_check_fn _peer_check;
    gateway_fn _gateway;
    confirm_fn _confirm;
    volume_fn _volumes;
    membership_fn _membership;
    bool _client_api = true;
    bool _calls = false;

    enum class route : std::uint8_t {
        propose,
        segment,
        query,
        call,
        confirm,
        volume,
        membership
    };

    [[nodiscard]] static auto target_of(const https::request& req) -> std::string_view {
        return {req.target().data(), req.target().size()};
    }

    [[nodiscard]] static auto plain(unsigned status, std::string body, unsigned version)
        -> https::response {
        https::response out{static_cast<boost::beast::http::status>(status), version};
        out.set(boost::beast::http::field::content_type, "application/octet-stream");
        out.body() = std::move(body);
        out.prepare_payload();
        return out;
    }

    auto internal(const https::request& req, const https::request_context& ctx, route which)
        -> https::response {
        const bool served = which == route::propose      ? static_cast<bool>(_propose)
                            : which == route::segment    ? static_cast<bool>(_segments)
                            : which == route::query      ? static_cast<bool>(_query)
                            : which == route::confirm    ? static_cast<bool>(_confirm)
                            : which == route::volume     ? static_cast<bool>(_volumes)
                            : which == route::membership ? static_cast<bool>(_membership)
                                                         : _calls;
        if (_secret.empty() || !served) {
            return plain(404, "", req.version());
        }
        if (req.method() != boost::beast::http::verb::post) {
            return plain(405, "", req.version());
        }
        if (_peer_check) {
            if (auto why = _peer_check(req, ctx); !why.empty()) {
                return plain(403, why + "\n", req.version());
            }
        } else {
            const auto header = req[forward::k_header];
            if (!forward::verify(_secret, std::string_view(header.data(), header.size()),
                                 forward::signed_text(req.target(), req.body()), _clock())) {
                return plain(403, "", req.version());
            }
        }
        if (which == route::membership) {
            auto [status, body] = _membership(target_of(req), req.body());
            https::response out{static_cast<boost::beast::http::status>(status), req.version()};
            out.set(boost::beast::http::field::content_type, "application/json");
            out.body() = std::move(body);
            out.prepare_payload();
            return out;
        }
        if (which == route::volume) {
            // The service answers every request, a refusal included, in its
            // own encoding.
            const auto answer = _volumes(forward::detail::to_bytes(req.body()));
            std::string body;
            body.reserve(answer.size());
            for (const auto b : answer) {
                body.push_back(static_cast<char>(b));
            }
            return plain(200, std::move(body), req.version());
        }
        if (which == route::call) {
            try {
                const auto call = decode_call(req.body());
                return plain(200, encode_call_answer(serve_call(_front_end, call)), req.version());
            } catch (const sns_codec_error&) {
                return plain(400, "", req.version());
            }
        }
        if (which == route::confirm) {
            try {
                return _confirm(decode_confirm(req.body())) ? plain(202, "", req.version())
                                                            : plain(503, "", req.version());
            } catch (const sns_codec_error&) {
                return plain(400, "", req.version());
            }
        }
        if (which == route::query) {
            try {
                auto out = _query(req.body());
                return out ? plain(200, std::move(*out), req.version())
                           : plain(503, "", req.version());
            } catch (const sns_codec_error&) {
                return plain(400, "", req.version());
            }
        }
        if (which == route::propose) {
            std::vector<std::byte> command;
            command.reserve(req.body().size());
            for (const char c : req.body()) {
                command.push_back(static_cast<std::byte>(c));
            }
            const auto out = _propose(command);
            return out ? plain(200, forward::encode_committed(*out), req.version())
                       : plain(503, "", req.version());
        }
        const auto r = forward::decode_segment_request(req.body());
        if (!r) {
            return plain(400, "", req.version());
        }
        const auto bytes = _segments(r->_stream, r->_first_seq, r->_length);
        if (!bytes) {
            return plain(404, "", req.version());
        }
        std::string body;
        body.reserve(bytes->size());
        for (const auto b : *bytes) {
            body.push_back(static_cast<char>(b));
        }
        return plain(200, std::move(body), req.version());
    }
};

}  // namespace kythira::sns
