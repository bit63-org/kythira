// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// s3_gateway_node's side of metal's host link (.kiro/specs/s3-compatible-
// storage/ task 24): the composition-root adapter from metal's
// `host_service` to the S3 library's `host_link`, and the listener that
// serves `POST /kythira-metal/v1/host` on a metadata node
// (`KYTHIRA_S3_METAL_LISTEN`). Only a composition root may include another
// module's header (services/README.md, "Boundary rules";
// boundary-allow.txt names this file).
//
// Any metadata node can serve it: the link reads the catalog's map and
// proposes through the node's metadata layer, which forwards to the index
// group's leader. Calls from the listener's connection threads take one
// mutex, so a pass's calls see each other's proposals in order.

#include <kythira/metal/service_link.hpp>
#include <kythira/s3/s3_host_link.hpp>

#include <raft/beast_https_server.hpp>

#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <utility>

namespace kythira::s3_node {

namespace km = kythira::metal;

[[nodiscard]] inline auto to_host_state(km::host_state s) -> s3::host_state {
    switch (s) {
        case km::host_state::in_service:
            return s3::host_state::in_service;
        case km::host_state::lost:
            return s3::host_state::lost;
        case km::host_state::retired:
            return s3::host_state::retired;
        case km::host_state::cordoned:
        case km::host_state::draining:
        case km::host_state::drained:
        case km::host_state::wiping:
        case km::host_state::failed:
            return s3::host_state::cordoned;
        case km::host_state::registered:
        case km::host_state::discovered:
        case km::host_state::booting:
        case km::host_state::enrolling:
        case km::host_state::checking:
        case km::host_state::ready:
            return s3::host_state::before_service;
    }
    return s3::host_state::before_service;
}

[[nodiscard]] inline auto to_facts(const km::service_host_view& v) -> s3::host_facts {
    return {.host_id = v.host_id,
            .state = to_host_state(v.state),
            .rack = v.rack,
            .power_domain = v.power_domain};
}

[[nodiscard]] inline auto to_answer(const s3::link_answer& a) -> km::link_answer {
    km::link_answer out;
    switch (a.status) {
        case s3::link_status::done:
            out.status = km::link_status::done;
            break;
        case s3::link_status::pending:
            out.status = km::link_status::pending;
            break;
        case s3::link_status::refused:
            out.status = km::link_status::refused;
            break;
    }
    out.detail = a.detail;
    out.degraded = a.degraded;
    return out;
}

/// S3 as one of metal's owning services, over `host_link`. Answers are
/// logged when they change, per call and host, so the log reads as a
/// transcript of what metal asked.
template<typename M> class metal_host_service final : public km::host_service {
public:
    using log_fn = std::function<void(bool, std::string_view)>;

    metal_host_service(s3::host_link<M>& link, log_fn log) : _link(&link), _log(std::move(log)) {}

    [[nodiscard]] auto join(const km::service_host_view& host) -> km::link_answer override {
        return run("join", host.host_id, [&] { return _link->join(to_facts(host)); });
    }
    [[nodiscard]] auto refresh(const km::service_host_view& host) -> km::link_answer override {
        return run("refresh " + std::string(km::to_string(host.state)), host.host_id,
                   [&] { return _link->refresh(to_facts(host)); });
    }
    [[nodiscard]] auto drain(const km::service_host_view& host, const km::drain_request& request)
        -> km::link_answer override {
        return run(request.force ? "forced drain" : "drain", host.host_id,
                   [&] { return _link->drain(to_facts(host), request.force); });
    }
    [[nodiscard]] auto absence(const km::service_host_view& host, const km::drain_request&)
        -> km::link_answer override {
        return run("absence", host.host_id, [&] { return _link->absence(to_facts(host)); });
    }

private:
    template<typename F> auto run(const std::string& call, std::uint64_t host, F&& f) {
        const std::scoped_lock lock(_mutex);
        const auto a = f();
        auto& last = _last[{call, host}];
        if (last != a) {
            last = a;
            std::string line = "metal " + call + " host " + std::to_string(host) + " -> " +
                               std::string(s3::to_string(a.status));
            if (!a.detail.empty()) {
                line += " (" + a.detail + ")";
            }
            for (const auto& d : a.degraded) {
                line += " degraded: " + d;
            }
            _log(false, line);
        }
        return to_answer(a);
    }

    s3::host_link<M>* _link;
    log_fn _log;
    std::mutex _mutex;
    std::map<std::pair<std::string, std::uint64_t>, s3::link_answer> _last;
};

/// The listener metal_node's `KYTHIRA_METAL_SERVICE_ENDPOINTS` names
/// (`s3_storage=https://host:port`): mutual TLS, this node's internal
/// certificate on one side, metal's node certificate (checked against
/// `KYTHIRA_S3_METAL_TLS_CA`) on the other. Serves S3 only.
class metal_listener {
public:
    metal_listener(https::server_config config, km::host_service& s3, https::log_sink log)
        : _s3(&s3),
          _server(std::make_unique<https::server>(
              std::move(config),
              [this](const https::request& req, const https::request_context&) {
                  return answer(req);
              },
              std::move(log))) {}

    void start() { _server->start(); }
    [[nodiscard]] auto port() const -> std::uint16_t { return _server->port(); }
    [[nodiscard]] auto server() -> https::server& { return *_server; }

private:
    [[nodiscard]] auto answer(const https::request& req) const -> https::response {
        namespace http = boost::beast::http;
        https::response res;
        res.version(req.version());
        res.keep_alive(req.keep_alive());
        const auto target = std::string_view(req.target().data(), req.target().size());
        if (req.method() != http::verb::post || target != km::link_path) {
            res.result(http::status::not_found);
            res.prepare_payload();
            return res;
        }
        const auto [status, body] =
            km::serve_link_request(req.body(), [this](km::owning_service s) -> km::host_service* {
                return s == km::owning_service::s3_storage ? _s3 : nullptr;
            });
        res.result(static_cast<http::status>(status));
        res.set(http::field::content_type, km::link_content_type);
        res.body() = body;
        res.prepare_payload();
        return res;
    }

    km::host_service* _s3;
    std::unique_ptr<https::server> _server;
};

}  // namespace kythira::s3_node
