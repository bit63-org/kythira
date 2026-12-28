// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// khold_testctl's side of metal's host link (.kiro/specs/khold-block-
// service/ task 33): the composition-root adapter from metal's
// `host_service` to the controller library's `HostLink`, the listener that
// serves `POST /kythira-metal/v1/host` for `khold_testctl controller
// --metal-listen`, and the client `khold_testctl metal` uses to play
// metal's registry leader in a container run. Only a composition root may
// include another module's header (services/README.md, "Boundary rules";
// boundary-allow.txt names this file).
//
// The controller loop is single-threaded; the listener's handler runs on a
// connection thread, so every HostLink call takes the loop's mutex and
// commits what it proposed before it answers, as the loop does.

#include <kythira/khold/controller/host_link.hpp>
#include <kythira/metal/service_link.hpp>

#include <raft/beast_https_server.hpp>
#include <raft/mtls_https_client.hpp>

#include <cstdint>
#include <functional>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <tuple>
#include <utility>

namespace khold_testctl {

namespace kc = kythira::khold::controller;
namespace km = kythira::metal;

[[nodiscard]] inline auto to_host_state(km::host_state s) -> kc::HostState {
    switch (s) {
        case km::host_state::in_service:
            return kc::HostState::in_service;
        case km::host_state::lost:
            return kc::HostState::lost;
        case km::host_state::cordoned:
        case km::host_state::draining:
        case km::host_state::drained:
        case km::host_state::wiping:
        case km::host_state::retired:
        case km::host_state::failed:
            return kc::HostState::cordoned;
        case km::host_state::registered:
        case km::host_state::discovered:
        case km::host_state::booting:
        case km::host_state::enrolling:
        case km::host_state::checking:
        case km::host_state::ready:
            return kc::HostState::before_service;
    }
    return kc::HostState::before_service;
}

[[nodiscard]] inline auto to_facts(const km::service_host_view& v) -> kc::HostFacts {
    return {.host_id = v.host_id,
            .state = to_host_state(v.state),
            .rack = v.rack,
            .spine = v.spine,
            .power_domain = v.power_domain};
}

[[nodiscard]] inline auto to_answer(const kc::LinkAnswer& a) -> km::link_answer {
    km::link_answer out;
    switch (a.status) {
        case kc::LinkStatus::done:
            out.status = km::link_status::done;
            break;
        case kc::LinkStatus::pending:
            out.status = km::link_status::pending;
            break;
        case kc::LinkStatus::refused:
            out.status = km::link_status::refused;
            break;
    }
    out.detail = a.detail;
    out.degraded = a.degraded;
    return out;
}

// khold as one of metal's owning services, over the controller loop's
// HostLink. `commit` commits what a call proposed; `now` is the loop's
// clock. Each answer is logged when it differs from the last one for the
// same call and host, so a run's log reads as a transcript.
class MetalHostService final : public km::host_service {
public:
    MetalHostService(std::mutex& mu, kc::HostLink& link, std::function<kc::Time()> now,
                     std::function<void()> commit)
        : _mu{&mu}, _link{&link}, _now{std::move(now)}, _commit{std::move(commit)} {}

    [[nodiscard]] auto join(const km::service_host_view& host) -> km::link_answer override {
        return run("join", host.host_id,
                   [&](kc::Time t) { return _link->join(to_facts(host), t); });
    }
    [[nodiscard]] auto refresh(const km::service_host_view& host) -> km::link_answer override {
        return run("refresh " + std::string(km::to_string(host.state)), host.host_id,
                   [&](kc::Time t) { return _link->refresh(to_facts(host), t); });
    }
    [[nodiscard]] auto drain(const km::service_host_view& host, const km::drain_request& request)
        -> km::link_answer override {
        return run(request.force ? "forced drain" : "drain", host.host_id,
                   [&](kc::Time t) { return _link->drain(host.host_id, request.force, t); });
    }
    [[nodiscard]] auto absence(const km::service_host_view& host, const km::drain_request&)
        -> km::link_answer override {
        return run("absence", host.host_id, [&](kc::Time) { return _link->absence(host.host_id); });
    }

private:
    template<typename F>
    auto run(const std::string& call, std::uint64_t host, F&& f) -> km::link_answer {
        const std::scoped_lock lock(*_mu);
        auto a = f(_now());
        _commit();
        auto& last = _last[{call, host}];
        if (last != a) {
            last = a;
            std::cout << "controller: metal " << call << " host " << host << " -> "
                      << kc::to_string(a.status) << (a.detail.empty() ? "" : " (" + a.detail + ")");
            for (const auto& d : a.degraded) {
                std::cout << " degraded: " << d;
            }
            std::cout << "\n" << std::flush;
        }
        return to_answer(a);
    }

    std::mutex* _mu;
    kc::HostLink* _link;
    std::function<kc::Time()> _now;
    std::function<void()> _commit;
    std::map<std::pair<std::string, std::uint64_t>, kc::LinkAnswer> _last;
};

// The listener metal_node's KYTHIRA_METAL_SERVICE_ENDPOINTS names
// (khold=https://host:port): mutual TLS with the storage CA, or plaintext
// for tests. Serves khold only.
class MetalListener {
public:
    MetalListener(kythira::https::server_config config, km::host_service& khold)
        : _khold{&khold},
          _server{std::make_unique<kythira::https::server>(
              std::move(config),
              [this](const kythira::https::request& req, const kythira::https::request_context&) {
                  return answer(req);
              })} {}

    auto start() -> void { _server->start(); }
    [[nodiscard]] auto port() const -> std::uint16_t { return _server->port(); }

private:
    [[nodiscard]] auto answer(const kythira::https::request& req) const
        -> kythira::https::response {
        namespace http = boost::beast::http;
        kythira::https::response res;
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
                return s == km::owning_service::khold ? _khold : nullptr;
            });
        res.result(static_cast<http::status>(status));
        res.set(http::field::content_type, km::link_content_type);
        res.body() = body;
        res.prepare_payload();
        return res;
    }

    km::host_service* _khold;
    std::unique_ptr<kythira::https::server> _server;
};

// Metal's side, for `khold_testctl metal`: khold reached over the wire as
// metal_node reaches it.
[[nodiscard]] inline auto remote_khold(const kythira::mtls::client& client, std::string url)
    -> std::unique_ptr<km::remote_host_service> {
    return std::make_unique<km::remote_host_service>(
        km::owning_service::khold, [&client, url = std::move(url)](std::string body) {
            return client.request("POST", url, std::string(km::link_path), std::move(body),
                                  km::link_content_type, "khold-testctl");
        });
}

}  // namespace khold_testctl
