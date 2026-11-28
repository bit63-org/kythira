// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file segment_node.hpp
/// @brief DynamoDB's segment layer (`.kiro/specs/dynamodb-independent-layers/`
///        task 6, Requirement 7): a segment node, and how a data node
///        without the `segments` role reaches the volume that holds its
///        change log.
///
/// A segment node (`KYTHIRA_DYNAMODB_ROLES=segments`) holds no replica and
/// serves no client. It keeps a `segment_volume_service` in its data
/// directory, one volume per data replica placed on it, and serves it on
/// `POST k_volume_path`, each request signed with the forward secret over
/// the path and body, as every internal DynamoDB route is. It answers
/// `GET /` for health and drains like every node. A segment node may be the
/// same machine as Kinesis's; the volume ids (`dynamodb-<node id>`) and
/// the routes keep the two apart.
///
/// The volume service fences writers by epoch: a data node opens its
/// volume at the epoch its catalog record names, and once the catalog
/// leader moves the volume (a lost segment node, task 6's keeper) the old
/// writer is refused wherever it still runs.

#include <kythira/dynamodb/forward_link.hpp>
#include <kythira/dynamodb/front_end_handoff.hpp>
#include <kythira/dynamodb/gateway.hpp>

#include <raft/beast_https_server.hpp>
#include <raft/remote_segment_store.hpp>
#include <raft/segment_volume_service.hpp>

#include <boost/beast/http.hpp>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::dynamodb {

/// Answers a volume API request: a `POST` the forward secret signs over
/// the path and body, handed to `volumes`. The service's own answer (its
/// status inside) on 200; 403 for a bad signature, 405 for another method.
[[nodiscard]] inline auto serve_volume(const https::request& req, std::string_view secret,
                                       kythira::segment_volume_service& volumes)
    -> https::response {
    namespace http = boost::beast::http;
    if (req.method() != http::verb::post) {
        return gateway_detail::text_reply(http::status::method_not_allowed, req.version(),
                                          "method not allowed\n");
    }
    if (!handoff::signed_by_secret(req, k_volume_path, secret)) {
        return gateway_detail::text_reply(http::status::forbidden, req.version(), "refused\n");
    }
    const auto& body = req.body();
    std::vector<std::byte> request(body.size());
    std::memcpy(request.data(), body.data(), body.size());
    const auto answer = volumes.handle(request);
    https::response res{http::status::ok, req.version()};
    res.set(http::field::content_type, "application/cbor");
    res.body().assign(reinterpret_cast<const char*>(answer.data()), answer.size());  // NOLINT
    res.prepare_payload();
    return res;
}

/// A data node's volume transport: each volume API request posted to the
/// segment node at `endpoint` (`host:port`) over `client`, signed with its
/// secret. `nullopt` when the node cannot be reached or refuses the call
/// outright, which `remote_segment_store` treats as an unreachable volume.
[[nodiscard]] inline auto make_volume_transport(const forward_client& client, forward_peer endpoint)
    -> kythira::segment_volume_transport {
    return [&client, endpoint = std::move(endpoint)](
               std::vector<std::byte> request) -> std::optional<std::vector<std::byte>> {
        std::string body(request.size(), '\0');
        std::memcpy(body.data(), request.data(), request.size());
        const auto reply = client.post(endpoint, k_volume_path, body);
        if (!reply.answered || reply.status != 200) {
            return std::nullopt;
        }
        std::vector<std::byte> out(reply.body.size());
        std::memcpy(out.data(), reply.body.data(), reply.body.size());
        return out;
    };
}

/// A segment node: the volume API, health and drain, nothing else.
class segment_node {
public:
    segment_node(gateway_config config, std::function<void(bool, std::string_view)> log = {})
        : _config(std::move(config)), _log(std::move(log)) {}

    segment_node(const segment_node&) = delete;
    auto operator=(const segment_node&) -> segment_node& = delete;
    segment_node(segment_node&&) = delete;
    auto operator=(segment_node&&) -> segment_node& = delete;
    ~segment_node() { stop(); }

    /// Opens the volumes under the data directory, binds and serves.
    void start() {
        _volumes = std::make_unique<kythira::segment_volume_service>(
            kythira::segment_volume_service_options{.data_dir = _config.data_dir, .store = {}});
        _server = std::make_unique<https::server>(
            _config.http,
            [this](const https::request& req, const https::request_context&) {
                return handle(req);
            },
            _log);
        _server->start();
    }

    void begin_drain() {
        if (_draining.exchange(true, std::memory_order_acq_rel)) {
            return;
        }
        if (_server) {
            _server->stop_accepting();
        }
    }

    auto drain() -> bool {
        begin_drain();
        return gateway_detail::await_in_flight(_in_flight, 0, _config.cluster.drain_timeout);
    }

    void stop() {
        if (_server) {
            _server->stop();
        }
    }

    [[nodiscard]] auto port() const -> std::uint16_t { return _server ? _server->port() : 0; }
    /// The volumes held here, as `{id, epoch}`.
    [[nodiscard]] auto volumes() const -> std::vector<std::pair<std::string, std::uint64_t>> {
        return _volumes ? _volumes->volumes()
                        : std::vector<std::pair<std::string, std::uint64_t>>{};
    }

    /// One request; public so tests can call it without a socket.
    auto handle(const https::request& req) -> https::response {
        const gateway_detail::in_flight_count counted(_in_flight);
        auto res = answer(req);
        if (_draining.load(std::memory_order_acquire)) {
            res.keep_alive(false);
        }
        return res;
    }

private:
    auto answer(const https::request& req) -> https::response {
        namespace http = boost::beast::http;
        const std::string_view target(req.target().data(), req.target().size());
        const auto roles = _config.roles.to_string();
        if (req.method() == http::verb::get && target == "/") {
            auto res = _draining.load(std::memory_order_acquire)
                           ? gateway_detail::text_reply(http::status::service_unavailable,
                                                        req.version(), "draining\n")
                           : gateway_detail::text_reply(
                                 http::status::ok, req.version(),
                                 "healthy: dynamodb segment node " + _config.cluster.node_id +
                                     ", volumes " + std::to_string(volumes().size()) + "\n");
            res.set(k_roles_header, roles);
            return res;
        }
        if (target == handoff::k_drain_path) {
            if (req.method() != http::verb::post ||
                !handoff::signed_by_secret(req, handoff::k_drain_path,
                                           _config.cluster.forward_secret)) {
                return gateway_detail::text_reply(http::status::forbidden, req.version(),
                                                  "refused\n");
            }
            begin_drain();
            return gateway_detail::text_reply(http::status::accepted, req.version(), "draining\n");
        }
        if (target == k_volume_path && _volumes) {
            return serve_volume(req, _config.cluster.forward_secret, *_volumes);
        }
        auto res = gateway_detail::text_reply(
            http::status::not_found, req.version(),
            "this node is a DynamoDB segment node (roles " + roles + "); it serves no requests\n");
        res.set(k_roles_header, roles);
        return res;
    }

    gateway_config _config;
    std::function<void(bool, std::string_view)> _log;
    std::unique_ptr<kythira::segment_volume_service> _volumes;
    std::atomic<bool> _draining{false};
    std::atomic<std::uint64_t> _in_flight{0};
    std::unique_ptr<https::server> _server;
};

}  // namespace kythira::dynamodb
