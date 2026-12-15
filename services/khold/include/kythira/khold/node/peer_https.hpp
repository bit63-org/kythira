// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The peer requests of peer_wire.hpp over HTTPS (.kiro/specs/khold-block-
// service/ task 13): `POST /khold/v2/peer`, the request frame as the body,
// the answer frame as the response body, mutual TLS with the storage CA's
// certificates. The caller's server is the one its certificate names
// (tls_identity.hpp); the server it dials is a layout member's endpoint at
// the member's port plus `port_offset` (every node of a cluster uses the
// same offset; khold_node's default is 1, the port after hold v2's).
//
// HttpsPeerLink sends from a small pool of worker threads, since the
// client blocks; PeerService answers through a handler that may complete
// on another thread, waiting at most `answer_timeout`.

#include <kythira/khold/node/server.hpp>
#include <kythira/khold/node/tls_identity.hpp>

#include <raft/beast_https_server.hpp>
#include <raft/mtls_https_client.hpp>

#include "proto/volume_layout.hpp"

#include <boost/asio/ip/address.hpp>

#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace kythira::khold::node {

inline constexpr const char* peer_path = "/khold/v2/peer";

// "host" for a URL: dotted IPv4 for v4-mapped addresses, else [IPv6].
[[nodiscard]] inline auto endpoint_host(const ak::proto::StorageEndpoint& e) -> std::string {
    boost::asio::ip::address_v6::bytes_type b{};
    for (std::size_t i = 0; i < b.size(); ++i) {
        b[i] = static_cast<unsigned char>(e[i]);
    }
    const boost::asio::ip::address_v6 a{b};
    if (a.is_v4_mapped()) {
        return boost::asio::ip::make_address_v4(boost::asio::ip::v4_mapped, a).to_string();
    }
    return "[" + a.to_string() + "]";
}

// The endpoint for an address in text (IPv4 becomes v4-mapped).
[[nodiscard]] inline auto endpoint_of(const std::string& text)
    -> std::optional<ak::proto::StorageEndpoint> {
    boost::system::error_code ec;
    auto a = boost::asio::ip::make_address(text, ec);
    if (ec) {
        return std::nullopt;
    }
    const auto v6 = a.is_v4()
                        ? boost::asio::ip::make_address_v6(boost::asio::ip::v4_mapped, a.to_v4())
                        : a.to_v6();
    ak::proto::StorageEndpoint e{};
    const auto b = v6.to_bytes();
    for (std::size_t i = 0; i < e.size(); ++i) {
        e[i] = static_cast<std::byte>(b[i]);
    }
    return e;
}

struct HttpsPeerOptions {
    mtls::client_config client;
    std::uint16_t port_offset{1};
    unsigned workers{4};
};

class HttpsPeerLink final : public PeerLink {
public:
    explicit HttpsPeerLink(HttpsPeerOptions options) : _o{std::move(options)}, _client{_o.client} {
        for (unsigned i = 0; i < std::max(1U, _o.workers); ++i) {
            _threads.emplace_back([this] { work(); });
        }
    }
    HttpsPeerLink(const HttpsPeerLink&) = delete;
    HttpsPeerLink(HttpsPeerLink&&) = delete;
    auto operator=(const HttpsPeerLink&) -> HttpsPeerLink& = delete;
    auto operator=(HttpsPeerLink&&) -> HttpsPeerLink& = delete;
    ~HttpsPeerLink() override {
        {
            const std::lock_guard lock{_mu};
            _stopping = true;
        }
        _cv.notify_all();
        for (auto& t : _threads) {
            if (t.joinable()) {
                t.join();
            }
        }
    }

    auto send(const ak::proto::LayoutMember& to, std::vector<std::byte> request, Done done)
        -> void override {
        const auto port = static_cast<std::uint32_t>(to.port) + _o.port_offset;
        if (port > 0xFFFFU) {
            done(std::nullopt);
            return;
        }
        std::string url = (_o.client.plaintext ? "http://" : "https://") +
                          endpoint_host(to.endpoint) + ":" + std::to_string(port);
        {
            const std::lock_guard lock{_mu};
            if (_stopping) {
                return;
            }
            _queue.push_back({std::move(url), std::move(request), std::move(done)});
        }
        _cv.notify_one();
    }

private:
    struct Job {
        std::string url;
        std::vector<std::byte> body;
        Done done;
    };

    auto work() -> void {
        for (;;) {
            Job j;
            {
                std::unique_lock lock{_mu};
                _cv.wait(lock, [this] { return _stopping || !_queue.empty(); });
                if (_stopping) {
                    return;
                }
                j = std::move(_queue.front());
                _queue.pop_front();
            }
            std::string body(reinterpret_cast<const char*>(j.body.data()), j.body.size());
            const auto r = _client.request("POST", j.url, peer_path, std::move(body),
                                           "application/octet-stream", "khold_node");
            if (!r || r->first != 200) {
                j.done(std::nullopt);
                continue;
            }
            const auto* p = reinterpret_cast<const std::byte*>(r->second.data());
            j.done(std::vector<std::byte>(p, p + r->second.size()));
        }
    }

    HttpsPeerOptions _o;
    mtls::client _client;
    std::mutex _mu;
    std::condition_variable _cv;
    std::deque<Job> _queue;
    bool _stopping{false};
    std::vector<std::thread> _threads;
};

struct PeerServiceOptions {
    https::server_config server;
    std::chrono::milliseconds answer_timeout{std::chrono::milliseconds{3000}};
};

// Answers peer requests. `handle(from, request, done)` must call `done`
// once with the answer (empty: refused), on any thread.
class PeerService {
public:
    using Handle = std::function<void(std::uint64_t from, std::vector<std::byte>,
                                      std::function<void(std::vector<std::byte>)>)>;

    PeerService(PeerServiceOptions options, Handle handle)
        : _o{std::move(options)}, _handle{std::move(handle)} {}

    auto start() -> void {
        _server = std::make_unique<https::server>(
            _o.server, [this](const https::request& req, const https::request_context& ctx) {
                return answer(req, ctx);
            });
        _server->start();
    }
    auto stop() -> void {
        if (_server) {
            _server->stop();
            _server.reset();
        }
    }
    auto reload_tls() -> void {
        if (_server) {
            _server->reload_tls();
        }
    }
    [[nodiscard]] auto port() const -> std::uint16_t { return _server ? _server->port() : 0; }

private:
    [[nodiscard]] auto answer(const https::request& req, const https::request_context& ctx) const
        -> https::response {
        namespace http = boost::beast::http;
        https::response res;
        res.version(req.version());
        res.keep_alive(req.keep_alive());
        const auto target = std::string_view(req.target().data(), req.target().size());
        if (req.method() != http::verb::post || target != peer_path) {
            res.result(http::status::not_found);
            res.prepare_payload();
            return res;
        }
        std::uint64_t from = 0;
        if (!_o.server.insecure_plaintext) {
            const auto id =
                ctx.client_verified ? server_from_uris(ctx.client_uri_sans) : std::nullopt;
            if (!id) {
                res.result(http::status::forbidden);
                res.prepare_payload();
                return res;
            }
            from = *id;
        }
        const auto* p = reinterpret_cast<const std::byte*>(req.body().data());
        auto promise = std::make_shared<std::promise<std::vector<std::byte>>>();
        auto future = promise->get_future();
        _handle(from, std::vector<std::byte>(p, p + req.body().size()),
                [promise](std::vector<std::byte> a) { promise->set_value(std::move(a)); });
        if (future.wait_for(_o.answer_timeout) != std::future_status::ready) {
            res.result(http::status::service_unavailable);
            res.prepare_payload();
            return res;
        }
        const auto a = future.get();
        if (a.empty()) {
            res.result(http::status::forbidden);
            res.prepare_payload();
            return res;
        }
        res.result(http::status::ok);
        res.set(http::field::content_type, "application/octet-stream");
        res.body().assign(reinterpret_cast<const char*>(a.data()), a.size());
        res.prepare_payload();
        return res;
    }

    PeerServiceOptions _o;
    Handle _handle;
    std::unique_ptr<https::server> _server;
};

}  // namespace kythira::khold::node
