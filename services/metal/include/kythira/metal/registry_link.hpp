// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file registry_link.hpp
/// @brief The admin API apart from the data layer: the registry over the
///        data members' uplink (.kiro/specs/metal-host-lifecycle/ task 14,
///        Requirements 15.1-15.3).
///
/// A node with the gateway and front end and no data role holds no
/// registry. It reaches the one the data members hold through the same
/// mutual-TLS listener boot nodes use (boot_uplink_wire.hpp), with two
/// calls:
///
/// | Call | Body | Answer |
/// |---|---|---|
/// | `POST /kythira-metal/v1/registry/propose` | a registry command's
/// bytes (`encode_command`) | the result's bytes (`encode_result`); 503
/// when it did not commit in time, 400 for bytes that do not decode |
/// | `POST /kythira-metal/v1/registry/read` | the applied index the caller
/// holds, 8 bytes big-endian, or nothing | 204 when the leader has applied
/// nothing past it; else the index and the registry snapshot
/// (`get_state`); 503 when no leader has applied an entry of its term |
///
/// The front end proposes exactly what it would beside data, client tokens
/// and the caller's IAM principal included, so a retry through another
/// path still commits once. A read is the leader's, after an entry of its
/// term, so a read after a proposal that answered sees it: the API's
/// read-your-writes is the same apart as beside. The registry is small (a
/// lab's hosts, images, racks and boot nodes), so the front end takes the
/// whole snapshot and keeps it with its index; a read with nothing new
/// costs one round trip and no bytes.
///
/// The data layer knows a front end by its certificate's public key,
/// which the operator lists (`KYTHIRA_METAL_FRONT_END_KEYS`), as it knows a
/// boot node by the key registered with `PutBootNode`. A boot node's key
/// cannot propose, and a front end's cannot take a boot snapshot.

#include <kythira/metal/boot_uplink_wire.hpp>
#include <kythira/metal/metal_api.hpp>
#include <kythira/metal/registry.hpp>

#include <cstddef>
#include <cstdint>
#include <exception>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::metal {

inline constexpr std::string_view registry_propose_path = "/kythira-metal/v1/registry/propose";
inline constexpr std::string_view registry_read_path = "/kythira-metal/v1/registry/read";
/// The prefix the uplink listener routes to `serve_registry_link`.
inline constexpr std::string_view registry_link_prefix = "/kythira-metal/v1/registry/";

/// Whether `path` is one of the registry link's.
[[nodiscard]] inline auto is_registry_link_path(std::string_view path) -> bool {
    return path.starts_with(registry_link_prefix);
}

namespace registry_link_detail {

[[nodiscard]] inline auto as_bytes(std::string_view s) -> std::span<const std::byte> {
    return {reinterpret_cast<const std::byte*>(s.data()), s.size()};
}

[[nodiscard]] inline auto as_text(const std::vector<std::byte>& b) -> std::string {
    return {reinterpret_cast<const char*>(b.data()), b.size()};
}

inline auto put_u64(std::string& out, std::uint64_t v) -> void {
    for (int shift = 56; shift >= 0; shift -= 8) {
        out.push_back(static_cast<char>((v >> static_cast<unsigned>(shift)) & 0xFFU));
    }
}

[[nodiscard]] inline auto get_u64(std::string_view in) -> std::uint64_t {
    std::uint64_t v = 0;
    for (std::size_t i = 0; i < 8; ++i) {
        v = (v << 8U) | static_cast<std::uint8_t>(in[i]);
    }
    return v;
}

}  // namespace registry_link_detail

/// The data side of the registry link, for a caller already known to be a
/// front end. Nothing when `path` is not one of the link's.
[[nodiscard]] inline auto serve_registry_link(registry_access& registry, std::string_view method,
                                              std::string_view path, std::string_view body)
    -> std::optional<boot_uplink_response> {
    namespace d = registry_link_detail;
    const auto text = [](unsigned status, std::string message) {
        return boot_uplink_response{
            .status = status, .content_type = "text/plain", .body = std::move(message)};
    };
    if (path == registry_propose_path) {
        if (method != "POST") {
            return text(405, "POST only");
        }
        registry_command command;
        try {
            command = decode_command(d::as_bytes(body));
        } catch (const std::exception& e) {
            return text(400, std::string("not a registry command: ") + e.what());
        }
        const auto r = registry.propose(command);
        if (!r) {
            return text(503, "the command did not commit in time; retry it");
        }
        return boot_uplink_response{.status = 200,
                                    .content_type = "application/octet-stream",
                                    .body = d::as_text(encode_result(*r))};
    }
    if (path == registry_read_path) {
        if (method != "POST") {
            return text(405, "POST only");
        }
        if (!body.empty() && body.size() != 8) {
            return text(400, "the body is the applied index the caller holds: 8 bytes, or none");
        }
        const std::optional<std::uint64_t> held =
            body.empty() ? std::nullopt : std::optional(d::get_u64(body));
        std::optional<boot_uplink_response> out;
        if (!registry.read([&](const registry_state_machine<>& sm) {
                const auto index = static_cast<std::uint64_t>(sm.last_applied());
                if (held && *held == index) {
                    out = boot_uplink_response{
                        .status = 204, .content_type = "application/octet-stream", .body = {}};
                    return;
                }
                std::string b;
                d::put_u64(b, index);
                const auto state = sm.get_state();
                b.append(reinterpret_cast<const char*>(state.data()), state.size());
                out = boot_uplink_response{.status = 200,
                                           .content_type = "application/octet-stream",
                                           .body = std::move(b)};
            })) {
            return text(503, "no registry leader has applied an entry of its term; retry shortly");
        }
        return out;
    }
    if (is_registry_link_path(path)) {
        return text(404, "no such registry call");
    }
    return std::nullopt;
}

/// The registry as a front end apart from data sees it (task 14): every
/// proposal and read over the link, the last snapshot kept with its index.
class remote_registry final : public registry_access {
public:
    explicit remote_registry(boot_uplink_transport transport) : _transport(std::move(transport)) {}

    [[nodiscard]] auto propose(const registry_command& command)
        -> std::optional<registry_result> override {
        const auto r = _transport("POST", registry_propose_path,
                                  registry_link_detail::as_text(encode_command(command)));
        if (!r || r->first != 200) {
            return std::nullopt;
        }
        try {
            return decode_result(registry_link_detail::as_bytes(r->second));
        } catch (const std::exception&) {
            return std::nullopt;
        }
    }

    /// The leader's registry as of this call: the kept copy when it has
    /// applied nothing new, else the snapshot it sent. False when no data
    /// member answered, or answered with bytes that do not restore.
    [[nodiscard]] auto read(const std::function<void(const registry_state_machine<>&)>& f)
        -> bool override {
        const std::scoped_lock lock(_mutex);
        std::string held;
        if (_copy) {
            registry_link_detail::put_u64(held, _index);
        }
        const auto r = _transport("POST", registry_read_path, std::move(held));
        if (!r) {
            return false;
        }
        if (r->first == 204 && _copy) {
            f(*_copy);
            return true;
        }
        if (r->first != 200 || r->second.size() < 8) {
            return false;
        }
        const auto index = registry_link_detail::get_u64(r->second);
        const auto state = std::string_view(r->second).substr(8);
        auto fresh = std::make_unique<registry_state_machine<>>();
        try {
            const auto bytes = registry_link_detail::as_bytes(state);
            fresh->restore_from_snapshot(std::vector<std::byte>(bytes.begin(), bytes.end()), index);
        } catch (const std::exception&) {
            return false;
        }
        _copy = std::move(fresh);
        _index = index;
        f(*_copy);
        return true;
    }

    /// The applied index of the kept copy; 0 before the first read.
    [[nodiscard]] auto held_index() const -> std::uint64_t {
        const std::scoped_lock lock(_mutex);
        return _copy ? _index : 0;
    }

private:
    boot_uplink_transport _transport;
    mutable std::mutex _mutex;
    std::unique_ptr<registry_state_machine<>> _copy;
    std::uint64_t _index = 0;
};

}  // namespace kythira::metal
