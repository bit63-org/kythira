// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// A service VM's heartbeat to hull (metal-host-lifecycle task 7c-3; AK
/// hull task 12, antikythera `proto/service_vm.hpp`): while the VM's node
/// runs, the init holds a connection to the host's vsock port 2051 (host
/// CID 2) and writes one byte every 5 s. hull fences a VM that misses
/// three beats after its first 60 s, so a VM whose node died, or whose init
/// hung, is stopped and started again rather than left serving nothing.
///
/// `beater` connects on its first beat and again after any failure, so a
/// hull restart costs a beat or two, not the VM. The QEMU check, which has
/// no vsock, points it at a TCP listener (`tcp:HOST:PORT`).
///
/// Image side: no `std::expected`, nothing from registry.hpp.

#include <kythira/metal/tpm2_wire.hpp>

#include <linux/vm_sockets.h>
#include <netdb.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <utility>

namespace kythira::metal::heartbeat {

/// antikythera `proto::service_vm_heartbeat_interval_ms`.
inline constexpr std::chrono::milliseconds interval{5000};
/// antikythera `proto::service_vm_host_cid` and `service_vm_heartbeat_port`.
inline constexpr std::uint32_t host_cid = 2;
inline constexpr std::uint32_t port = 2051;

/// Where the beats go: `vsock:CID:PORT` or `tcp:HOST:PORT`.
struct endpoint {
    bool vsock = true;
    std::uint32_t cid = host_cid;
    std::string host;
    std::uint32_t port = heartbeat::port;

    friend auto operator==(const endpoint&, const endpoint&) -> bool = default;
};

[[nodiscard]] inline auto parse_endpoint(std::string_view text) -> tpm2::decoded<endpoint> {
    using result = tpm2::decoded<endpoint>;
    const auto colon = text.find(':');
    const auto last = text.rfind(':');
    if (colon == std::string_view::npos || last == colon) {
        return result::fail("\"" + std::string(text) + "\" is not vsock:CID:PORT or tcp:HOST:PORT");
    }
    const auto scheme = text.substr(0, colon);
    const auto middle = text.substr(colon + 1, last - colon - 1);
    const auto port_text = text.substr(last + 1);
    auto number = [](std::string_view v, std::uint32_t& out) {
        const auto [end, ec] = std::from_chars(v.data(), v.data() + v.size(), out);
        return !v.empty() && ec == std::errc{} && end == v.data() + v.size();
    };
    endpoint e;
    if (!number(port_text, e.port) || e.port == 0 || e.port > 0xFFFF'FFFEU) {
        return result::fail("\"" + std::string(port_text) + "\" is not a port");
    }
    if (scheme == "vsock") {
        if (!number(middle, e.cid)) {
            return result::fail("\"" + std::string(middle) + "\" is not a vsock CID");
        }
        return e;
    }
    if (scheme == "tcp") {
        if (middle.empty() || e.port > 0xFFFF) {
            return result::fail("tcp:HOST:PORT needs a host and a port up to 65535");
        }
        e.vsock = false;
        e.host = std::string(middle);
        return e;
    }
    return result::fail("\"" + std::string(scheme) + "\" is not vsock or tcp");
}

/// Holds the connection and writes the beats.
class beater {
public:
    explicit beater(endpoint e) : _to(std::move(e)) {}
    beater(const beater&) = delete;
    auto operator=(const beater&) -> beater& = delete;
    beater(beater&& o) noexcept : _to(std::move(o._to)), _fd(std::exchange(o._fd, -1)) {}
    auto operator=(beater&&) -> beater& = delete;
    ~beater() { close(); }

    /// One beat: a byte on the connection, connecting first when there is
    /// none. Empty when it went out; why not otherwise (the next beat
    /// connects again).
    [[nodiscard]] auto beat() -> std::string {
        if (_fd < 0) {
            if (auto e = connect(); !e.empty()) {
                return e;
            }
        }
        const char byte = 1;
        if (::send(_fd, &byte, 1, MSG_NOSIGNAL) != 1) {
            const std::string why = std::strerror(errno);
            close();
            return "cannot send: " + why;
        }
        ++_sent;
        return {};
    }

    [[nodiscard]] auto sent() const noexcept -> std::uint64_t { return _sent; }

private:
    auto connect() -> std::string {
        if (_to.vsock) {
            _fd = ::socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0);
            if (_fd < 0) {
                return std::string("no vsock socket: ") + std::strerror(errno);
            }
            sockaddr_vm a{};
            a.svm_family = AF_VSOCK;
            a.svm_cid = _to.cid;
            a.svm_port = _to.port;
            if (::connect(_fd, reinterpret_cast<const sockaddr*>(&a), sizeof a) != 0) {
                const std::string why = std::strerror(errno);
                close();
                return "cannot reach vsock " + std::to_string(_to.cid) + ":" +
                       std::to_string(_to.port) + ": " + why;
            }
            return {};
        }
        addrinfo hints{};
        hints.ai_socktype = SOCK_STREAM;
        addrinfo* found = nullptr;
        const auto service = std::to_string(_to.port);
        if (::getaddrinfo(_to.host.c_str(), service.c_str(), &hints, &found) != 0 ||
            found == nullptr) {
            return "cannot resolve " + _to.host;
        }
        std::string why = "no address";
        for (auto* ai = found; ai != nullptr; ai = ai->ai_next) {
            _fd = ::socket(ai->ai_family, ai->ai_socktype | SOCK_CLOEXEC, ai->ai_protocol);
            if (_fd >= 0 && ::connect(_fd, ai->ai_addr, ai->ai_addrlen) == 0) {
                ::freeaddrinfo(found);
                return {};
            }
            why = std::strerror(errno);
            close();
        }
        ::freeaddrinfo(found);
        return "cannot reach " + _to.host + ":" + service + ": " + why;
    }

    auto close() -> void {
        if (_fd >= 0) {
            ::close(_fd);
            _fd = -1;
        }
    }

    endpoint _to;
    int _fd = -1;
    std::uint64_t _sent = 0;
};

}  // namespace kythira::metal::heartbeat
