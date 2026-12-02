// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file silent_listener.hpp
/// @brief A loopback peer that never answers, for deadline tests.
///
/// A blocking client must give up at its deadline on a peer that is gone
/// (a dial nothing answers: a container restarted at a new address under
/// rootless Podman, its old one silent) and on a peer that accepted but
/// never answers. `silent_listener` stands in for both without root or a
/// black-holed route: with `fill`, its accept queue is full, so the kernel
/// drops every further SYN and a dial hangs; without, a dial completes
/// and nothing is ever read or written.

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <chrono>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace kythira::testing {

/// A loopback TCP socket that listens and never accepts.
class silent_listener {
public:
    explicit silent_listener(bool fill) : _fd(::socket(AF_INET, SOCK_STREAM, 0)) {
        if (_fd < 0) {
            throw std::runtime_error("silent_listener: socket() failed");
        }
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;                              // the kernel picks a free port
        auto* sa = reinterpret_cast<sockaddr*>(&addr);  // NOLINT
        socklen_t len = sizeof addr;
        if (::bind(_fd, sa, sizeof addr) != 0 || ::listen(_fd, fill ? 0 : 16) != 0 ||
            ::getsockname(_fd, sa, &len) != 0) {
            ::close(_fd);
            throw std::runtime_error("silent_listener: cannot listen on loopback");
        }
        _port = ntohs(addr.sin_port);
        if (fill) {
            // A backlog of 0 admits one finished connection; two more
            // dials make sure the queue is full whatever the kernel
            // rounds it to, and leave the SYN queue pending.
            for (int i = 0; i < 3; ++i) {
                const int c = ::socket(AF_INET, SOCK_STREAM, 0);
                if (c < 0) {
                    continue;
                }
                (void)::fcntl(c, F_SETFL, O_NONBLOCK);
                (void)::connect(c, sa, sizeof addr);
                _fillers.push_back(c);
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    }
    ~silent_listener() {
        for (const int c : _fillers) {
            ::close(c);
        }
        ::close(_fd);
    }
    silent_listener(const silent_listener&) = delete;
    auto operator=(const silent_listener&) -> silent_listener& = delete;
    silent_listener(silent_listener&&) = delete;
    auto operator=(silent_listener&&) -> silent_listener& = delete;

    [[nodiscard]] auto port() const -> std::uint16_t { return _port; }
    [[nodiscard]] auto host_port() const -> std::string {
        return "127.0.0.1:" + std::to_string(_port);
    }

private:
    int _fd = -1;
    std::uint16_t _port = 0;
    std::vector<int> _fillers;
};

}  // namespace kythira::testing
