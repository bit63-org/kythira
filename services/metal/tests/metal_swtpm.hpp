// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// swtpm for the tests that speak raw TPM commands (metal_image_test's and
// metal_host_attestation_test's swtpm suites): a TPM on two free loopback
// ports, its state in a temporary directory, raw commands on the first.
// `KYTHIRA_METAL_SWTPM` names the binary; the suites using it are
// registered only where CMake found one.

#include "test_ports.hpp"

#include <kythira/metal/host_tpm.hpp>
#include <kythira/metal/tpm2_wire.hpp>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <spawn.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <chrono>
#include <csignal>
#include <cstdlib>
#include <filesystem>
#include <random>
#include <stdexcept>
#include <string>
#include <system_error>
#include <thread>
#include <vector>

namespace kythira::metal::testing {

/// swtpm on two free loopback ports, raw TPM commands on the first.
class swtpm {
public:
    swtpm()
        : _state(std::filesystem::temp_directory_path() /
                 ("kythira-metal-swtpm-" + std::to_string(std::random_device{}()))),
          _port(kythira::testing::free_port_block(2)) {
        std::filesystem::create_directories(_state);
        const std::string state = "dir=" + _state.string();
        const std::string server = "type=tcp,port=" + std::to_string(_port);
        const std::string ctrl = "type=tcp,port=" + std::to_string(_port + 1);
        const char* exe = std::getenv("KYTHIRA_METAL_SWTPM");
        std::vector<const char*> argv = {exe != nullptr ? exe : "swtpm",
                                         "socket",
                                         "--tpm2",
                                         "--tpmstate",
                                         state.c_str(),
                                         "--server",
                                         server.c_str(),
                                         "--ctrl",
                                         ctrl.c_str(),
                                         "--flags",
                                         "not-need-init,startup-clear",
                                         nullptr};
        if (::posix_spawnp(&_pid, argv[0], nullptr, nullptr, const_cast<char**>(argv.data()),
                           environ) != 0) {
            throw std::runtime_error("cannot start swtpm");
        }
        for (int i = 0; i < 100 && _fd < 0; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
            const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
            sockaddr_in a{};
            a.sin_family = AF_INET;
            a.sin_port = htons(_port);
            a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            if (::connect(fd, reinterpret_cast<sockaddr*>(&a), sizeof a) == 0) {
                _fd = fd;
            } else {
                ::close(fd);
            }
        }
        if (_fd < 0) {
            throw std::runtime_error("swtpm did not listen");
        }
    }
    ~swtpm() {
        if (_fd >= 0) {
            ::close(_fd);
        }
        ::kill(_pid, SIGTERM);
        ::waitpid(_pid, nullptr, 0);
        std::error_code ec;
        std::filesystem::remove_all(_state, ec);
    }
    swtpm(const swtpm&) = delete;
    auto operator=(const swtpm&) -> swtpm& = delete;
    swtpm(swtpm&&) = delete;
    auto operator=(swtpm&&) -> swtpm& = delete;

    auto transport() -> kythira::metal::host_tpm::transport {
        return [this](kythira::metal::tpm2::byte_view c)
                   -> kythira::metal::tpm2::decoded<kythira::metal::tpm2::bytes> {
            if (::write(_fd, c.data(), c.size()) != static_cast<ssize_t>(c.size())) {
                return kythira::metal::tpm2::decoded<kythira::metal::tpm2::bytes>::fail(
                    "write to swtpm");
            }
            kythira::metal::tpm2::bytes out(kythira::metal::host_tpm::max_response);
            std::size_t got = 0;
            std::size_t want = 10;
            while (got < want) {
                const auto n = ::read(_fd, out.data() + got, out.size() - got);
                if (n <= 0) {
                    return kythira::metal::tpm2::decoded<kythira::metal::tpm2::bytes>::fail(
                        "read from swtpm");
                }
                got += static_cast<std::size_t>(n);
                if (got >= 6) {
                    want = (std::size_t{out[2]} << 24U) | (std::size_t{out[3]} << 16U) |
                           (std::size_t{out[4]} << 8U) | out[5];
                }
            }
            out.resize(got);
            return out;
        };
    }

    /// The raw command port, for a client of its own (swtpm serves one
    /// connection at a time: `disconnect` first).
    [[nodiscard]] auto port() const -> std::uint16_t { return _port; }

    /// Closes this fixture's connection, leaving the TPM to another client.
    void disconnect() {
        if (_fd >= 0) {
            ::close(_fd);
            _fd = -1;
        }
    }

private:
    std::filesystem::path _state;
    std::uint16_t _port = 0;
    pid_t _pid = -1;
    int _fd = -1;
};

}  // namespace kythira::metal::testing
