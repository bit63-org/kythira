// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// A child process the boot layer keeps running: dnsmasq for proxyDHCP and
// TFTP (design "proxyDHCP, not DHCP", Requirement 4.4). Started with an
// argument vector (no shell), restarted with a growing delay when it exits,
// stopped with SIGTERM and then SIGKILL, and sent SIGTERM by the kernel if
// this process dies first, so that it never outlives the boot node.

#include <signal.h>
#include <sys/prctl.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace kythira::metal {

class supervised_child {
public:
    struct timing {
        /// The first delay before a child that exited is started again;
        /// it doubles on each exit up to `max_backoff`, and is back to
        /// this once a child has run for `steady`.
        std::chrono::milliseconds backoff{1000};
        std::chrono::milliseconds max_backoff{30'000};
        std::chrono::milliseconds steady{60'000};
        /// How long `stop` waits after SIGTERM before SIGKILL.
        std::chrono::milliseconds grace{3000};
    };

    supervised_child(std::string name, std::vector<std::string> argv)
        : supervised_child(std::move(name), std::move(argv), timing{}) {}
    supervised_child(std::string name, std::vector<std::string> argv, timing t)
        : _name(std::move(name)), _argv(std::move(argv)), _timing(t), _delay(t.backoff) {}
    supervised_child(const supervised_child&) = delete;
    auto operator=(const supervised_child&) -> supervised_child& = delete;
    supervised_child(supervised_child&&) = delete;
    auto operator=(supervised_child&&) -> supervised_child& = delete;
    ~supervised_child() { stop(); }

    [[nodiscard]] auto name() const -> const std::string& { return _name; }
    /// The running child's pid, or 0.
    [[nodiscard]] auto pid() const -> pid_t { return _pid; }
    [[nodiscard]] auto running() const -> bool { return _pid > 0; }
    /// How many times a child was started.
    [[nodiscard]] auto starts() const -> std::uint64_t { return _starts; }
    /// The last exit, as text ("exited 1", "killed by signal 9"), or empty.
    [[nodiscard]] auto last_exit() const -> const std::string& { return _last_exit; }

    /// Starts a child now unless one runs; nothing, or why not.
    auto start(std::int64_t now_ms) -> std::optional<std::string> {
        if (_pid > 0) {
            return std::nullopt;
        }
        if (_argv.empty()) {
            return _name + ": no program to run";
        }
        // Everything the child touches is built before fork: between fork
        // and exec only async-signal-safe calls are allowed.
        std::vector<char*> args;
        args.reserve(_argv.size() + 1);
        for (auto& a : _argv) {
            args.push_back(a.data());
        }
        args.push_back(nullptr);
        const pid_t parent = ::getpid();
        const pid_t pid = ::fork();
        if (pid < 0) {
            return _name + ": fork failed: " + std::strerror(errno);
        }
        if (pid == 0) {
            // NOLINTBEGIN(cppcoreguidelines-pro-type-vararg)
            ::prctl(PR_SET_PDEATHSIG, SIGTERM);
            // NOLINTEND(cppcoreguidelines-pro-type-vararg)
            if (::getppid() != parent) {
                ::_exit(127);  // the parent died before prctl
            }
            ::execv(args[0], args.data());
            ::_exit(127);
        }
        _pid = pid;
        _started_ms = now_ms;
        ++_starts;
        return std::nullopt;
    }

    /// Reaps a child that exited and starts the next once its delay has
    /// passed. Call it on every pass; returns whether a child runs.
    auto poll(std::int64_t now_ms) -> bool {
        if (_pid > 0 && reap(false)) {
            if (now_ms - _started_ms >= _timing.steady.count()) {
                _delay = _timing.backoff;
            }
            _next_ms = now_ms + _delay.count();
            _delay = std::min(_delay * 2, _timing.max_backoff);
        }
        if (_pid <= 0 && _wanted && now_ms >= _next_ms) {
            (void)start(now_ms);
        }
        return _pid > 0;
    }

    /// Starts the child and keeps it running from now on.
    auto supervise(std::int64_t now_ms) -> std::optional<std::string> {
        _wanted = true;
        return start(now_ms);
    }

    /// Stops a running child and starts a new one at once (a new
    /// configuration), keeping the delay where it was.
    auto restart(std::int64_t now_ms) -> std::optional<std::string> {
        terminate();
        _wanted = true;
        return start(now_ms);
    }

    /// Stops the child and no longer restarts it.
    auto stop() -> void {
        _wanted = false;
        terminate();
    }

private:
    auto terminate() -> void {
        if (_pid <= 0) {
            return;
        }
        ::kill(_pid, SIGTERM);
        const auto end = std::chrono::steady_clock::now() + _timing.grace;
        while (std::chrono::steady_clock::now() < end) {
            if (reap(false)) {
                return;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        ::kill(_pid, SIGKILL);
        (void)reap(true);
    }

    /// Whether the child is gone (reaped now); `wait` blocks for it.
    auto reap(bool wait) -> bool {
        int status = 0;
        pid_t r = 0;
        do {
            r = ::waitpid(_pid, &status, wait ? 0 : WNOHANG);
        } while (r < 0 && errno == EINTR);
        if (r == 0) {
            return false;
        }
        if (r < 0) {
            _last_exit = std::string("lost: ") + std::strerror(errno);
        } else if (WIFEXITED(status)) {
            _last_exit = "exited " + std::to_string(WEXITSTATUS(status));
        } else if (WIFSIGNALED(status)) {
            _last_exit = "killed by signal " + std::to_string(WTERMSIG(status));
        }
        _pid = 0;
        return true;
    }

    std::string _name;
    std::vector<std::string> _argv;
    timing _timing;
    std::chrono::milliseconds _delay;
    pid_t _pid = 0;
    bool _wanted = false;
    std::int64_t _started_ms = 0;
    std::int64_t _next_ms = 0;
    std::uint64_t _starts = 0;
    std::string _last_exit;
};

}  // namespace kythira::metal
