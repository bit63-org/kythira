// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ipmi_driver.hpp
/// @brief The `ipmi` power driver: IPMI 2.0 over LAN through `ipmitool`
///        (.kiro/specs/metal-host-lifecycle/ task 10b, Requirements 5.1,
///        5.3 and 5.7).
///
/// Each call runs `ipmitool` once as a child of the boot node, with no
/// shell:
///
/// ```
/// ipmitool -I lanplus -C 17 -H <host> [-p <port>] -U <user> -E -N 2 -R 1 <command>
/// ```
///
/// | Call | Command | Read |
/// |---|---|---|
/// | read power state | `chassis power status` | `Chassis Power is on` / `off` |
/// | power on, off, cycle | `chassis power on` / `off` / `cycle` | the exit status |
/// | power-on policy | `chassis policy always-on` / `always-off` / `previous`, then `chassis
/// status` | `Power Restore Policy : always-on` (IPMI has no power-on delay) |
/// | next boot | `chassis bootdev pxe options=efiboot` or `disk options=efiboot` | the exit status
/// |
///
/// Cipher suite 17 (RAKP-HMAC-SHA256, AES-CBC-128) is always asked for,
/// never negotiated down, so cipher suite 0 (no authentication) is never
/// used (Requirement 5.3). The password goes to the child in
/// `IPMI_PASSWORD` (`-E`), never on its command line, where any user on
/// the boot node could read it. `-N 2 -R 1` keeps ipmitool to one retry
/// of its own inside the driver's deadline, and a child still running at
/// the deadline is killed: the step fails with the timeout, and the engine
/// reads the state before it acts again (5.7).

#include <kythira/metal/redfish_driver.hpp>
#include <kythira/metal/workflow.hpp>

#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::metal {

/// What a finished child left: its exit status (or 128 + the signal that
/// killed it) and everything it wrote to stdout and stderr.
struct command_result {
    int status = 0;
    std::string output;
};

/// Runs `argv` (argv[0] an absolute path, no shell) with `env` as its
/// whole environment; its result, or why it did not finish (it could not
/// start, or it ran past `timeout` and was killed). At most `max_output`
/// bytes of its output are kept.
[[nodiscard]] inline auto run_command(const std::vector<std::string>& argv,
                                      const std::vector<std::string>& env,
                                      std::chrono::milliseconds timeout,
                                      std::size_t max_output = 64 * 1024)
    -> tpm2::decoded<command_result> {
    using result = tpm2::decoded<command_result>;
    if (argv.empty() || !argv[0].starts_with('/')) {
        return result::fail("the program is not an absolute path");
    }
    // Everything the child touches is built before fork.
    std::vector<std::string> args_store = argv;
    std::vector<std::string> env_store = env;
    std::vector<char*> args;
    for (auto& a : args_store) {
        args.push_back(a.data());
    }
    args.push_back(nullptr);
    std::vector<char*> envp;
    for (auto& e : env_store) {
        envp.push_back(e.data());
    }
    envp.push_back(nullptr);
    int fds[2];
    if (::pipe2(fds, O_CLOEXEC) != 0) {
        return result::fail(std::string("pipe failed: ") + std::strerror(errno));
    }
    const pid_t parent = ::getpid();
    const pid_t pid = ::fork();
    if (pid < 0) {
        ::close(fds[0]);
        ::close(fds[1]);
        return result::fail(std::string("fork failed: ") + std::strerror(errno));
    }
    if (pid == 0) {
        // NOLINTBEGIN(cppcoreguidelines-pro-type-vararg)
        ::prctl(PR_SET_PDEATHSIG, SIGKILL);
        // NOLINTEND(cppcoreguidelines-pro-type-vararg)
        if (::getppid() != parent) {
            ::_exit(127);
        }
        const int devnull = ::open("/dev/null", O_RDONLY);
        if (devnull >= 0) {
            ::dup2(devnull, 0);
        }
        ::dup2(fds[1], 1);
        ::dup2(fds[1], 2);
        ::execve(args[0], args.data(), envp.data());
        ::_exit(127);
    }
    ::close(fds[1]);
    std::string out;
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    bool timed_out = false;
    for (;;) {
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now());
        if (left.count() <= 0) {
            timed_out = true;
            break;
        }
        pollfd p{.fd = fds[0], .events = POLLIN, .revents = 0};
        const int n = ::poll(&p, 1, static_cast<int>(left.count()));
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            timed_out = n == 0;
            break;
        }
        char buf[4096];
        const auto got = ::read(fds[0], buf, sizeof(buf));
        if (got < 0 && errno == EINTR) {
            continue;
        }
        if (got <= 0) {
            break;  // every writer closed: the child is done
        }
        if (out.size() < max_output) {
            out.append(buf, std::min(static_cast<std::size_t>(got), max_output - out.size()));
        }
    }
    ::close(fds[0]);
    if (timed_out) {
        ::kill(pid, SIGKILL);
    }
    int status = 0;
    while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }
    if (timed_out) {
        return result::fail("timed out after " + std::to_string(timeout.count()) + " ms");
    }
    if (WIFEXITED(status)) {
        return command_result{.status = WEXITSTATUS(status), .output = std::move(out)};
    }
    return command_result{.status = 128 + WTERMSIG(status), .output = std::move(out)};
}

/// Runs one ipmitool command line; the default is `run_command`.
using ipmi_runner = std::function<tpm2::decoded<command_result>(
    const std::vector<std::string>& argv, const std::vector<std::string>& env)>;

struct ipmi_settings {
    /// The absolute path of `ipmitool`.
    std::string ipmitool = "/usr/bin/ipmitool";
    /// The whole exchange of one call, ipmitool's own retry included.
    std::chrono::milliseconds timeout{20'000};
};

/// The `ipmi` driver for one host, whose BMC is at `address` (`host` or
/// `host:port`).
class ipmi_driver final : public host_power {
public:
    ipmi_driver(std::string address, bmc_login login, ipmi_settings settings = {},
                ipmi_runner runner = {})
        : _address(std::move(address)),
          _login(std::move(login)),
          _settings(std::move(settings)),
          _runner(std::move(runner)) {
        if (!_runner) {
            _runner = [timeout = _settings.timeout](const std::vector<std::string>& argv,
                                                    const std::vector<std::string>& env) {
                return run_command(argv, env, timeout);
            };
        }
    }

    /// Why `address` cannot be a BMC's (`host` or `host:port`, no option
    /// ipmitool would read), or nothing.
    [[nodiscard]] static auto address_fault(std::string_view address)
        -> std::optional<std::string> {
        if (address.empty() || address.size() > 255 || address.front() == '-') {
            return "the IPMI address is empty, too long, or starts with -";
        }
        for (const char c : address) {
            const bool ok = std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '.' ||
                            c == '-' || c == ':' || c == '[' || c == ']';
            if (!ok) {
                return "the IPMI address holds a character outside a host name and port";
            }
        }
        return std::nullopt;
    }

    [[nodiscard]] auto read_state() -> tpm2::decoded<power_state> override {
        using result = tpm2::decoded<power_state>;
        auto r = run({"chassis", "power", "status"});
        if (!r) {
            return result::fail(r.error());
        }
        const auto& o = r->output;
        if (o.find("Chassis Power is on") != std::string::npos) {
            return power_state::on;
        }
        if (o.find("Chassis Power is off") != std::string::npos) {
            return power_state::off;
        }
        return result::fail("ipmitool: no power state in its answer: " + first_line(o));
    }

    [[nodiscard]] auto power_on() -> std::optional<std::string> override {
        return status_of(run({"chassis", "power", "on"}));
    }
    [[nodiscard]] auto power_off() -> std::optional<std::string> override {
        return status_of(run({"chassis", "power", "off"}));
    }
    [[nodiscard]] auto power_cycle() -> std::optional<std::string> override {
        return status_of(run({"chassis", "power", "cycle"}));
    }
    [[nodiscard]] auto set_next_boot(boot_source source) -> std::optional<std::string> override {
        return status_of(
            run({"chassis", "bootdev", source == boot_source::network_once ? "pxe" : "disk",
                 "options=efiboot"}));
    }

    /// az-cold-start task 3: `chassis policy always-on|always-off|previous`
    /// (IPMI Set Power Restore Policy). IPMI has no power-on delay, so the
    /// state read back never has one, and `power_policy_fault` reports a
    /// host that should wait (Requirement 5.7).
    [[nodiscard]] auto apply_power_policy(const power_on_policy& policy)
        -> tpm2::decoded<power_policy_state> override {
        using result = tpm2::decoded<power_policy_state>;
        std::string arg = "always-on";
        if (policy.restore == power_restore::always_off) {
            arg = "always-off";
        } else if (policy.restore == power_restore::last_state) {
            arg = "previous";
        }
        if (auto e = status_of(run({"chassis", "policy", arg}))) {
            return result::fail(*e);
        }
        return read_power_policy();
    }

    /// `chassis status`'s `Power Restore Policy : always-on` line.
    [[nodiscard]] auto read_power_policy() -> tpm2::decoded<power_policy_state> override {
        using result = tpm2::decoded<power_policy_state>;
        auto r = run({"chassis", "status"});
        if (!r) {
            return result::fail(r.error());
        }
        constexpr std::string_view key = "Power Restore Policy";
        const auto& o = r->output;
        const auto at = o.find(key);
        if (at == std::string::npos) {
            return result::fail("ipmitool: no power restore policy in its answer: " +
                                first_line(o));
        }
        const auto colon = o.find(':', at + key.size());
        const auto end = o.find('\n', at);
        if (colon == std::string::npos || (end != std::string::npos && colon > end)) {
            return result::fail("ipmitool: the power restore policy line has no value");
        }
        auto value = std::string_view(o).substr(
            colon + 1, end == std::string::npos ? std::string_view::npos : end - colon - 1);
        while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) {
            value.remove_prefix(1);
        }
        while (!value.empty() && (value.back() == ' ' || value.back() == '\r')) {
            value.remove_suffix(1);
        }
        power_policy_state out;
        if (value == "always-on") {
            out.restore = power_restore::always_on;
        } else if (value == "always-off") {
            out.restore = power_restore::always_off;
        } else if (value == "previous") {
            out.restore = power_restore::last_state;
        } else if (value != "unknown") {
            return result::fail("ipmitool: power restore policy " + std::string(value) +
                                " is not one IPMI names");
        }
        return out;
    }

private:
    static auto first_line(std::string_view s) -> std::string {
        const auto nl = s.find('\n');
        auto line = std::string(s.substr(0, nl));
        return line.size() > 200 ? line.substr(0, 200) : line;
    }

    /// The command line for `command`; the address split into host and
    /// port (`[v6]:port`, `v4:port`, or a bare host).
    [[nodiscard]] auto argv(const std::vector<std::string>& command) const
        -> std::vector<std::string> {
        std::string host = _address;
        std::string port;
        if (host.starts_with('[')) {
            const auto close = host.find(']');
            if (close != std::string::npos) {
                if (close + 1 < host.size() && host[close + 1] == ':') {
                    port = host.substr(close + 2);
                }
                host = host.substr(1, close - 1);
            }
        } else if (std::ranges::count(host, ':') == 1) {
            const auto colon = host.find(':');
            port = host.substr(colon + 1);
            host = host.substr(0, colon);
        }
        std::vector<std::string> out{_settings.ipmitool, "-I", "lanplus", "-C", "17", "-H", host};
        if (!port.empty()) {
            out.insert(out.end(), {"-p", port});
        }
        out.insert(out.end(), {"-U", _login.username, "-E", "-N", "2", "-R", "1"});
        out.insert(out.end(), command.begin(), command.end());
        return out;
    }

    auto run(const std::vector<std::string>& command) -> tpm2::decoded<command_result> {
        using result = tpm2::decoded<command_result>;
        if (auto e = address_fault(_address)) {
            return result::fail("ipmitool: " + *e);
        }
        auto r = _runner(argv(command), {"IPMI_PASSWORD=" + _login.password, "LC_ALL=C"});
        if (!r) {
            return result::fail("ipmitool: " + r.error());
        }
        if (r->status != 0) {
            return result::fail("ipmitool exited " + std::to_string(r->status) + ": " +
                                first_line(r->output));
        }
        return r;
    }

    static auto status_of(const tpm2::decoded<command_result>& r) -> std::optional<std::string> {
        if (!r) {
            return r.error();
        }
        return std::nullopt;
    }

    std::string _address;
    bmc_login _login;
    ipmi_settings _settings;
    ipmi_runner _runner;
};

}  // namespace kythira::metal
