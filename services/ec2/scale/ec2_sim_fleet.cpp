// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// ec2_sim_fleet: the scale harness's driver (.kiro/specs/ec2-controller-scale/
// task 1, Requirement 11). Runs a scenario across `processes` forked
// processes, one cell each, and writes their merged result as JSON.
//
//   ec2_sim_fleet --scenario FILE [--out FILE] [--processes N]
//
// --processes overrides the scenario's. Each child runs
// kythira::ec2::scale::slice(scenario, i) and writes its JSON result to a
// pipe; the parent merges them (merge()) and writes the total, to --out or
// stdout. Exit status: 0 on success, 1 on a scenario or child failure, 2 on
// bad arguments.

#include <kythira/ec2/ec2_scale_harness.hpp>

#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <iterator>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace {

namespace scale = kythira::ec2::scale;

auto usage() -> int {
    std::cerr << "usage: ec2_sim_fleet --scenario FILE [--out FILE] [--processes N]\n";
    return 2;
}

auto write_all(int fd, std::string_view data) -> bool {
    while (!data.empty()) {
        const auto n = ::write(fd, data.data(), data.size());
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        data.remove_prefix(static_cast<std::size_t>(n));
    }
    return true;
}

auto read_all(int fd) -> std::string {
    std::string out;
    std::array<char, 65536> buf{};
    for (;;) {
        const auto n = ::read(fd, buf.data(), buf.size());
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            break;
        }
        out.append(buf.data(), static_cast<std::size_t>(n));
    }
    return out;
}

}  // namespace

auto main(int argc, char** argv) -> int {
    std::optional<std::string> scenario_path;
    std::optional<std::string> out_path;
    std::optional<std::uint32_t> processes;
    for (int i = 1; i < argc; ++i) {
        const std::string_view a = argv[i];
        if (i + 1 >= argc) {
            return usage();
        }
        if (a == "--scenario") {
            scenario_path = argv[++i];
        } else if (a == "--out") {
            out_path = argv[++i];
        } else if (a == "--processes") {
            const auto v = std::strtoul(argv[++i], nullptr, 10);
            if (v == 0 || v > 256) {
                return usage();
            }
            processes = static_cast<std::uint32_t>(v);
        } else {
            return usage();
        }
    }
    if (!scenario_path) {
        return usage();
    }
    std::ifstream in(*scenario_path);
    if (!in) {
        std::cerr << "ec2_sim_fleet: cannot read " << *scenario_path << "\n";
        return 1;
    }
    const std::string text{std::istreambuf_iterator<char>{in}, {}};
    auto s = scale::parse_scenario(text);
    if (!s) {
        std::cerr << "ec2_sim_fleet: " << *scenario_path << ": " << s.error() << "\n";
        return 1;
    }
    if (processes) {
        s->_processes = *processes;
    }
    if (s->_processes > s->_servers) {
        std::cerr << "ec2_sim_fleet: more processes than servers\n";
        return 1;
    }

    std::vector<scale::scale_result> parts;
    if (s->_processes == 1) {
        parts.push_back(scale::run_scenario(scale::slice(*s, 0)));
    } else {
        struct child {
            pid_t pid;
            int fd;
        };
        std::vector<child> children;
        for (std::uint32_t i = 0; i < s->_processes; ++i) {
            int fds[2];
            if (::pipe(fds) != 0) {
                std::perror("ec2_sim_fleet: pipe");
                return 1;
            }
            const auto pid = ::fork();
            if (pid < 0) {
                std::perror("ec2_sim_fleet: fork");
                return 1;
            }
            if (pid == 0) {
                ::close(fds[0]);
                const auto r = scale::run_scenario(scale::slice(*s, i));
                const bool ok = write_all(fds[1], scale::to_json(r));
                ::close(fds[1]);
                std::_Exit(ok ? 0 : 1);
            }
            ::close(fds[1]);
            children.push_back({pid, fds[0]});
        }
        bool failed = false;
        for (const auto& c : children) {
            const auto json = read_all(c.fd);
            ::close(c.fd);
            int status = 0;
            ::waitpid(c.pid, &status, 0);
            auto r = scale::from_json(json);
            if (!WIFEXITED(status) || WEXITSTATUS(status) != 0 || !r) {
                std::cerr << "ec2_sim_fleet: process " << c.pid << " failed\n";
                failed = true;
                continue;
            }
            parts.push_back(std::move(*r));
        }
        if (failed) {
            return 1;
        }
    }
    auto total = scale::merge(parts);
    total._metrics["processes"] = static_cast<double>(s->_processes);
    const auto json = scale::to_json(total);
    if (out_path) {
        std::ofstream out(*out_path);
        out << json;
        if (!out) {
            std::cerr << "ec2_sim_fleet: cannot write " << *out_path << "\n";
            return 1;
        }
    } else {
        std::cout << json;
    }
    return 0;
}
