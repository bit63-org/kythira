// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <sys/wait.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace docker_chaos::os {

// ── Result and executor types ─────────────────────────────────────────────────

struct CmdResult {
    int code{0};
    std::string out;
};

using CmdExecutor = std::function<CmdResult(const std::vector<std::string>&)>;

// Runs argv via popen, returning stdout+stderr merged, and the exit code.
// No side effects beyond the command itself; real_exec below adds one.
inline CmdResult popen_exec(const std::vector<std::string>& argv) {
    std::string cmd;
    for (const auto& arg : argv) {
        cmd += '\'';
        for (char c : arg) {
            if (c == '\'') {
                cmd += "'\\''";
            } else {
                cmd += c;
            }
        }
        cmd += "' ";
    }
    cmd += "2>&1";

    std::FILE* fp = ::popen(cmd.c_str(), "r");
    if (fp == nullptr) {
        return {-1, "popen failed"};
    }

    std::string output;
    std::array<char, 256> buf{};
    while (std::fgets(buf.data(), static_cast<int>(buf.size()), fp) != nullptr) {
        output += buf.data();
    }
    int status = ::pclose(fp);
    int code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    return {code, std::move(output)};
}

// ── Container runtime (env-var controlled) ────────────────────────────────────

// Returns the container runtime CLI name from $KYTHIRA_CONTAINER_RUNTIME,
// defaulting to "docker".  Set the variable to "podman" to use Podman.
inline const std::string& container_runtime() {
    static const std::string rt = [] {
        const char* e = std::getenv("KYTHIRA_CONTAINER_RUNTIME");
        return std::string{(e != nullptr && *e != '\0') ? e : "docker"};
    }();
    return rt;
}

// Returns the argv prefix for compose commands.
// $KYTHIRA_COMPOSE_COMMAND set (e.g. "podman-compose") → [that token]
// unset or empty                                        → [runtime, "compose"]
inline std::vector<std::string> compose_prefix() {
    const char* e = std::getenv("KYTHIRA_COMPOSE_COMMAND");
    if (e != nullptr && *e != '\0') {
        return {std::string{e}};
    }
    return {container_runtime(), "compose"};
}

// ── Podman bridge MAC pinning ─────────────────────────────────────────────────
//
// netavark 1.4 (Ubuntu 24.04's, the CI version) creates a network's bridge
// without setting its MAC, so Linux gives the bridge the lowest MAC of its
// ports and moves it whenever a container's veth joins or leaves. Every
// container keeps the old MAC in its ARP entry for the gateway, which is
// where aardvark-dns listens, so its DNS queries go nowhere until that
// entry is probed again: seconds, up to ~45 s, of EAI_AGAIN for every name,
// while container-to-container traffic carries on. A container killed or
// started by a scenario, or a `compose run` client, is enough. Setting the
// MAC once, even to the one it has, marks it user-set and the kernel stops
// recalculating it. scripts/pin-bridge-mac.sh does the same for the shell
// harnesses. Docker sets its bridges' MACs itself.

// Whether argv starts containers through the container runtime or compose:
// compose up/run/start/restart/create, or runtime run/start/restart/create
// and network connect. Reads only the subcommand, so an `exec` whose own
// arguments say "start" does not count.
inline bool starts_containers(const std::vector<std::string>& argv, const std::string& runtime,
                              const std::vector<std::string>& compose) {
    auto is_start = [](const std::string& sub) {
        return sub == "up" || sub == "run" || sub == "start" || sub == "restart" || sub == "create";
    };
    if (argv.size() >= compose.size() && !compose.empty() &&
        std::equal(compose.begin(), compose.end(), argv.begin())) {
        // Skip compose's global options; these take a value.
        static const std::array<std::string_view, 7> with_value{"-f",
                                                                "--file",
                                                                "-p",
                                                                "--project-name",
                                                                "--profile",
                                                                "--env-file",
                                                                "--project-directory"};
        for (std::size_t i = compose.size(); i < argv.size(); ++i) {
            const std::string& a = argv[i];
            if (!a.empty() && a[0] == '-') {
                if (a.find('=') == std::string::npos &&
                    std::find(with_value.begin(), with_value.end(), a) != with_value.end()) {
                    ++i;
                }
                continue;
            }
            return is_start(a);
        }
        return false;
    }
    if (argv.size() >= 2 && argv[0] == runtime) {
        if (argv[1] == "network") {
            return argv.size() >= 3 && argv[2] == "connect";
        }
        return argv[1] == "run" || argv[1] == "start" || argv[1] == "restart" ||
               argv[1] == "create";
    }
    return false;
}

// Pins the MAC of every Podman network bridge that exists now. Bridges of
// networks with no running container do not exist yet and are skipped;
// they are pinned the next time something starts on them. Best effort:
// failures change nothing about the command that triggered it.
inline void pin_podman_bridge_macs(const CmdExecutor& exec) {
    const std::string& rt = container_runtime();
    auto list = exec({rt, "network", "ls", "--format", "{{.NetworkInterface}}"});
    if (list.code != 0) {
        return;
    }
    std::vector<std::string> cmd;
    static const bool rootless = [&] {
        auto info = exec({rt, "info", "--format", "{{.Host.Security.Rootless}}"});
        return info.code == 0 && info.out.find("true") != std::string::npos;
    }();
    if (rootless) {
        cmd = {rt, "unshare", "--rootless-netns"};
    }
    cmd.insert(cmd.end(), {"sh", "-c",
                           "for b do "
                           "mac=$(ip -o link show dev \"$b\" 2>/dev/null | "
                           "sed -n 's/.* link\\/ether \\([0-9a-f:]*\\) .*/\\1/p'); "
                           "[ -n \"$mac\" ] && ip link set dev \"$b\" address \"$mac\"; "
                           "done; true",
                           "sh"});
    std::size_t n = cmd.size();
    std::istringstream lines(list.out);
    for (std::string line; std::getline(lines, line);) {
        if (!line.empty() && line.find_first_of(" \t") == std::string::npos) {
            cmd.push_back(line);
        }
    }
    if (cmd.size() > n) {
        exec(cmd);
    }
}

// Runs argv via popen, returning stdout+stderr merged, and the exit code.
// Under Podman, after a command that starts containers succeeds, it also
// pins every network bridge's MAC (see above), so each harness's first
// `compose up` freezes its network for the rest of the scenario, including
// containers the scenario or the product under test start later.
inline CmdResult real_exec(const std::vector<std::string>& argv) {
    CmdResult result = popen_exec(argv);
    const std::string& rt = container_runtime();
    if (result.code == 0 && rt.size() >= 6 && rt.compare(rt.size() - 6, 6, "podman") == 0 &&
        starts_containers(argv, rt, compose_prefix())) {
        pin_podman_bridge_macs(popen_exec);
    }
    return result;
}

// Runs a command and throws std::runtime_error on non-zero exit.
inline std::string checked_exec(const CmdExecutor& exec, const std::vector<std::string>& argv) {
    auto [code, out] = exec(argv);
    if (code != 0) {
        std::string joined;
        for (const auto& a : argv) {
            joined += a;
            joined += ' ';
        }
        throw std::runtime_error("command failed (exit " + std::to_string(code) + "): " + joined +
                                 "\n" + out);
    }
    return out;
}

// Runs a command, ignoring errors (for cleanup calls that may legitimately fail).
inline void try_exec(const CmdExecutor& exec, const std::vector<std::string>& argv) {
    exec(argv);
}

// ── Command-vector builders (pure — testable without Docker) ──────────────────

inline std::vector<std::string> tc_netem_cmd(const std::string& container, const std::string& loss,
                                             const std::string& delay, const std::string& corrupt) {
    const auto& rt = container_runtime();
    return {rt,     "exec",  container, "tc", "qdisc", "replace", "dev",     "eth0",
            "root", "netem", "loss",    loss, "delay", delay,     "corrupt", corrupt};
}

// One `tc qdisc replace` each for the two shapes a chaos tool names on its
// own (cairn-chaos-testing Requirement 2.3): delay with optional jitter, and
// loss alone. Both replace whatever qdisc is there, so they do not stack with
// each other or with tc_netem_cmd; tc_clear_cmd undoes any of them.
inline std::vector<std::string> tc_delay_cmd(const std::string& container, int delay_ms,
                                             int jitter_ms = 0) {
    std::vector<std::string> cmd{container_runtime(),
                                 "exec",
                                 container,
                                 "tc",
                                 "qdisc",
                                 "replace",
                                 "dev",
                                 "eth0",
                                 "root",
                                 "netem",
                                 "delay",
                                 std::to_string(delay_ms) + "ms"};
    if (jitter_ms > 0) {
        cmd.push_back(std::to_string(jitter_ms) + "ms");
    }
    return cmd;
}

inline std::vector<std::string> tc_loss_cmd(const std::string& container, double loss_pct) {
    std::ostringstream pct;
    pct << loss_pct << '%';
    return {container_runtime(),
            "exec",
            container,
            "tc",
            "qdisc",
            "replace",
            "dev",
            "eth0",
            "root",
            "netem",
            "loss",
            pct.str()};
}

inline std::vector<std::string> tc_clear_cmd(const std::string& container) {
    return {container_runtime(), "exec", container, "tc", "qdisc", "del", "dev", "eth0", "root"};
}

inline std::vector<std::string> iptables_drop_src_cmd(const std::string& container,
                                                      const std::string& src_ip) {
    return {container_runtime(),
            "exec",
            container,
            "iptables",
            "-A",
            "CHAOS",
            "-s",
            src_ip,
            "-j",
            "DROP"};
}

inline std::vector<std::string> iptables_drop_dst_cmd(const std::string& container,
                                                      const std::string& dst_ip) {
    return {container_runtime(),
            "exec",
            container,
            "iptables",
            "-A",
            "OUTPUT",
            "-d",
            dst_ip,
            "-j",
            "DROP"};
}

inline std::vector<std::string> iptables_flush_chaos_cmd(const std::string& container) {
    return {container_runtime(), "exec", container, "iptables", "-F", "CHAOS"};
}

inline std::vector<std::string> iptables_flush_output_cmd(const std::string& container) {
    return {container_runtime(), "exec", container, "iptables", "-F", "OUTPUT"};
}

inline std::vector<std::string> docker_kill_cmd(const std::string& container) {
    return {container_runtime(), "kill", container};
}

inline std::vector<std::string> docker_stop_cmd(const std::string& container,
                                                int timeout_sec = 10) {
    return {container_runtime(), "stop", "-t", std::to_string(timeout_sec), container};
}

inline std::vector<std::string> docker_start_cmd(const std::string& container) {
    return {container_runtime(), "start", container};
}

// Detaches a container from a network: every peer on it loses the node at
// once, with no capability needed, so rootless Podman can do it too.
inline std::vector<std::string> network_disconnect_cmd(const std::string& network,
                                                       const std::string& container) {
    return {container_runtime(), "network", "disconnect", network, container};
}

// Re-attaches it. A compose service is reached by its service name, which is
// an alias of the original endpoint; pass it again or peers cannot resolve
// the node after it returns.
inline std::vector<std::string> network_connect_cmd(const std::string& network,
                                                    const std::string& container,
                                                    const std::string& alias) {
    return {container_runtime(), "network", "connect", "--alias", alias, network, container};
}

// Freezes every process in the container (cgroup freezer); unpause thaws it.
// Unlike kill or stop, the node keeps its sockets and in-memory state, so on
// thaw it acts on whatever it believed before: the case a paused GC or a
// stalled VM produces.
inline std::vector<std::string> pause_cmd(const std::string& container) {
    return {container_runtime(), "pause", container};
}

inline std::vector<std::string> unpause_cmd(const std::string& container) {
    return {container_runtime(), "unpause", container};
}

// Whether a failed `pause` failed because this host cannot freeze containers
// at all, rather than because of this container. Rootless Podman has the
// freezer only on cgroup v2, and refuses on cgroup v1 with an error that
// names cgroups. Matched loosely, on the words the runtimes use, because the
// exact text differs between versions; a miss reports an ordinary failure,
// which is the safe direction.
inline bool is_pause_unsupported(std::string_view output) {
    std::string lower(output);
    for (auto& c : lower) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    if (lower.find("cgroup") == std::string::npos) {
        return false;
    }
    for (std::string_view marker : {"v1", "freezer", "not available", "not supported"}) {
        if (lower.find(marker) != std::string::npos) {
            return true;
        }
    }
    return false;
}

inline std::vector<std::string> docker_logs_cmd(const std::string& container,
                                                int tail_lines = 200) {
    return {container_runtime(), "logs", "--tail", std::to_string(tail_lines), container};
}

// Every line the container has logged, stdout and stderr both.
inline std::vector<std::string> container_logs_all_cmd(const std::string& container) {
    return {container_runtime(), "logs", container};
}

inline std::vector<std::string> container_ip_cmd(const std::string& container) {
    return {container_runtime(), "inspect", "--format",
            "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", container};
}

inline std::vector<std::string> compose_up_cmd(const std::string& compose_file) {
    auto cmd = compose_prefix();
    cmd.insert(cmd.end(), {"-f", compose_file, "up", "-d"});
    return cmd;
}

// Starts one service, including one that sits behind a compose profile.
inline std::vector<std::string> compose_up_service_cmd(const std::string& compose_file,
                                                       const std::string& profile,
                                                       const std::string& service) {
    auto cmd = compose_prefix();
    cmd.insert(cmd.end(), {"-f", compose_file, "--profile", profile, "up", "-d", service});
    return cmd;
}

// Blocks until the container exits and prints its exit status.
inline std::vector<std::string> container_wait_cmd(const std::string& container) {
    return {container_runtime(), "wait", container};
}

// Removes a container whatever its state. A stopped container still holds
// its network endpoint, so one left behind makes `compose down` fail to
// remove the network.
inline std::vector<std::string> container_rm_cmd(const std::string& container) {
    return {container_runtime(), "rm", "-f", container};
}

inline std::vector<std::string> compose_down_cmd(const std::string& compose_file) {
    auto cmd = compose_prefix();
    cmd.insert(cmd.end(), {"-f", compose_file, "down", "--remove-orphans"});
    return cmd;
}

}  // namespace docker_chaos::os
