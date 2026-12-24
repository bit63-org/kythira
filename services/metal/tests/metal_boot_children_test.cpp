// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Task 5b-2b: the boot node's children. A supervised child is started
// without a shell, restarted with a growing delay when it exits, and
// stopped with SIGTERM; dnsmasq gets the configuration the boot snapshot
// implies and is restarted only when that configuration changes.

#define BOOST_TEST_MODULE metal_boot_children_test
#include <boost/test/unit_test.hpp>

#include <kythira/metal/dnsmasq_child.hpp>
#include <kythira/metal/supervised_child.hpp>

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <random>
#include <sstream>
#include <string>
#include <thread>

namespace m = kythira::metal;
using namespace std::chrono_literals;

namespace {

struct temp_dir {
    std::filesystem::path path;
    temp_dir() {
        std::random_device rd;
        path = std::filesystem::temp_directory_path() /
               ("kythira-metal-children-" + std::to_string(rd()) + std::to_string(rd()));
        std::filesystem::create_directories(path);
    }
    ~temp_dir() {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
    temp_dir(const temp_dir&) = delete;
    temp_dir& operator=(const temp_dir&) = delete;
    temp_dir(temp_dir&&) = delete;
    temp_dir& operator=(temp_dir&&) = delete;
};

auto now_ms() -> std::int64_t {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

auto read_file(const std::filesystem::path& p) -> std::string {
    std::ifstream in(p, std::ios::binary);
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

auto lines_in(const std::filesystem::path& p) -> std::size_t {
    const auto text = read_file(p);
    return static_cast<std::size_t>(std::count(text.begin(), text.end(), '\n'));
}

template<typename F> auto eventually(F&& f, std::chrono::milliseconds limit = 5000ms) -> bool {
    const auto end = std::chrono::steady_clock::now() + limit;
    while (std::chrono::steady_clock::now() < end) {
        if (f()) {
            return true;
        }
        std::this_thread::sleep_for(10ms);
    }
    return f();
}

const m::supervised_child::timing fast{
    .backoff = 50ms, .max_backoff = 400ms, .steady = 60'000ms, .grace = 2000ms};

}  // namespace

BOOST_AUTO_TEST_CASE(a_child_runs_until_stopped) {
    m::supervised_child c("sleeper", {"/bin/sh", "-c", "exec sleep 30"}, fast);
    BOOST_TEST(!c.running());
    BOOST_TEST_REQUIRE(!c.supervise(now_ms()).has_value());
    BOOST_TEST(c.running());
    const auto pid = c.pid();
    BOOST_TEST(::kill(pid, 0) == 0);
    BOOST_TEST(c.poll(now_ms()));
    c.stop();
    BOOST_TEST(!c.running());
    BOOST_TEST(c.last_exit() == "killed by signal 15");
    BOOST_TEST(::kill(pid, 0) == -1);  // reaped: no zombie left
    // Stopped: a poll starts nothing.
    BOOST_TEST(!c.poll(now_ms()));
    BOOST_TEST(c.starts() == 1U);
}

BOOST_AUTO_TEST_CASE(a_child_that_ignores_sigterm_is_killed) {
    auto t = fast;
    t.grace = 200ms;
    m::supervised_child c("stubborn", {"/bin/sh", "-c", "trap '' TERM; while :; do sleep 1; done"},
                          t);
    BOOST_TEST_REQUIRE(!c.supervise(now_ms()).has_value());
    std::this_thread::sleep_for(100ms);  // let the shell set its trap
    c.stop();
    BOOST_TEST(!c.running());
    BOOST_TEST(c.last_exit() == "killed by signal 9");
}

BOOST_AUTO_TEST_CASE(a_child_that_exits_is_restarted_with_a_growing_delay) {
    temp_dir dir;
    const auto runs = dir.path / "runs";
    m::supervised_child c("quitter", {"/bin/sh", "-c", "echo run >> " + runs.string() + "; exit 3"},
                          fast);
    BOOST_TEST_REQUIRE(!c.supervise(now_ms()).has_value());
    // 50 + 100 + 200 ms of delay before the fourth start.
    BOOST_TEST_REQUIRE(eventually([&] {
        (void)c.poll(now_ms());
        return c.starts() >= 4;
    }));
    BOOST_TEST(c.last_exit() == "exited 3");
    BOOST_TEST_REQUIRE(eventually([&] { return lines_in(runs) >= 4; }));
    // The delay stops at max_backoff: in one second at most a few more.
    const auto before = c.starts();
    const auto end = std::chrono::steady_clock::now() + 1000ms;
    while (std::chrono::steady_clock::now() < end) {
        (void)c.poll(now_ms());
        std::this_thread::sleep_for(5ms);
    }
    BOOST_TEST(c.starts() - before <= 4U);
    BOOST_TEST(c.starts() - before >= 1U);
    c.stop();
}

BOOST_AUTO_TEST_CASE(a_restart_replaces_the_child_and_a_missing_program_is_reported) {
    m::supervised_child c("sleeper", {"/bin/sh", "-c", "exec sleep 30"}, fast);
    BOOST_TEST_REQUIRE(!c.supervise(now_ms()).has_value());
    const auto first = c.pid();
    BOOST_TEST_REQUIRE(!c.restart(now_ms()).has_value());
    BOOST_TEST(c.running());
    BOOST_TEST(c.pid() != first);
    BOOST_TEST(c.starts() == 2U);
    c.stop();

    // exec fails in the child: it exits 127, and the supervisor says so.
    m::supervised_child missing("missing", {"/nonexistent/program"}, fast);
    BOOST_TEST_REQUIRE(!missing.supervise(now_ms()).has_value());
    BOOST_TEST_REQUIRE(eventually([&] {
        (void)missing.poll(now_ms());
        return missing.last_exit() == "exited 127";
    }));
    missing.stop();

    m::supervised_child empty("empty", {}, fast);
    BOOST_TEST(empty.supervise(now_ms()).has_value());
}

namespace {

auto snapshot_with(std::vector<std::string> macs, std::uint64_t applied) -> m::boot_snapshot {
    m::boot_snapshot s;
    s.boot_node.id = "bn-1";
    s.boot_node.address = "10.0.0.2";
    s.applied = applied;
    std::uint64_t id = 1;
    for (auto& mac : macs) {
        m::boot_host h;
        h.host_id = id++;
        h.macs = {std::move(mac)};
        s.hosts.push_back(std::move(h));
    }
    return s;
}

}  // namespace

BOOST_AUTO_TEST_CASE(dnsmasq_restarts_only_when_its_configuration_changes) {
    temp_dir dir;
    // A stand-in dnsmasq: records its command line, then waits.
    const auto fake = dir.path / "dnsmasq";
    const auto argv_log = dir.path / "argv";
    {
        std::ofstream out(fake);
        out << "#!/bin/sh\necho \"$@\" >> " << argv_log.string() << "\nexec sleep 30\n";
    }
    std::filesystem::permissions(fake, std::filesystem::perms::owner_all);
    const auto ipxe = dir.path / "built-snponly.efi";
    {
        std::ofstream out(ipxe, std::ios::binary);
        out << "ipxe";
    }
    m::dnsmasq_child::settings s;
    s.binary = fake;
    s.lan.interface = "eth1";
    s.lan.proxy_subnet = "10.0.0.0";
    s.lan.tftp_root = (dir.path / "tftp").string();
    s.conf_file = dir.path / "dnsmasq.conf";
    s.ipxe_binary = ipxe;
    BOOST_TEST_REQUIRE(!m::dnsmasq_child::fault(s).has_value());
    m::dnsmasq_child d(s, m::boot_config{}, fast);

    // No snapshot yet: nothing written, nothing started.
    d.pass(nullptr, now_ms());
    BOOST_TEST(d.writes() == 0U);
    BOOST_TEST(!d.child().running());

    const auto one = snapshot_with({"02:00:00:00:00:01"}, 10);
    d.pass(&one, now_ms());
    BOOST_TEST(d.last_error().empty(), d.last_error());
    BOOST_TEST(d.writes() == 1U);
    BOOST_TEST(d.child().running());
    BOOST_TEST(d.child().starts() == 1U);
    const auto conf = read_file(s.conf_file);
    BOOST_TEST(conf == m::dnsmasq_config(one, m::boot_config{}, s.lan));
    BOOST_TEST(conf.find("dhcp-host=02:00:00:00:00:01,set:mine\n") != std::string::npos);
    BOOST_TEST(read_file(dir.path / "tftp" / "snponly.efi") == "ipxe");
    BOOST_TEST_REQUIRE(eventually([&] { return lines_in(argv_log) == 1; }));
    BOOST_TEST(read_file(argv_log) ==
               "--keep-in-foreground --log-facility=- --pid-file --conf-file=" +
                   s.conf_file.string() + "\n");

    // A later registry entry that changes nothing dnsmasq reads.
    const auto later = snapshot_with({"02:00:00:00:00:01"}, 11);
    d.pass(&later, now_ms());
    BOOST_TEST(d.writes() == 1U);
    BOOST_TEST(d.child().starts() == 1U);

    // A new host: rewritten and restarted.
    const auto two = snapshot_with({"02:00:00:00:00:01", "02:00:00:00:00:02"}, 12);
    d.pass(&two, now_ms());
    BOOST_TEST(d.writes() == 2U);
    BOOST_TEST(d.child().starts() == 2U);
    BOOST_TEST(read_file(s.conf_file).find("dhcp-host=02:00:00:00:00:02,set:mine\n") !=
               std::string::npos);

    // dnsmasq dies: the next passes start it again.
    ::kill(d.child().pid(), SIGKILL);
    BOOST_TEST_REQUIRE(eventually([&] {
        d.pass(&two, now_ms());
        return d.child().starts() == 3U && d.child().running();
    }));
    BOOST_TEST(d.writes() == 2U);
    d.stop();
    BOOST_TEST(!d.child().running());
}

BOOST_AUTO_TEST_CASE(dnsmasq_settings_are_checked) {
    m::dnsmasq_child::settings s;
    s.lan.proxy_subnet = "10.0.0.0";
    s.lan.tftp_root = "/var/lib/kythira/tftp";
    s.conf_file = "/var/lib/kythira/dnsmasq.conf";
    s.ipxe_binary = "/opt/ipxe/snponly.efi";
    BOOST_TEST(!m::dnsmasq_child::fault(s).has_value());
    auto bad = s;
    bad.binary = "dnsmasq";
    BOOST_TEST(m::dnsmasq_child::fault(bad).value() ==
               "the dnsmasq binary must be an absolute path");
    bad = s;
    bad.ipxe_binary.clear();
    BOOST_TEST(m::dnsmasq_child::fault(bad).has_value());
    bad = s;
    bad.lan.proxy_subnet = "10.0.0";
    BOOST_TEST(m::dnsmasq_child::fault(bad).value() == "the proxy subnet is not an IPv4 address");
    bad = s;
    bad.lan.tftp_root = "/srv/tftp root";
    BOOST_TEST(m::dnsmasq_child::fault(bad).has_value());
}
