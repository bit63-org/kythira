// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Task 10b: the `ipmi` power driver (.kiro/specs/metal-host-lifecycle/
// Requirements 5.1, 5.3 and 5.7). Every call's ipmitool command line,
// with cipher suite 17 and never 0, and the password only in the child's
// environment; ipmitool's recorded answers read into power states and
// errors; addresses that would be options refused; and `run_command`
// against real children: output captured, the environment exactly what
// was given, the exit status, and a child past its deadline killed.

#define BOOST_TEST_MODULE metal_ipmi_test

#include <boost/test/unit_test.hpp>

#include <kythira/metal/ipmi_driver.hpp>

#include <sys/stat.h>

#include <chrono>
#include <deque>
#include <filesystem>
#include <fstream>
#include <random>
#include <string>
#include <vector>

namespace m = kythira::metal;
using namespace std::chrono_literals;

namespace {

/// Replays ipmitool's answers and keeps every command line and
/// environment it was run with.
struct recording {
    std::deque<m::tpm2::decoded<m::command_result>> answers;
    std::vector<std::vector<std::string>> argvs;
    std::vector<std::vector<std::string>> envs;

    auto runner() -> m::ipmi_runner {
        return [this](const std::vector<std::string>& argv,
                      const std::vector<std::string>& env) -> m::tpm2::decoded<m::command_result> {
            argvs.push_back(argv);
            envs.push_back(env);
            BOOST_TEST_REQUIRE(!answers.empty());
            auto a = std::move(answers.front());
            answers.pop_front();
            return a;
        };
    }
};

auto said(std::string out, int status = 0) -> m::tpm2::decoded<m::command_result> {
    return m::command_result{.status = status, .output = std::move(out)};
}

auto joined(const std::vector<std::string>& v) -> std::string {
    std::string out;
    for (const auto& s : v) {
        out += (out.empty() ? "" : " ") + s;
    }
    return out;
}

const m::bmc_login login{.username = "ADMIN", .password = "s3cret pass"};

}  // namespace

// Requirement 5.3: every command line asks for cipher suite 17 over
// lanplus, names the user, and reads the password from the environment.
BOOST_AUTO_TEST_CASE(every_call_runs_ipmitool_with_cipher_suite_17) {
    recording rec;
    rec.answers = {
        said("Chassis Power is off\n"),         said("Set Boot Device to pxe\n"),
        said("Chassis Power Control: Up/On\n"), said("Chassis Power Control: Down/Off\n"),
        said("Chassis Power Control: Cycle\n"), said("Set Boot Device to disk\n")};
    m::ipmi_driver d("10.1.0.7", login, {}, rec.runner());
    auto s = d.read_state();
    BOOST_TEST_REQUIRE(s.ok(), s.error());
    BOOST_TEST((s.value() == m::power_state::off));
    BOOST_TEST(!d.set_next_boot(m::boot_source::network_once).has_value());
    BOOST_TEST(!d.power_on().has_value());
    BOOST_TEST(!d.power_off().has_value());
    BOOST_TEST(!d.power_cycle().has_value());
    BOOST_TEST(!d.set_next_boot(m::boot_source::local).has_value());

    const std::string base =
        "/usr/bin/ipmitool -I lanplus -C 17 -H 10.1.0.7 -U ADMIN -E -N 2 -R 1 ";
    const std::vector<std::string> want{
        base + "chassis power status", base + "chassis bootdev pxe options=efiboot",
        base + "chassis power on",     base + "chassis power off",
        base + "chassis power cycle",  base + "chassis bootdev disk options=efiboot"};
    BOOST_TEST_REQUIRE(rec.argvs.size() == want.size());
    for (std::size_t i = 0; i < want.size(); ++i) {
        BOOST_TEST(joined(rec.argvs[i]) == want[i]);
        // The password never on the command line; only in the child's
        // environment, which holds nothing of the boot node's.
        for (const auto& a : rec.argvs[i]) {
            BOOST_TEST(a.find("s3cret") == std::string::npos);
        }
        BOOST_TEST(
            (rec.envs[i] == std::vector<std::string>{"IPMI_PASSWORD=s3cret pass", "LC_ALL=C"}));
    }
}

// A port, and IPv6 addresses with and without one.
BOOST_AUTO_TEST_CASE(addresses_split_into_host_and_port) {
    auto line = [](const std::string& address) {
        recording rec;
        rec.answers = {said("Chassis Power is on\n")};
        m::ipmi_driver d(address, login, {.ipmitool = "/opt/ipmitool"}, rec.runner());
        (void)d.read_state();
        return rec.argvs.empty() ? std::string() : joined(rec.argvs.front());
    };
    BOOST_TEST(
        line("bmc7.lan:6230").starts_with("/opt/ipmitool -I lanplus -C 17 -H bmc7.lan -p 6230 -U"));
    BOOST_TEST(
        line("[fd00::7]:623").starts_with("/opt/ipmitool -I lanplus -C 17 -H fd00::7 -p 623 -U"));
    BOOST_TEST(line("[fd00::7]").starts_with("/opt/ipmitool -I lanplus -C 17 -H fd00::7 -U"));
    BOOST_TEST(line("fd00::7").starts_with("/opt/ipmitool -I lanplus -C 17 -H fd00::7 -U"));

    // Nothing that ipmitool would read as an option, or a shell as more.
    for (const std::string bad : {"", "-C0", "10.1.0.7 -C 0", "a;b", "a$(x)", "a\nb"}) {
        recording rec;
        m::ipmi_driver d(bad, login, {}, rec.runner());
        const auto s = d.read_state();
        BOOST_TEST(!s.ok());
        BOOST_TEST(rec.argvs.empty());
    }
}

// Requirement 5.7: an ipmitool that fails, says nothing useful, or did
// not finish is the step's error; nothing is retried here.
BOOST_AUTO_TEST_CASE(ipmitool_failures_are_the_drivers_error) {
    recording rec;
    rec.answers = {
        said("Error: Unable to establish IPMI v2 / RMCP+ session\n", 1),
        said("Unable to get Chassis Power Status\n"),
        said("Chassis Power Control: Up/On\n", 1),
        m::tpm2::decoded<m::command_result>::fail("timed out after 20000 ms"),
    };
    m::ipmi_driver d("10.1.0.7", login, {}, rec.runner());
    auto s = d.read_state();
    BOOST_TEST_REQUIRE(!s.ok());
    BOOST_TEST(s.error() ==
               "ipmitool exited 1: Error: Unable to establish IPMI v2 / RMCP+ session");
    s = d.read_state();
    BOOST_TEST_REQUIRE(!s.ok());
    BOOST_TEST(s.error() ==
               "ipmitool: no power state in its answer: Unable to get Chassis Power Status");
    auto e = d.power_on();
    BOOST_TEST_REQUIRE(e.has_value());
    BOOST_TEST(*e == "ipmitool exited 1: Chassis Power Control: Up/On");
    e = d.power_off();
    BOOST_TEST_REQUIRE(e.has_value());
    BOOST_TEST(*e == "ipmitool: timed out after 20000 ms");
    BOOST_TEST(rec.answers.empty());
}

namespace {

struct temp_dir {
    std::filesystem::path path;
    temp_dir() {
        std::random_device rd;
        path = std::filesystem::temp_directory_path() / ("kythira-ipmi-" + std::to_string(rd()));
        std::filesystem::create_directories(path);
    }
    ~temp_dir() {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
    temp_dir(const temp_dir&) = delete;
    auto operator=(const temp_dir&) -> temp_dir& = delete;
    temp_dir(temp_dir&&) = delete;
    auto operator=(temp_dir&&) -> temp_dir& = delete;

    [[nodiscard]] auto script(const std::string& name, const std::string& body) const
        -> std::string {
        const auto p = path / name;
        std::ofstream(p) << "#!/bin/sh\n" << body;
        std::filesystem::permissions(p, std::filesystem::perms::owner_all);
        return p.string();
    }
};

}  // namespace

// The real child: no shell between, its output and status read back, its
// environment exactly the one given, and a child past its deadline killed.
BOOST_AUTO_TEST_CASE(run_command_runs_a_child_without_a_shell) {
    const temp_dir dir;
    const auto echo = dir.script("echo.sh",
                                 "echo \"args:$#:$1:$2\"\n"
                                 "echo \"pw:$IPMI_PASSWORD home:${HOME:-unset}\" >&2\n"
                                 "exit 3\n");
    auto r = m::run_command({echo, "a b", "$(x)"}, {"IPMI_PASSWORD=pw"}, 5s);
    BOOST_TEST_REQUIRE(r.ok(), r.error());
    BOOST_TEST(r->status == 3);
    BOOST_TEST(r->output == "args:2:a b:$(x)\npw:pw home:unset\n");

    const auto slow = dir.script("slow.sh", "echo started\nexec sleep 30\n");
    const auto t0 = std::chrono::steady_clock::now();
    r = m::run_command({slow}, {}, 300ms);
    BOOST_TEST(!r.ok());
    BOOST_TEST(r.error() == "timed out after 300 ms");
    BOOST_TEST((std::chrono::steady_clock::now() - t0 < 5s));

    const auto chatty = dir.script("chatty.sh", "yes | head -c 200000\n");
    r = m::run_command({chatty}, {}, 5s, 1000);
    BOOST_TEST_REQUIRE(r.ok(), r.error());
    BOOST_TEST(r->output.size() == 1000U);

    BOOST_TEST(!m::run_command({"ipmitool"}, {}, 1s).ok());  // not absolute
    r = m::run_command({(dir.path / "missing").string()}, {}, 1s);
    BOOST_TEST_REQUIRE(r.ok(), r.error());
    BOOST_TEST(r->status == 127);
}

// The driver over a stand-in ipmitool, end to end through run_command.
BOOST_AUTO_TEST_CASE(the_driver_over_a_stand_in_ipmitool) {
    const temp_dir dir;
    const auto tool =
        dir.script("ipmitool",
                   "[ \"$IPMI_PASSWORD\" = 's3cret pass' ] || { echo 'bad password'; exit 1; }\n"
                   "[ \"$3 $4\" = '-C 17' ] || { echo 'not cipher suite 17'; exit 1; }\n"
                   "shift 13\n"
                   "case \"$*\" in\n"
                   "  'chassis power status') echo 'Chassis Power is on' ;;\n"
                   "  'chassis power cycle') echo 'Chassis Power Control: Cycle' ;;\n"
                   "  *) echo \"unknown: $*\"; exit 1 ;;\n"
                   "esac\n");
    m::ipmi_driver d("10.1.0.7", login, {.ipmitool = tool, .timeout = 5s});
    auto s = d.read_state();
    BOOST_TEST_REQUIRE(s.ok(), s.error());
    BOOST_TEST((s.value() == m::power_state::on));
    BOOST_TEST(!d.power_cycle().has_value());
    const auto e = d.power_off();
    BOOST_TEST_REQUIRE(e.has_value());
    BOOST_TEST(*e == "ipmitool exited 1: unknown: chassis power off");
}

// az-cold-start task 3: IPMI's Set Power Restore Policy, read back from
// `chassis status`. IPMI has no power-on delay, so a host that should
// wait is the settings check's fault (Requirement 5.7).
BOOST_AUTO_TEST_CASE(the_power_restore_policy_through_chassis_policy) {
    const std::string status =
        "System Power         : on\n"
        "Power Overload       : false\n"
        "Power Restore Policy : always-on\n"
        "Last Power Event     : \n";
    recording rec;
    rec.answers = {said("Supported chassis power policy:  always-off always-on previous\n"),
                   said(status), said("\n"), said("Power Restore Policy : previous\r\n"),
                   said("Power Restore Policy : always-off\n")};
    m::ipmi_driver d("10.1.0.7", login, {}, rec.runner());
    const m::power_on_policy want{.restore = m::power_restore::always_on, .delay_s = 65};
    auto got = d.apply_power_policy(want);
    BOOST_TEST_REQUIRE(got.ok(), got.error());
    BOOST_TEST((got.value() ==
                m::power_policy_state{.restore = m::power_restore::always_on, .delay_s = {}}));
    const auto fault = m::power_policy_fault(want, got.value());
    BOOST_TEST_REQUIRE(fault.has_value());
    BOOST_TEST(fault->find("no delayed power-on") != std::string::npos, *fault);
    // Tier 0 slot 0 waits nothing: an IPMI host carries that out.
    BOOST_TEST(
        !m::power_policy_fault({.restore = m::power_restore::always_on, .delay_s = 0}, got.value())
             .has_value());

    // No policy line, then `previous` (with a CR) and `always-off`.
    BOOST_TEST(!d.read_power_policy().ok());
    auto p = d.read_power_policy();
    BOOST_TEST_REQUIRE(p.ok(), p.error());
    BOOST_TEST((p.value().restore == m::power_restore::last_state));
    p = d.read_power_policy();
    BOOST_TEST_REQUIRE(p.ok(), p.error());
    BOOST_TEST((p.value().restore == m::power_restore::always_off));

    const std::string base =
        "/usr/bin/ipmitool -I lanplus -C 17 -H 10.1.0.7 -U ADMIN -E -N 2 -R 1 ";
    BOOST_TEST_REQUIRE(rec.argvs.size() == 5U);
    BOOST_TEST(joined(rec.argvs[0]) == base + "chassis policy always-on");
    BOOST_TEST(joined(rec.argvs[1]) == base + "chassis status");

    // The other two settings, and a refusal.
    for (const auto& [restore, arg] : {std::pair{m::power_restore::always_off, "always-off"},
                                       std::pair{m::power_restore::last_state, "previous"}}) {
        recording r2;
        r2.answers = {said("\n", 1)};
        m::ipmi_driver d2("10.1.0.7", login, {}, r2.runner());
        auto e = d2.apply_power_policy({.restore = restore, .delay_s = 0});
        BOOST_TEST(!e.ok());
        BOOST_TEST(joined(r2.argvs.at(0)) == base + "chassis policy " + arg);
    }
}
