// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The metal module in containers (.kiro/specs/metal-host-lifecycle/
// task 4c, Requirement 16.3). services/metal/tests/docker/compose.yml
// starts three metal_node members of the host registry, addressed by
// service name only, each with simulated hosts. Under whichever runtime
// the harness selects (Docker or rootless Podman), the case drives every
// workflow through the admin API with kythira-metal, run in the members'
// containers against members that do not lead (so every call follows the
// leader redirect):
//
//   * three hosts registered and provisioned, with the leader killed
//     (SIGKILL) while they boot; the new leader brings all three into
//     service, and the killed member comes back from its volume;
//   * one host reprovisioned (back to service), one drained, one drained
//     and deprovisioned (retired), with a member killed again on the way.
//
// At the end every host's state is what its last goal asked for.
//
// A second case (task 20) moves a bare-metal khold host and a bare-metal
// S3 host each to a vm_host whose service VM owns their drives and back,
// with a member killed on each leg.
//
// A third case (task 5b-2c) runs compose-boot.yml beside it: a boot node
// apart from the data layer (KYTHIRA_METAL_ROLES=boot, no Raft group)
// drives its hosts' power steps over the mutual-TLS boot uplink, through a
// data member killed on the way, runs dnsmasq from the configuration it
// writes, and starts again from its sealed last copy with the whole data
// layer stopped.

#define BOOST_TEST_MODULE metal_lifecycle_scenario_test
#include <boost/test/results_collector.hpp>
#include <boost/test/unit_test.hpp>

#include "os_faults.hpp"

#include <boost/json.hpp>

#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <initializer_list>
#include <iostream>
#include <map>
#include <optional>
#include <string>
#include <thread>
#include <vector>

using namespace std::chrono_literals;
namespace os = docker_chaos::os;
namespace json = boost::json;

namespace {

/// compose.yml, or a file beside it (compose-boot.yml) while a case runs
/// one.
std::string g_compose_name;

std::string compose_file() {
    const char* env = std::getenv("KYTHIRA_METAL_COMPOSE_FILE");
    std::string base = ((env != nullptr) && (*env != 0))
                           ? std::string(env)
                           : std::string("services/metal/tests/docker/compose.yml");
    if (g_compose_name.empty()) {
        return base;
    }
    const auto slash = base.rfind('/');
    return (slash == std::string::npos ? std::string() : base.substr(0, slash + 1)) +
           g_compose_name;
}

std::vector<std::string> compose_cmd(std::initializer_list<std::string> args) {
    auto cmd = os::compose_prefix();
    cmd.insert(cmd.end(), {"-f", compose_file()});
    cmd.insert(cmd.end(), args);
    return cmd;
}

std::string service(int n) {
    return n == 11 ? std::string("boot-1") : "metal-" + std::to_string(n);
}

std::string run_checked(const std::vector<std::string>& cmd) {
    return os::checked_exec(os::real_exec, cmd);
}

/// The members not killed right now.
std::vector<int> g_up{1, 2, 3};

/// One kythira-metal call, in member `via`'s container, against member
/// `to`; the answer's JSON, or nothing (no answer, or an error).
std::optional<json::object> cli(int via, int to, const std::string& op, const json::object& body) {
    const auto r = os::real_exec(
        compose_cmd({"exec", "-T", service(via), "/usr/local/bin/kythira-metal", "--endpoint",
                     "http://" + service(to) + ":8470", op, json::serialize(body)}));
    if (r.code != 0) {
        BOOST_TEST_MESSAGE(op << " via " << service(via) << ": " << r.out);
        return std::nullopt;
    }
    // The answer is the last line that is a JSON object.
    const auto at = r.out.rfind("\n{");
    const auto text = at == std::string::npos ? r.out : r.out.substr(at + 1);
    boost::system::error_code ec;
    auto v = json::parse(text, ec);
    if (ec || !v.is_object()) {
        BOOST_TEST_MESSAGE(op << ": unreadable answer: " << r.out);
        return std::nullopt;
    }
    return v.as_object();
}

/// `cli` from each member that is up, against the next one up, until one
/// answers or two minutes pass.
json::object call(const std::string& op, const json::object& body) {
    const auto end = std::chrono::steady_clock::now() + 120s;
    for (std::size_t i = 0;; ++i) {
        const auto via = g_up[i % g_up.size()];
        const auto to = g_up[(i + 1) % g_up.size()];
        if (auto r = cli(via, to, op, body)) {
            return *r;
        }
        BOOST_TEST_REQUIRE((std::chrono::steady_clock::now() < end), op << " never answered");
        std::this_thread::sleep_for(2s);
    }
}

std::string state_of(std::uint64_t id) {
    const auto r = call("describe-hosts", {{"HostIds", json::array{id}}});
    const auto& hosts = r.at("Hosts").as_array();
    return hosts.empty() ? "" : std::string(hosts.front().at("State").as_string());
}

std::string goal_of(std::uint64_t id) {
    const auto r = call("describe-hosts", {{"HostIds", json::array{id}}});
    const auto& h = r.at("Hosts").as_array().front().as_object();
    return h.contains("Goal") ? std::string(h.at("Goal").as_string()) : "";
}

/// Waits for each of `ids` to reach `want` with no goal left.
void wait_for(const std::vector<std::uint64_t>& ids, const std::string& want,
              std::chrono::seconds deadline = 240s) {
    const auto end = std::chrono::steady_clock::now() + deadline;
    for (const auto id : ids) {
        std::string last;
        while (std::chrono::steady_clock::now() < end) {
            last = state_of(id);
            if (last == want && (goal_of(id).empty() || goal_of(id) == "none")) {
                break;
            }
            std::this_thread::sleep_for(2s);
        }
        BOOST_TEST_REQUIRE(last == want, "host " << id << " is " << last << ", not " << want);
        BOOST_TEST_MESSAGE("host " << id << " is " << want);
    }
}

/// SIGKILL a member and start it again after `down`; while it is down no
/// call goes through it.
void kill_and_restart(int n, std::chrono::seconds down = 5s) {
    BOOST_TEST_MESSAGE("killing " << service(n));
    std::erase(g_up, n);
    run_checked(compose_cmd({"kill", "-s", "SIGKILL", service(n)}));
    std::this_thread::sleep_for(down);
    run_checked(compose_cmd({"start", service(n)}));
    std::this_thread::sleep_for(3s);
    g_up.push_back(n);
}

void dump_logs() {
    const auto r = os::real_exec(compose_cmd({"logs", "--no-color", "--tail", "100"}));
    std::cerr << "---- compose logs ----\n" << r.out << "\n----------------------\n";
}

struct stack_fixture {
    stack_fixture() {
        os::try_exec(os::real_exec, compose_cmd({"down", "-v", "--remove-orphans"}));
        try {
            run_checked(compose_cmd({"up", "-d"}));
        } catch (...) {
            dump_logs();
            throw;
        }
    }
    ~stack_fixture() {
        const auto& results = boost::unit_test::results_collector.results(
            boost::unit_test::framework::current_test_case().p_id);
        if (!results.passed() || std::getenv("KYTHIRA_METAL_KEEP_LOGS") != nullptr) {
            dump_logs();
        }
        os::try_exec(os::real_exec, compose_cmd({"down", "-v", "--remove-orphans"}));
    }
    stack_fixture(const stack_fixture&) = delete;
    stack_fixture& operator=(const stack_fixture&) = delete;
    stack_fixture(stack_fixture&&) = delete;
    stack_fixture& operator=(stack_fixture&&) = delete;
};

std::uint64_t register_host(int machine) {
    const auto r = call("register-host",
                        {{"Class", "storage"},
                         {"Role", "khold"},
                         {"Identity",
                          {{"Macs", json::array{"02:00:00:00:0a:0" + std::to_string(machine)}},
                           {"Serial", "SIM-" + std::to_string(machine)}}},
                         {"Power", {{"Driver", "simulated"}}},
                         {"ImageId", 1},
                         {"BootNode", "bn-1"},
                         {"ClientToken", "scenario-register-" + std::to_string(machine)}});
    return r.at("HostId").to_number<std::uint64_t>();
}

}  // namespace

BOOST_AUTO_TEST_CASE(every_workflow_survives_member_kills) {
    stack_fixture stack;

    call("put-boot-node", {{"BootNodeId", "bn-1"},
                           {"CertificateFingerprint", std::string(64, 'a')},
                           {"Address", "metal-1"},
                           {"ClientToken", "scenario-boot-node"}});
    call("put-image", {{"Name", "khold-1"},
                       {"Role", "khold"},
                       {"S3Bucket", "images"},
                       {"S3Key", "khold/khold-1.efi"},
                       {"Digest", std::string(64, 'b')},
                       {"Pcr11", std::string(64, 'c')},
                       {"ClientToken", "scenario-image"}});
    std::vector<std::uint64_t> ids;
    for (int machine = 1; machine <= 3; ++machine) {
        ids.push_back(register_host(machine));
    }
    for (const auto id : ids) {
        call("provision-host", {{"HostId", id}});
    }

    // Kill a member while the hosts boot: either the leader (a new one
    // picks the workflows up) or a follower (the group keeps its quorum).
    kill_and_restart(1);
    wait_for(ids, "in_service");

    // Every other workflow, with another member killed on the way.
    call("reprovision-host", {{"HostId", ids[0]}});
    call("drain-host", {{"HostId", ids[1]}});
    call("drain-host", {{"HostId", ids[2]}});
    kill_and_restart(2);
    wait_for({ids[1], ids[2]}, "drained");
    call("deprovision-host", {{"HostId", ids[2]}});
    wait_for({ids[0]}, "in_service");
    wait_for({ids[2]}, "retired");
    BOOST_TEST(state_of(ids[1]) == "drained");
}

// Task 20, Requirements 17.9 and 12.4: through the admin API, with a
// member killed on each leg, a bare-metal khold host and a bare-metal S3
// host each become a vm_host whose service VM owns their drives, and go
// back; the owning services (simulated in the members) drain and take
// them on again each way.
BOOST_AUTO_TEST_CASE(storage_hosts_move_between_bare_metal_and_service_vms) {
    stack_fixture stack;

    call("put-boot-node", {{"BootNodeId", "bn-1"},
                           {"CertificateFingerprint", std::string(64, 'a')},
                           {"Address", "metal-1"},
                           {"ClientToken", "migration-boot-node"}});
    const auto image = [](const std::string& name, const std::string& role,
                          const std::string& kind) {
        return call("put-image", {{"Name", name},
                                  {"Role", role},
                                  {"Kind", kind},
                                  {"S3Bucket", "images"},
                                  {"S3Key", name + ".efi"},
                                  {"Digest", std::string(64, 'b')},
                                  {"Pcr11", std::string(64, 'c')},
                                  {"ClientToken", "migration-image-" + name}})
            .at("ImageId")
            .to_number<std::uint64_t>();
    };
    const std::map<std::string, std::uint64_t> images{
        {"khold", image("khold-1", "khold", "linux")},
        {"s3_storage", image("s3-1", "s3_storage", "linux")},
        {"vm_host", image("hull-1", "vm_host", "antikythera")}};

    std::map<std::string, std::uint64_t> hosts;
    int machine = 4;
    for (const std::string role : {"khold", "s3_storage"}) {
        const auto m = std::to_string(machine++);
        const auto r = call("register-host", {{"Class", "storage"},
                                              {"Role", role},
                                              {"Identity",
                                               {{"Macs", json::array{"02:00:00:00:0b:0" + m}},
                                                {"Serial", "SIM-" + m},
                                                {"EkHash", std::string(63, 'e') + m}}},
                                              {"Power", {{"Driver", "simulated"}}},
                                              {"ImageId", images.at(role)},
                                              {"BootNode", "bn-1"},
                                              {"ClientToken", "migration-register-" + m}});
        hosts[role] = r.at("HostId").to_number<std::uint64_t>();
        call("provision-host", {{"HostId", hosts[role]}});
    }
    wait_for({hosts["khold"], hosts["s3_storage"]}, "in_service");

    // Drain, change the placement and stage the layout, reprovision.
    const auto move = [&](std::uint64_t id, const std::string& role, const std::string& kind,
                          const json::array& vms, int kill) {
        call("drain-host", {{"HostId", id}});
        wait_for({id}, "drained");
        // The layout first when it is dropped (the vm_host role still holds
        // it), the placement first when it is added.
        const json::object layout{{"HostId", id}, {"Layout", {{"ServiceVms", vms}}}};
        const json::object placement{
            {"HostId", id}, {"Role", role}, {"Kind", kind}, {"ImageId", images.at(role)}};
        if (vms.empty()) {
            call("update-host-layout", layout);
            call("update-host", placement);
        } else {
            call("update-host", placement);
            call("update-host-layout", layout);
        }
        call("reprovision-host", {{"HostId", id}});
        kill_and_restart(kill);
        wait_for({id}, "in_service");
        const auto h = call("describe-hosts", {{"HostIds", json::array{id}}})
                           .at("Hosts")
                           .as_array()
                           .front()
                           .as_object();
        BOOST_TEST(h.at("Role").as_string() == role);
        BOOST_TEST((h.contains("Layout")
                        ? h.at("Layout").as_object().at("ServiceVms").as_array().size()
                        : 0U) == vms.size());
    };
    for (const std::string svc : {"khold", "s3_storage"}) {
        const json::array vms{json::object{{"Service", svc},
                                           {"Drives", json::array{"SIMDRIVE-A", "SIMDRIVE-B"}},
                                           {"Cpus", "8-11"},
                                           {"MemoryMiB", 8192},
                                           {"NetworkFunction", "vf 0000:41:00.0/1"}}};
        BOOST_TEST_MESSAGE(svc << ": bare metal to a service VM");
        move(hosts[svc], "vm_host", "antikythera", vms, 1);
        BOOST_TEST_MESSAGE(svc << ": and back");
        move(hosts[svc], svc, "linux", {}, 3);
    }
}

namespace {

/// A throwaway PKI for compose-boot.yml, made with the openssl command
/// line in a fresh directory: a CA; a certificate per service, named by
/// its service name; the last-copy key; a stand-in iPXE binary; and the
/// boot node's key fingerprint as PutBootNode takes it.
struct boot_pki {
    std::string dir;
    boot_pki() {
        char tmpl[] = "/tmp/kythira-metal-boot-pki-XXXXXX";
        const char* made = ::mkdtemp(tmpl);
        BOOST_TEST_REQUIRE(made != nullptr);
        dir = made;
        const std::string script =
            "set -e; cd '" + dir +
            "'; "
            "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes "
            "-keyout ca.key -out ca.pem -days 2 -subj /CN=metal-scenario-ca 2>/dev/null; "
            "for n in metal-1 metal-2 metal-3 boot-1; do "
            "openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout $n.key "
            "-out $n.csr -subj /CN=$n 2>/dev/null; "
            "printf 'subjectAltName=DNS:%s\\nextendedKeyUsage=serverAuth,clientAuth\\n' $n "
            "> $n.ext; "
            "openssl x509 -req -in $n.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out $n.pem "
            "-days 2 -extfile $n.ext 2>/dev/null; done; "
            "openssl rand -hex 32 > cache.key; printf ipxe > snponly.efi; "
            "openssl x509 -pubkey -noout -in boot-1.pem | openssl pkey -pubin -outform DER | "
            "sha256sum | cut -d' ' -f1 > boot-1.fp; "
            "chmod 755 .; chmod 644 *";
        run_checked({"sh", "-c", script});
        ::setenv("KYTHIRA_METAL_BOOT_PKI", dir.c_str(), 1);
    }
    ~boot_pki() {
        os::try_exec(os::real_exec, {"rm", "-rf", dir});
        ::unsetenv("KYTHIRA_METAL_BOOT_PKI");
    }
    boot_pki(const boot_pki&) = delete;
    boot_pki& operator=(const boot_pki&) = delete;
    boot_pki(boot_pki&&) = delete;
    boot_pki& operator=(boot_pki&&) = delete;

    [[nodiscard]] std::string fingerprint() const {
        auto fp = run_checked({"cat", dir + "/boot-1.fp"});
        while (!fp.empty() && (fp.back() == '\n' || fp.back() == '\r')) {
            fp.pop_back();
        }
        return fp;
    }
};

/// Runs compose-boot.yml for one case, then compose.yml again.
struct boot_compose {
    boot_compose() { g_compose_name = "compose-boot.yml"; }
    ~boot_compose() { g_compose_name.clear(); }
    boot_compose(const boot_compose&) = delete;
    boot_compose& operator=(const boot_compose&) = delete;
    boot_compose(boot_compose&&) = delete;
    boot_compose& operator=(boot_compose&&) = delete;
};

/// A file in the boot node's container, or "" when it cannot be read.
std::string boot_file(const std::string& path) {
    const auto r = os::real_exec(compose_cmd({"exec", "-T", service(11), "cat", path}));
    return r.code == 0 ? r.out : std::string();
}

/// Whether a process named `name` runs in the boot node's container.
bool boot_runs(const std::string& name) {
    const auto r = os::real_exec(
        compose_cmd({"exec", "-T", service(11), "sh", "-c", "cat /proc/[0-9]*/comm"}));
    return r.code == 0 && ("\n" + r.out).find("\n" + name + "\n") != std::string::npos;
}

}  // namespace

// Task 5b-2c, Requirements 4.4, 4.5, 14.5 and 15.2.
BOOST_AUTO_TEST_CASE(a_boot_node_apart_drives_hosts_over_the_uplink) {
    boot_pki pki;
    boot_compose boot_file_in_use;
    stack_fixture stack;

    call("put-boot-node", {{"BootNodeId", "bn-1"},
                           {"CertificateFingerprint", pki.fingerprint()},
                           {"Address", "boot-1:8471"},
                           {"ClientToken", "apart-boot-node"}});
    call("put-image", {{"Name", "khold-1"},
                       {"Role", "khold"},
                       {"S3Bucket", "images"},
                       {"S3Key", "khold/khold-1.efi"},
                       {"Digest", std::string(64, 'b')},
                       {"Pcr11", std::string(64, 'c')},
                       {"ClientToken", "apart-image"}});
    std::vector<std::uint64_t> ids;
    for (int machine = 7; machine <= 8; ++machine) {
        ids.push_back(register_host(machine));
    }
    for (const auto id : ids) {
        call("provision-host", {{"HostId", id}});
    }
    // A data member goes while the hosts boot: the boot node's uplink
    // calls move to another member, following the leader's redirect.
    kill_and_restart(1);
    wait_for(ids, "in_service");

    // dnsmasq runs from the configuration the boot node wrote, with both
    // hosts' MACs tagged as its own.
    std::string conf;
    const auto end = std::chrono::steady_clock::now() + 60s;
    while (std::chrono::steady_clock::now() < end) {
        conf = boot_file("/var/lib/metal/dnsmasq.conf");
        if (conf.find("02:00:00:00:0a:08,set:mine") != std::string::npos && boot_runs("dnsmasq")) {
            break;
        }
        std::this_thread::sleep_for(2s);
    }
    BOOST_TEST(conf.find("dhcp-host=02:00:00:00:0a:07,set:mine") != std::string::npos, conf);
    BOOST_TEST(conf.find("dhcp-host=02:00:00:00:0a:08,set:mine") != std::string::npos, conf);
    BOOST_TEST(conf.find("dhcp-range=192.0.2.0,proxy") != std::string::npos, conf);
    BOOST_TEST(boot_runs("dnsmasq"));
    // Still running a little later: started once, not restarted in a loop.
    std::this_thread::sleep_for(5s);
    BOOST_TEST(boot_runs("dnsmasq"));
    const auto logs = os::real_exec(compose_cmd({"logs", "--no-color", service(11)}));
    BOOST_TEST(logs.out.find("metal: boot: dnsmasq exited") == std::string::npos, logs.out);
    BOOST_TEST(boot_file("/var/lib/metal/tftp/snponly.efi") == "ipxe");

    // The whole data layer stops; the boot node, killed and started again,
    // serves its sealed last copy and runs dnsmasq from it.
    for (const int n : {1, 2, 3}) {
        run_checked(compose_cmd({"stop", "-t", "2", service(n)}));
    }
    run_checked(compose_cmd({"kill", "-s", "SIGKILL", service(11)}));
    run_checked(compose_cmd({"start", service(11)}));
    bool restored = false;
    const auto end2 = std::chrono::steady_clock::now() + 60s;
    while (std::chrono::steady_clock::now() < end2 && !restored) {
        const auto logs = os::real_exec(compose_cmd({"logs", "--no-color", service(11)}));
        restored =
            logs.out.find("serving the last copy") != std::string::npos && boot_runs("dnsmasq");
        if (!restored) {
            std::this_thread::sleep_for(2s);
        }
    }
    BOOST_TEST(restored, "the boot node did not serve its last copy with the data layer down");
}
