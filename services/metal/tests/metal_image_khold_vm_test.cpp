// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// khold-block-service task 32 (Requirement 22.1, metal-host-lifecycle
// Requirement 17): the khold service VM image's settings and the
// ak-khold command its init runs (image_khold_vm.hpp).
//
// - service.env's khold VM settings parse as ak-khold checks its flags:
//   every required one missing, out of range or malformed is refused by
//   name, and an unknown KYTHIRA_KHOLD_VM_ name is a typo, refused.
// - The storage address is the named interface's, else the first IPv4,
//   else a routable IPv6; loopback and link-local never.
// - The command is ak-khold's, every flag it requires present, drives
//   numbered from 0 in mount order, the node after `--`, and the node's
//   TLS files the ones ak-khold keeps.

#define BOOST_TEST_MODULE metal_image_khold_vm_test
#include <boost/test/unit_test.hpp>

#include <kythira/metal/image_khold_vm.hpp>

#include <algorithm>
#include <string>
#include <vector>

namespace kv = kythira::metal::khold_vm;

namespace {

const std::string key1 = "1:" + std::string(64, 'a');
const std::string key2 = "7:" + std::string(32, '0') + std::string(32, 'F');

auto base() -> kv::env_list {
    return {{"KYTHIRA_KHOLD_CONTROLLER_KEYS", key1 + "," + key2},
            {"KYTHIRA_KHOLD_VM_ADDR", "20"},
            {"KYTHIRA_KHOLD_VM_HELM_ADDR", "8"},
            {"KYTHIRA_KHOLD_VM_EID", "30"},
            {"KYTHIRA_KHOLD_VM_HELM_EID", "10"},
            {"KYTHIRA_LOG_LEVEL", "info"}};
}

auto with(kv::env_list env, const std::string& k, const std::string& v) -> kv::env_list {
    std::erase_if(env, [&](const auto& kvp) { return kvp.first == k; });
    if (!v.empty() || k == "KYTHIRA_KHOLD_CONTROLLER_KEYS") {
        env.emplace_back(k, v);
    }
    return env;
}

auto without(kv::env_list env, const std::string& k) -> kv::env_list {
    std::erase_if(env, [&](const auto& kvp) { return kvp.first == k; });
    return env;
}

auto refused(const kv::env_list& env, std::string_view why) -> void {
    const auto s = kv::parse_settings(env);
    BOOST_TEST(!s.ok());
    if (!s.ok()) {
        BOOST_TEST(s.error().find(why) != std::string::npos, s.error());
    }
}

auto flag(const std::vector<std::string>& argv, std::string_view name) -> std::vector<std::string> {
    std::vector<std::string> out;
    for (std::size_t i = 0; i + 1 < argv.size() && argv[i] != "--"; ++i) {
        if (argv[i] == name) {
            out.push_back(argv[i + 1]);
        }
    }
    return out;
}

}  // namespace

BOOST_AUTO_TEST_CASE(settings_parse_as_ak_khold_checks_its_flags) {
    auto s = kv::parse_settings(base());
    BOOST_TEST_REQUIRE(s.ok(), (s.ok() ? "" : s.error()));
    BOOST_TEST(s->controller_keys == (std::vector<std::string>{key1, key2}));
    BOOST_TEST(s->addr == 20);
    BOOST_TEST(s->helm_addr == 8);
    BOOST_TEST(s->eid == 30);
    BOOST_TEST(s->helm_eid == 10);
    BOOST_TEST(!s->cell_id.has_value());
    BOOST_TEST(s->link_if.empty());
    BOOST_TEST(!s->link_mbps.has_value());
    BOOST_TEST(s->sideband == "vsock:2050");

    s = kv::parse_settings(with(
        with(with(base(), "KYTHIRA_KHOLD_VM_CELL_ID", "0"), "KYTHIRA_KHOLD_VM_LINK_IF", "eth0"),
        "KYTHIRA_KHOLD_VM_SIDEBAND", "/run/khold.sock"));
    BOOST_TEST_REQUIRE(s.ok(), (s.ok() ? "" : s.error()));
    BOOST_TEST((s->cell_id == std::optional<std::uint32_t>{0}));
    BOOST_TEST(s->link_if == "eth0");
    BOOST_TEST(s->sideband == "/run/khold.sock");
    s = kv::parse_settings(with(base(), "KYTHIRA_KHOLD_VM_LINK_MBPS", "25000"));
    BOOST_TEST_REQUIRE(s.ok());
    BOOST_TEST((s->link_mbps == std::optional<std::uint32_t>{25000}));
    s = kv::parse_settings(with(base(), "KYTHIRA_KHOLD_VM_SIDEBAND", "vsock:3000"));
    BOOST_TEST_REQUIRE(s.ok());
    BOOST_TEST(s->sideband == "vsock:3000");
}

BOOST_AUTO_TEST_CASE(bad_settings_are_refused_by_name) {
    refused(without(base(), "KYTHIRA_KHOLD_CONTROLLER_KEYS"), "KYTHIRA_KHOLD_CONTROLLER_KEYS");
    refused(with(base(), "KYTHIRA_KHOLD_CONTROLLER_KEYS", ""), "is required");
    refused(with(base(), "KYTHIRA_KHOLD_CONTROLLER_KEYS", "1:abc"), "'1:abc'");
    refused(with(base(), "KYTHIRA_KHOLD_CONTROLLER_KEYS", key1 + ","), "is not ID:HEX");
    refused(with(base(), "KYTHIRA_KHOLD_CONTROLLER_KEYS", "70000:" + std::string(64, 'a')),
            "is not ID:HEX");
    refused(with(base(), "KYTHIRA_KHOLD_CONTROLLER_KEYS", "1:" + std::string(64, 'g')),
            "is not ID:HEX");
    for (const auto* name : {"KYTHIRA_KHOLD_VM_ADDR", "KYTHIRA_KHOLD_VM_HELM_ADDR",
                             "KYTHIRA_KHOLD_VM_EID", "KYTHIRA_KHOLD_VM_HELM_EID"}) {
        refused(without(base(), name), std::string(name) + " is required");
        refused(with(base(), name, "x"), name);
        refused(with(base(), name, "-1"), name);
    }
    refused(with(base(), "KYTHIRA_KHOLD_VM_ADDR", "128"), "0 to 127");
    kv::env_list ok = with(base(), "KYTHIRA_KHOLD_VM_ADDR", "127");
    BOOST_TEST(kv::parse_settings(ok).ok());
    refused(with(base(), "KYTHIRA_KHOLD_VM_EID", "255"), "0 to 254");
    refused(with(base(), "KYTHIRA_KHOLD_VM_CELL_ID", "4294967296"), "32-bit");
    refused(with(base(), "KYTHIRA_KHOLD_VM_LINK_MBPS", "0"), "_LINK_MBPS");
    refused(
        with(with(base(), "KYTHIRA_KHOLD_VM_LINK_MBPS", "100"), "KYTHIRA_KHOLD_VM_LINK_IF", "eth0"),
        "exclusive");
    refused(with(base(), "KYTHIRA_KHOLD_VM_LINK_IF", "../eth0"), "interface name");
    refused(with(base(), "KYTHIRA_KHOLD_VM_SIDEBAND", "vsock:0"), "vsock:PORT");
    refused(with(base(), "KYTHIRA_KHOLD_VM_SIDEBAND", "vsock:"), "vsock:PORT");
    refused(with(base(), "KYTHIRA_KHOLD_VM_SIDEBAND", "khold.sock"), "absolute path");
    refused(with(base(), "KYTHIRA_KHOLD_VM_EIDS", "1"), "KYTHIRA_KHOLD_VM_EIDS is not");
}

BOOST_AUTO_TEST_CASE(the_storage_address_is_a_routable_one) {
    const std::vector<kv::interface_address> addrs = {
        {.name = "lo", .address = "127.0.0.1", .ipv6 = false, .loopback = true},
        {.name = "lo", .address = "::1", .ipv6 = true, .loopback = true},
        {.name = "eth0", .address = "fe80::1", .ipv6 = true, .loopback = false},
        {.name = "eth0", .address = "fd00::7", .ipv6 = true, .loopback = false},
        {.name = "eth1", .address = "10.0.2.15", .ipv6 = false, .loopback = false},
    };
    auto a = kv::storage_address(addrs, "");
    BOOST_TEST_REQUIRE(a.ok());
    BOOST_TEST(*a == "10.0.2.15");
    a = kv::storage_address(addrs, "eth0");
    BOOST_TEST_REQUIRE(a.ok());
    BOOST_TEST(*a == "fd00::7");
    BOOST_TEST(!kv::storage_address(addrs, "eth2").ok());
    BOOST_TEST(!kv::storage_address({addrs[0], addrs[1], addrs[2]}, "").ok());
    BOOST_TEST(!kv::storage_address({}, "").ok());
}

BOOST_AUTO_TEST_CASE(the_command_is_ak_khold_with_the_node_under_it) {
    auto s = kv::parse_settings(with(base(), "KYTHIRA_KHOLD_VM_CELL_ID", "3"));
    BOOST_TEST_REQUIRE(s.ok());
    const auto l =
        kv::command(*s, {.host_id = 42,
                         .address = "10.0.2.15",
                         .state_dir = "/var/lib/kythira",
                         .mounts = {"/var/lib/kythira/drive0", "/var/lib/kythira/drive1"},
                         .node = "/usr/libexec/kythira/service"});
    BOOST_TEST(l.argv.front() == "/usr/libexec/kythira/ak-khold");
    const auto dash = std::find(l.argv.begin(), l.argv.end(), "--");
    BOOST_TEST_REQUIRE((dash != l.argv.end()));
    BOOST_TEST((std::vector<std::string>(dash + 1, l.argv.end()) ==
                std::vector<std::string>{"/usr/libexec/kythira/service"}));
    BOOST_TEST((flag(l.argv, "--server-id") == std::vector<std::string>{"42"}));
    BOOST_TEST((flag(l.argv, "--address") == std::vector<std::string>{"10.0.2.15"}));
    BOOST_TEST((flag(l.argv, "--run-dir") == std::vector<std::string>{"/var/lib/kythira/khold"}));
    BOOST_TEST((flag(l.argv, "--ca") == std::vector<std::string>{"/etc/kythira/storage-ca.pem"}));
    BOOST_TEST(
        (flag(l.argv, "--cert") == std::vector<std::string>{"/var/lib/kythira/khold/node.pem"}));
    BOOST_TEST(
        (flag(l.argv, "--key") == std::vector<std::string>{"/var/lib/kythira/khold/node.key"}));
    BOOST_TEST((flag(l.argv, "--sideband") == std::vector<std::string>{"vsock:2050"}));
    BOOST_TEST((flag(l.argv, "--addr") == std::vector<std::string>{"20"}));
    BOOST_TEST((flag(l.argv, "--helm-addr") == std::vector<std::string>{"8"}));
    BOOST_TEST((flag(l.argv, "--eid") == std::vector<std::string>{"30"}));
    BOOST_TEST((flag(l.argv, "--helm-eid") == std::vector<std::string>{"10"}));
    BOOST_TEST((flag(l.argv, "--controller-key") == std::vector<std::string>{key1, key2}));
    BOOST_TEST((flag(l.argv, "--cell-id") == std::vector<std::string>{"3"}));
    BOOST_TEST((flag(l.argv, "--drive") == std::vector<std::string>{"0:/var/lib/kythira/drive0",
                                                                    "1:/var/lib/kythira/drive1"}));
    BOOST_TEST(flag(l.argv, "--link-if").empty());
    BOOST_TEST(flag(l.argv, "--link-mbps").empty());
    BOOST_TEST((std::find(l.argv.begin(), dash, "--heartbeat") != dash));

    const auto env = [&](std::string_view k) {
        for (const auto& [name, v] : l.env) {
            if (name == k) {
                return v;
            }
        }
        return std::string("(unset)");
    };
    BOOST_TEST(env("KYTHIRA_NODE_TLS_CERT") == "/var/lib/kythira/khold/node.pem");
    BOOST_TEST(env("KYTHIRA_NODE_TLS_KEY") == "/var/lib/kythira/khold/node.key");
    BOOST_TEST(env("KYTHIRA_NODE_TLS_CA") == "/etc/kythira/storage-ca.pem");
    BOOST_TEST(env("KYTHIRA_KHOLD_LAYOUT_DIR") == "/var/lib/kythira/khold/layouts");
    BOOST_TEST(env("KYTHIRA_KHOLD_REPORT_DIR") == "/var/lib/kythira/khold/reports");

    auto mbps = kv::parse_settings(with(base(), "KYTHIRA_KHOLD_VM_LINK_MBPS", "25000"));
    BOOST_TEST_REQUIRE(mbps.ok());
    const auto l2 = kv::command(
        *mbps,
        {.host_id = 1, .address = "fd00::7", .state_dir = "/s", .mounts = {"/s/d"}, .node = "/n"});
    BOOST_TEST((flag(l2.argv, "--link-mbps") == std::vector<std::string>{"25000"}));
    BOOST_TEST(flag(l2.argv, "--cell-id").empty());
}

BOOST_AUTO_TEST_CASE(the_inits_own_names_are_not_passed_on) {
    const auto env = kv::without_init_settings(base());
    BOOST_TEST(env.size() == 2U);
    BOOST_TEST(env[0].first == "KYTHIRA_KHOLD_CONTROLLER_KEYS");
    BOOST_TEST(env[1].first == "KYTHIRA_LOG_LEVEL");
}
