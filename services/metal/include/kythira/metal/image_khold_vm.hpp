// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// The khold service VM image's half of the init (khold-block-service
/// task 32; metal-host-lifecycle Requirement 17; antikythera hull-host-
/// agent task 12e-2).
///
/// A khold service VM is not enrolled by metal the way the S3 one is: it
/// has no virtual TPM, and its node's certificate comes from the
/// controller's storage CA through helm, which `ak-khold` asks for over
/// helm's sideband exactly as on a storage board. So the init, finding
/// the `khold` marker, takes the host from hull's frame as the S3 VM
/// does, readies the drives, and starts antikythera's `ak-khold` with the
/// image's `khold_node` under it (`-- NODE`):
///
///     ak-khold --server-id HOST --address IP --run-dir STATE/khold
///              --ca /etc/kythira/storage-ca.pem
///              --cert STATE/khold/node.pem --key STATE/khold/node.key
///              --sideband vsock:2050 --addr A --helm-addr A --eid E --helm-eid E
///              --controller-key ID:HEX ... [--cell-id N]
///              --drive 0:MOUNT ... [--link-if IF | --link-mbps M]
///              --heartbeat -- /usr/libexec/kythira/service
///
/// hull joins vsock port 2050 to the helm guest's sideband (helm.conf
/// `slot S vsock:1057 HELM_ADDR ADDR HELM_EID EID`), so the bus addresses
/// and EIDs are the image's settings and must match that slot line. The
/// image beats hull through `ak-khold --heartbeat`, not the init's own
/// beater: ak-khold beats only while the node runs, so hull restarts a VM
/// whose node died as well as one whose kernel did.
///
/// The settings are the image's service.env (measured into the host's
/// PCR 13 with the rest of the image), read under these names:
///
///   KYTHIRA_KHOLD_CONTROLLER_KEYS  ID:HEX,...  the node's own setting,
///                                  also given to ak-khold (required)
///   KYTHIRA_KHOLD_VM_ADDR, _HELM_ADDR  bus addresses, 0-127 (required)
///   KYTHIRA_KHOLD_VM_EID, _HELM_EID    MCTP EIDs, 0-254 (required)
///   KYTHIRA_KHOLD_VM_CELL_ID       fleet-cells cell, 32 bits (optional)
///   KYTHIRA_KHOLD_VM_LINK_IF       the storage interface: its address is
///                                  the node's, its speed the self-test's
///   KYTHIRA_KHOLD_VM_LINK_MBPS     the link speed stated instead
///   KYTHIRA_KHOLD_VM_SIDEBAND      vsock:PORT or a socket path [vsock:2050]
///
/// The `KYTHIRA_KHOLD_VM_*` names are the init's and are not passed on.
///
/// Image side: no `std::expected`, nothing from registry.hpp.

#include <kythira/metal/tpm2_wire.hpp>

#include <algorithm>
#include <charconv>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::metal::khold_vm {

using env_list = std::vector<std::pair<std::string, std::string>>;

/// The marker's service for this image.
inline constexpr std::string_view service = "khold";
/// Where the image keeps antikythera's ak-khold (images/uki/build.sh
/// --ak-khold) and the storage CA its certificate is checked against
/// (--ca, for this image).
inline constexpr std::string_view ak_khold_path = "/usr/libexec/kythira/ak-khold";
inline constexpr std::string_view storage_ca_path = "/etc/kythira/storage-ca.pem";
/// antikythera `proto::service_vm_sideband_port`: hull joins it to helm.
inline constexpr std::uint32_t sideband_port = 2050;
/// The init's own names in service.env.
inline constexpr std::string_view setting_prefix = "KYTHIRA_KHOLD_VM_";
inline constexpr std::string_view controller_keys_name = "KYTHIRA_KHOLD_CONTROLLER_KEYS";

/// ak-khold's bounds (antikythera khold_main.cpp).
inline constexpr std::uint64_t max_bus_addr = 0x7F;
inline constexpr std::uint64_t max_eid = 0xFE;
inline constexpr std::size_t key_hex_digits = 64;

struct settings {
    std::vector<std::string> controller_keys;  // ID:HEX each
    std::uint8_t addr = 0;
    std::uint8_t helm_addr = 0;
    std::uint8_t eid = 0;
    std::uint8_t helm_eid = 0;
    std::optional<std::uint32_t> cell_id;
    std::string link_if;
    std::optional<std::uint32_t> link_mbps;
    std::string sideband = "vsock:" + std::to_string(sideband_port);

    friend auto operator==(const settings&, const settings&) -> bool = default;
};

namespace detail {

[[nodiscard]] inline auto find(const env_list& env, std::string_view name)
    -> std::optional<std::string> {
    for (const auto& [k, v] : env) {
        if (k == name) {
            return v;
        }
    }
    return std::nullopt;
}

[[nodiscard]] inline auto number(std::string_view text, std::uint64_t max)
    -> std::optional<std::uint64_t> {
    std::uint64_t v = 0;
    const auto [p, ec] = std::from_chars(text.data(), text.data() + text.size(), v);
    if (text.empty() || ec != std::errc{} || p != text.data() + text.size() || v > max) {
        return std::nullopt;
    }
    return v;
}

[[nodiscard]] inline auto is_hex(std::string_view text) -> bool {
    return std::ranges::all_of(text, [](char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
    });
}

}  // namespace detail

/// The image's khold VM settings from its service.env, checked as ak-khold
/// would check its flags, so a bad image fails at the init's first line
/// rather than in a restart loop of ak-khold's usage text.
[[nodiscard]] inline auto parse_settings(const env_list& env) -> tpm2::decoded<settings> {
    using result = tpm2::decoded<settings>;
    settings s;
    for (const auto& [k, _] : env) {
        if (k.starts_with(setting_prefix) && k != "KYTHIRA_KHOLD_VM_ADDR" &&
            k != "KYTHIRA_KHOLD_VM_HELM_ADDR" && k != "KYTHIRA_KHOLD_VM_EID" &&
            k != "KYTHIRA_KHOLD_VM_HELM_EID" && k != "KYTHIRA_KHOLD_VM_CELL_ID" &&
            k != "KYTHIRA_KHOLD_VM_LINK_IF" && k != "KYTHIRA_KHOLD_VM_LINK_MBPS" &&
            k != "KYTHIRA_KHOLD_VM_SIDEBAND") {
            return result::fail(k + " is not a khold service VM setting");
        }
    }
    const auto keys = detail::find(env, controller_keys_name);
    if (!keys || keys->empty()) {
        return result::fail(std::string(controller_keys_name) +
                            " is required: layouts verify under the controller's keys");
    }
    for (std::size_t at = 0; at <= keys->size();) {
        const auto comma = keys->find(',', at);
        const std::string item =
            keys->substr(at, comma == std::string::npos ? std::string::npos : comma - at);
        const auto colon = item.find(':');
        if (colon == std::string::npos ||
            !detail::number(std::string_view(item).substr(0, colon), UINT16_MAX) ||
            item.size() - colon - 1 != key_hex_digits ||
            !detail::is_hex(std::string_view(item).substr(colon + 1))) {
            return result::fail(std::string(controller_keys_name) + ": '" + item +
                                "' is not ID:HEX (a key id and 64 hex digits)");
        }
        s.controller_keys.push_back(item);
        if (comma == std::string::npos) {
            break;
        }
        at = comma + 1;
    }
    struct bounded {
        std::string_view name;
        std::uint64_t max;
        std::uint8_t* into;
    };
    for (const auto& b : {bounded{"KYTHIRA_KHOLD_VM_ADDR", max_bus_addr, &s.addr},
                          bounded{"KYTHIRA_KHOLD_VM_HELM_ADDR", max_bus_addr, &s.helm_addr},
                          bounded{"KYTHIRA_KHOLD_VM_EID", max_eid, &s.eid},
                          bounded{"KYTHIRA_KHOLD_VM_HELM_EID", max_eid, &s.helm_eid}}) {
        const auto v = detail::find(env, b.name);
        if (!v) {
            return result::fail(std::string(b.name) +
                                " is required: it must match helm.conf's slot line for the VM");
        }
        const auto n = detail::number(*v, b.max);
        if (!n) {
            return result::fail(std::string(b.name) + ": expected 0 to " + std::to_string(b.max) +
                                ", got '" + *v + "'");
        }
        *b.into = static_cast<std::uint8_t>(*n);
    }
    if (const auto v = detail::find(env, "KYTHIRA_KHOLD_VM_CELL_ID")) {
        const auto n = detail::number(*v, UINT32_MAX);
        if (!n) {
            return result::fail("KYTHIRA_KHOLD_VM_CELL_ID: expected a 32-bit number, got '" + *v +
                                "'");
        }
        s.cell_id = static_cast<std::uint32_t>(*n);
    }
    if (const auto v = detail::find(env, "KYTHIRA_KHOLD_VM_LINK_IF")) {
        if (v->empty() || v->find('/') != std::string::npos) {
            return result::fail("KYTHIRA_KHOLD_VM_LINK_IF: '" + *v + "' is not an interface name");
        }
        s.link_if = *v;
    }
    if (const auto v = detail::find(env, "KYTHIRA_KHOLD_VM_LINK_MBPS")) {
        const auto n = detail::number(*v, UINT32_MAX);
        if (!n || *n == 0) {
            return result::fail("KYTHIRA_KHOLD_VM_LINK_MBPS: expected 1 to 4294967295, got '" + *v +
                                "'");
        }
        if (!s.link_if.empty()) {
            return result::fail("KYTHIRA_KHOLD_VM_LINK_IF and _LINK_MBPS are exclusive");
        }
        s.link_mbps = static_cast<std::uint32_t>(*n);
    }
    if (const auto v = detail::find(env, "KYTHIRA_KHOLD_VM_SIDEBAND")) {
        const bool vsock =
            v->starts_with("vsock:") &&
            detail::number(std::string_view(*v).substr(6), 0xFFFFFFFEU).value_or(0) != 0;
        if (!vsock && !v->starts_with('/')) {
            return result::fail("KYTHIRA_KHOLD_VM_SIDEBAND: '" + *v +
                                "' is not vsock:PORT or an absolute path");
        }
        s.sideband = *v;
    }
    return s;
}

/// One address of one interface, as getifaddrs gives them.
struct interface_address {
    std::string name;
    std::string address;  // numeric
    bool ipv6 = false;
    bool loopback = false;
};

/// The address the node's certificate names and its peers reach it at:
/// the storage interface's (`link_if`) when the image names one, else the
/// first IPv4 of any interface but loopback, else the first IPv6 that is
/// neither loopback nor link-local. The kernel's `ip=dhcp` has brought
/// the storage function up before the init runs.
[[nodiscard]] inline auto storage_address(const std::vector<interface_address>& addresses,
                                          std::string_view link_if) -> tpm2::decoded<std::string> {
    using result = tpm2::decoded<std::string>;
    const auto usable = [&](const interface_address& a, bool want_v6) {
        if (a.loopback || a.ipv6 != want_v6) {
            return false;
        }
        if (!link_if.empty() && a.name != link_if) {
            return false;
        }
        return !a.ipv6 || !(a.address.starts_with("fe8") || a.address.starts_with("fe9") ||
                            a.address.starts_with("fea") || a.address.starts_with("feb"));
    };
    for (const bool v6 : {false, true}) {
        for (const auto& a : addresses) {
            if (usable(a, v6)) {
                return a.address;
            }
        }
    }
    return result::fail(link_if.empty()
                            ? std::string("no interface has an address (did DHCP fail?)")
                            : "the storage interface " + std::string(link_if) +
                                  " has no address (did DHCP fail?)");
}

/// What the init runs and the environment it adds: ak-khold's command line
/// with the node after `--`, and the node's TLS identity (the files
/// ak-khold keeps), file contract directories and drives.
struct launch {
    std::vector<std::string> argv;
    env_list env;
};

struct launch_facts {
    std::uint64_t host_id = 0;
    std::string address;
    std::string state_dir;
    std::vector<std::string> mounts;
    std::string node;  // the image's khold_node
};

[[nodiscard]] inline auto command(const settings& s, const launch_facts& f) -> launch {
    const std::string run = f.state_dir + "/khold";
    launch l;
    l.argv = {std::string(ak_khold_path),
              "--server-id",
              std::to_string(f.host_id),
              "--address",
              f.address,
              "--run-dir",
              run,
              "--ca",
              std::string(storage_ca_path),
              "--cert",
              run + "/node.pem",
              "--key",
              run + "/node.key",
              "--sideband",
              s.sideband,
              "--addr",
              std::to_string(s.addr),
              "--helm-addr",
              std::to_string(s.helm_addr),
              "--eid",
              std::to_string(s.eid),
              "--helm-eid",
              std::to_string(s.helm_eid)};
    for (const auto& k : s.controller_keys) {
        l.argv.emplace_back("--controller-key");
        l.argv.push_back(k);
    }
    if (s.cell_id) {
        l.argv.emplace_back("--cell-id");
        l.argv.push_back(std::to_string(*s.cell_id));
    }
    for (std::size_t i = 0; i < f.mounts.size(); ++i) {
        l.argv.emplace_back("--drive");
        l.argv.push_back(std::to_string(i) + ":" + f.mounts[i]);
    }
    if (!s.link_if.empty()) {
        l.argv.emplace_back("--link-if");
        l.argv.push_back(s.link_if);
    } else if (s.link_mbps) {
        l.argv.emplace_back("--link-mbps");
        l.argv.push_back(std::to_string(*s.link_mbps));
    }
    l.argv.emplace_back("--heartbeat");
    l.argv.emplace_back("--");
    l.argv.push_back(f.node);
    l.env = {
        {"KYTHIRA_NODE_TLS_CERT", run + "/node.pem"},
        {"KYTHIRA_NODE_TLS_KEY", run + "/node.key"},
        {"KYTHIRA_NODE_TLS_CA", std::string(storage_ca_path)},
        {"KYTHIRA_KHOLD_LAYOUT_DIR", run + "/layouts"},
        {"KYTHIRA_KHOLD_REPORT_DIR", run + "/reports"},
        {"KYTHIRA_METAL_HOST_STATE", f.state_dir},
        {"KYTHIRA_METAL_HOST_ID", std::to_string(f.host_id)},
    };
    return l;
}

/// `env` without the init's own names, which mean nothing to the node.
[[nodiscard]] inline auto without_init_settings(env_list env) -> env_list {
    std::erase_if(env, [](const auto& kv) { return kv.first.starts_with(setting_prefix); });
    return env;
}

}  // namespace kythira::metal::khold_vm
