// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file service_layout.hpp
/// @brief A storage `vm_host`'s service layout: the khold and S3 service
///        VMs hull starts on whole drives (.kiro/specs/metal-host-lifecycle/
///        task 18, Requirements 17.1-17.3 and 17.7).
///
/// The layout is part of the host record and is rendered into the host's
/// provisioning file as the `service-vm` lines antikythera's hull reads
/// (hull-host-agent Requirement 11.1, design "Service VMs"):
///
/// ```
/// service-vm khold cpus 8-10 mem 8192M drives S1,S2 net vf 0000:41:00.0/3
/// service-vm s3_storage cpus 11-12 mem 6144M drives S3,S4 net port 0000:42:00.1
/// service-vm-mixed
/// ```
///
/// Drives are named by serial number, as Requirement 17.1 asks: hull
/// matches each against the drives it finds and its allow-list, so a drive
/// moved to another slot keeps its service VM. Memory is in MiB. The
/// provisioning file is measured into PCR 15 before the host reads it
/// (Requirement 4.6), so the layout a host runs is the one its quote
/// attests.
///
/// What is checked here is what can be checked from the record alone: each
/// field's syntax and bounds, one service VM per service (17.2), a drive and
/// a core in at most one service VM (17.1). Whether the host has those
/// drives, cores and functions, and whether a `mixed` layout meets the
/// socket split (17.11), needs the host's own report: `host_topology`,
/// which the checks at every boot report and `socket_split_fault` judges
/// (task 19).
///
/// A layout change after enrollment (task 19, Requirement 17.7) is staged
/// and applied at the host's next boot; `changed_services` names the
/// service VMs it takes something from, which are drained first, and
/// `released_drives` the drives it frees, which are sanitized before the
/// host boots into the new layout.

#include <kythira/metal/registry_codec.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace kythira::metal {

/// The service a service VM runs (Requirement 17.1).
enum class service_kind : std::uint8_t {
    khold = 1,
    s3_storage,
};

[[nodiscard]] constexpr auto to_string(service_kind s) noexcept -> std::string_view {
    return s == service_kind::khold ? "khold" : "s3_storage";
}

[[nodiscard]] constexpr auto parse_service_kind(std::string_view s) noexcept
    -> std::optional<service_kind> {
    if (s == "khold") {
        return service_kind::khold;
    }
    if (s == "s3_storage") {
        return service_kind::s3_storage;
    }
    return std::nullopt;
}

/// One service VM (Requirement 17.1).
struct service_vm {
    service_kind service = service_kind::khold;
    /// Its data drives, by serial number.
    std::vector<std::string> drives;
    /// Its pinned host CPUs, as a Linux CPU list (`8-10,12`).
    std::string cpus;
    std::uint64_t memory_mib = 0;
    /// Its storage network function: `vf <pci address>/<vf index>` or
    /// `port <pci address>`.
    std::string net;

    friend auto operator==(const service_vm&, const service_vm&) -> bool = default;
};

/// The service VMs of one host; none means the host has no layout.
struct service_layout {
    std::vector<service_vm> vms;
    /// Tenants beside the service VMs (Requirement 17.11); off, the host
    /// is dedicated (17.8).
    bool mixed = false;

    [[nodiscard]] auto empty() const noexcept -> bool { return vms.empty(); }
    [[nodiscard]] auto find(service_kind s) const -> const service_vm* {
        auto it = std::ranges::find(vms, s, &service_vm::service);
        return it == vms.end() ? nullptr : &*it;
    }

    friend auto operator==(const service_layout&, const service_layout&) -> bool = default;
};

namespace layout_limits {
/// One service VM per service (Requirement 17.2).
inline constexpr std::size_t vms = 2;
inline constexpr std::size_t drives = 32;
inline constexpr std::size_t serial = 128;
inline constexpr std::size_t cpus = 256;  ///< the CPU list's text
inline constexpr std::uint32_t max_cpu = 4095;
inline constexpr std::size_t net = 64;
inline constexpr std::uint64_t min_memory_mib = 512;
inline constexpr std::uint64_t max_memory_mib = 16ULL * 1024 * 1024;  // 16 TiB
}  // namespace layout_limits

namespace layout_detail {

[[nodiscard]] inline auto digits(std::string_view s, std::uint64_t max)
    -> std::optional<std::uint64_t> {
    if (s.empty() || s.size() > 10) {
        return std::nullopt;
    }
    std::uint64_t v = 0;
    for (const char c : s) {
        if (c < '0' || c > '9') {
            return std::nullopt;
        }
        v = v * 10 + static_cast<std::uint64_t>(c - '0');
    }
    if (v > max || (s.size() > 1 && s.front() == '0')) {
        return std::nullopt;
    }
    return v;
}

[[nodiscard]] inline auto is_hex(std::string_view s) -> bool {
    return std::ranges::all_of(
        s, [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); });
}

/// `dddd:bb:dd.f`, lower-case hex: a PCI address as sysfs writes it.
[[nodiscard]] inline auto pci_address(std::string_view s) -> bool {
    return s.size() == 12 && s[4] == ':' && s[7] == ':' && s[10] == '.' && is_hex(s.substr(0, 4)) &&
           is_hex(s.substr(5, 2)) && is_hex(s.substr(8, 2)) && s[11] >= '0' && s[11] <= '7';
}

}  // namespace layout_detail

/// The CPUs a Linux CPU list names, ascending; nothing when it is not one
/// (ranges ascending and apart, numbers without leading zeros).
[[nodiscard]] inline auto parse_cpu_list(std::string_view s)
    -> std::optional<std::set<std::uint32_t>> {
    if (s.empty() || s.size() > layout_limits::cpus) {
        return std::nullopt;
    }
    std::set<std::uint32_t> out;
    std::int64_t last = -1;
    while (!s.empty()) {
        const auto comma = s.find(',');
        const auto item = s.substr(0, comma);
        s = comma == std::string_view::npos ? std::string_view{} : s.substr(comma + 1);
        if (comma != std::string_view::npos && s.empty()) {
            return std::nullopt;  // trailing comma
        }
        const auto dash = item.find('-');
        const auto lo = layout_detail::digits(item.substr(0, dash), layout_limits::max_cpu);
        auto hi = lo;
        if (dash != std::string_view::npos) {
            hi = layout_detail::digits(item.substr(dash + 1), layout_limits::max_cpu);
        }
        if (!lo || !hi || *hi < *lo || static_cast<std::int64_t>(*lo) <= last) {
            return std::nullopt;
        }
        for (auto c = *lo; c <= *hi; ++c) {
            out.insert(static_cast<std::uint32_t>(c));
        }
        last = static_cast<std::int64_t>(*hi);
    }
    return out;
}

/// Why `net` is not a storage network function, or nothing.
[[nodiscard]] inline auto net_function_fault(std::string_view net) -> std::optional<std::string> {
    if (net.starts_with("port ") && layout_detail::pci_address(net.substr(5))) {
        return std::nullopt;
    }
    if (net.starts_with("vf ")) {
        const auto rest = net.substr(3);
        const auto slash = rest.find('/');
        if (slash != std::string_view::npos && layout_detail::pci_address(rest.substr(0, slash)) &&
            layout_detail::digits(rest.substr(slash + 1), 255)) {
            return std::nullopt;
        }
    }
    return "a storage network function is 'vf <pci address>/<index>' or 'port <pci address>', "
           "with the address as sysfs writes it (0000:41:00.0)";
}

[[nodiscard]] inline auto drive_serial_fault(std::string_view serial)
    -> std::optional<std::string> {
    if (serial.empty() || serial.size() > layout_limits::serial ||
        !std::ranges::all_of(serial, [](char c) {
            return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                   c == '-' || c == '_' || c == '.';
        })) {
        return "a drive serial is 1-128 letters, digits, '-', '_' and '.'";
    }
    return std::nullopt;
}

/// Why `layout` cannot be any host's, from the layout alone, or nothing.
[[nodiscard]] inline auto layout_fault(const service_layout& layout) -> std::optional<std::string> {
    if (layout.vms.size() > layout_limits::vms) {
        return "a host runs at most one service VM per service";
    }
    if (layout.empty() && layout.mixed) {
        return "only a host with service VMs can be mixed";
    }
    std::set<service_kind> services;
    std::set<std::string> drives;
    std::set<std::uint32_t> cpus;
    std::set<std::string> functions;
    for (const auto& vm : layout.vms) {
        const auto name = std::string(to_string(vm.service));
        if (!services.insert(vm.service).second) {
            return "a host runs at most one " + name + " service VM";
        }
        if (vm.drives.empty()) {
            return "the " + name + " service VM owns no drive";
        }
        if (vm.drives.size() > layout_limits::drives) {
            return "the " + name + " service VM names more than " +
                   std::to_string(layout_limits::drives) + " drives";
        }
        for (const auto& d : vm.drives) {
            if (auto f = drive_serial_fault(d)) {
                return f;
            }
            if (!drives.insert(d).second) {
                return "drive " + d + " is named twice; a drive belongs to one service VM";
            }
        }
        const auto list = parse_cpu_list(vm.cpus);
        if (!list) {
            return "the " + name + " service VM's cpus are not a CPU list (8-10,12)";
        }
        for (const auto c : *list) {
            if (!cpus.insert(c).second) {
                return "CPU " + std::to_string(c) + " is pinned to two service VMs";
            }
        }
        if (vm.memory_mib < layout_limits::min_memory_mib ||
            vm.memory_mib > layout_limits::max_memory_mib) {
            return "the " + name + " service VM's memory is not 512 MiB to 16 TiB";
        }
        if (auto f = net_function_fault(vm.net)) {
            return f;
        }
        if (!functions.insert(vm.net).second) {
            return "two service VMs share one storage network function";
        }
    }
    return std::nullopt;
}

/// The provisioning file's lines for `layout` (hull-host-agent Requirement
/// 11.1), each ending in a newline; empty for no layout.
[[nodiscard]] inline auto render_service_vm_lines(const service_layout& layout) -> std::string {
    std::string out;
    for (const auto& vm : layout.vms) {
        out += "service-vm ";
        out += to_string(vm.service);
        out += " cpus " + vm.cpus + " mem " + std::to_string(vm.memory_mib) + "M drives ";
        for (std::size_t i = 0; i < vm.drives.size(); ++i) {
            out += (i == 0 ? "" : ",") + vm.drives[i];
        }
        out += " net " + vm.net + "\n";
    }
    if (layout.mixed) {
        out += "service-vm-mixed\n";
    }
    return out;
}

// ---- layout changes (task 19) ----------------------------------------------------

/// The services whose service VM a change from `from` to `to` removes or
/// takes a drive from (Requirement 17.7): they are drained by their
/// service before the host reboots into `to`. A VM that only gains drives,
/// cores or memory, or moves to another function, keeps its data and is
/// not among them.
[[nodiscard]] inline auto changed_services(const service_layout& from, const service_layout& to)
    -> std::vector<service_kind> {
    std::vector<service_kind> out;
    for (const auto& vm : from.vms) {
        const auto* next = to.find(vm.service);
        const bool loses = next == nullptr || std::ranges::any_of(vm.drives, [&](const auto& d) {
                               return std::ranges::find(next->drives, d) == next->drives.end();
                           });
        if (loses) {
            out.push_back(vm.service);
        }
    }
    return out;
}

/// The drives a change from `from` to `to` takes from a service VM, in
/// `from`'s order (hull-host-agent Requirement 11.6 sanitizes them): a
/// drive moved from one service to the other is released too, since the
/// new owner must not read the old one's data.
[[nodiscard]] inline auto released_drives(const service_layout& from, const service_layout& to)
    -> std::vector<std::string> {
    std::vector<std::string> out;
    for (const auto& vm : from.vms) {
        const auto* next = to.find(vm.service);
        for (const auto& d : vm.drives) {
            if (next == nullptr || std::ranges::find(next->drives, d) == next->drives.end()) {
                out.push_back(d);
            }
        }
    }
    return out;
}

// ---- the socket split (Requirement 17.11) -----------------------------------------

/// One NUMA node (a CPU socket) as the host reports it.
struct numa_node {
    std::uint32_t id = 0;
    /// Its CPUs, as a Linux CPU list.
    std::string cpus;
    std::uint64_t memory_mib = 0;

    friend auto operator==(const numa_node&, const numa_node&) -> bool = default;
};

/// What a host reports about itself for the socket split: hull-init's
/// view from sysfs (hull-host-agent Requirement 11.10), sent with the
/// checks of every boot (Requirement 7).
struct host_topology {
    std::vector<numa_node> nodes;
    /// Each physical core's hardware threads, as a CPU list ("0,32").
    std::vector<std::string> cores;
    /// The NUMA node each data drive's PCIe function reports, by serial.
    std::map<std::string, std::uint32_t> drive_nodes;
    /// The IOMMU runs in strict mode: no lazy or passthrough invalidation,
    /// no ACS override.
    bool iommu_strict = false;

    friend auto operator==(const host_topology&, const host_topology&) -> bool = default;
};

namespace topology_limits {
inline constexpr std::size_t nodes = 16;
inline constexpr std::size_t cores = 4096;
inline constexpr std::size_t drives = 256;
}  // namespace topology_limits

/// Why `t` cannot be a host's report, from the report alone, or nothing.
[[nodiscard]] inline auto topology_fault(const host_topology& t) -> std::optional<std::string> {
    if (t.nodes.empty() || t.nodes.size() > topology_limits::nodes) {
        return "a topology reports 1 to 16 NUMA nodes";
    }
    if (t.cores.size() > topology_limits::cores || t.drive_nodes.size() > topology_limits::drives) {
        return "a topology reports at most 4096 cores and 256 drives";
    }
    std::set<std::uint32_t> ids;
    std::set<std::uint32_t> cpus;
    for (const auto& n : t.nodes) {
        if (!ids.insert(n.id).second) {
            return "NUMA node " + std::to_string(n.id) + " is reported twice";
        }
        const auto list = parse_cpu_list(n.cpus);
        if (!list) {
            return "NUMA node " + std::to_string(n.id) + "'s cpus are not a CPU list";
        }
        for (const auto c : *list) {
            if (!cpus.insert(c).second) {
                return "CPU " + std::to_string(c) + " is reported on two NUMA nodes";
            }
        }
    }
    std::set<std::uint32_t> threads;
    for (const auto& core : t.cores) {
        const auto list = parse_cpu_list(core);
        if (!list) {
            return "a core's threads are not a CPU list";
        }
        for (const auto c : *list) {
            if (!cpus.contains(c) || !threads.insert(c).second) {
                return "CPU " + std::to_string(c) + " is in two cores or on no NUMA node";
            }
        }
    }
    for (const auto& [serial, node] : t.drive_nodes) {
        if (auto f = drive_serial_fault(serial)) {
            return f;
        }
        if (!ids.contains(node)) {
            return "drive " + serial + " reports NUMA node " + std::to_string(node) +
                   ", which the host does not have";
        }
    }
    return std::nullopt;
}

/// Why a host reporting `t` cannot run `layout` with tenants beside it
/// (Requirement 17.11), or nothing: at least two sockets; each service VM
/// on the socket its drives hang off, on whole cores, with memory that
/// socket has room to lock; the IOMMU strict; and a socket left with no
/// service VM for the tenants. A layout that is not `mixed` needs none of
/// it.
[[nodiscard]] inline auto socket_split_fault(const service_layout& layout, const host_topology& t)
    -> std::optional<std::string> {
    if (!layout.mixed) {
        return std::nullopt;
    }
    if (auto f = topology_fault(t)) {
        return f;
    }
    if (t.nodes.size() < 2) {
        return "a mixed host needs two CPU sockets; this one reports " +
               std::to_string(t.nodes.size());
    }
    if (!t.iommu_strict) {
        return "a mixed host needs its IOMMU in strict mode";
    }
    std::map<std::uint32_t, std::set<std::uint32_t>> node_cpus;
    std::map<std::uint32_t, std::uint64_t> locked;
    for (const auto& n : t.nodes) {
        node_cpus[n.id] = *parse_cpu_list(n.cpus);
        locked[n.id] = 0;
    }
    std::vector<std::set<std::uint32_t>> cores;
    for (const auto& c : t.cores) {
        cores.push_back(*parse_cpu_list(c));
    }
    std::set<std::uint32_t> used;
    for (const auto& vm : layout.vms) {
        const auto name = "the " + std::string(to_string(vm.service)) + " service VM";
        std::optional<std::uint32_t> node;
        for (const auto& d : vm.drives) {
            const auto it = t.drive_nodes.find(d);
            if (it == t.drive_nodes.end()) {
                return name + "'s drive " + d + " is not one the host reports";
            }
            if (node && *node != it->second) {
                return name + "'s drives hang off two sockets";
            }
            node = it->second;
        }
        if (!node) {
            return name + " owns no drive";
        }
        const auto vm_cpus = parse_cpu_list(vm.cpus);
        if (!vm_cpus) {
            return name + "'s cpus are not a CPU list";
        }
        for (const auto c : *vm_cpus) {
            if (!node_cpus[*node].contains(c)) {
                return name + "'s CPU " + std::to_string(c) + " is not on socket " +
                       std::to_string(*node) + ", where its drives are";
            }
        }
        for (const auto& core : cores) {
            const auto in =
                std::ranges::count_if(core, [&](auto c) { return vm_cpus->contains(c); });
            if (in != 0 && static_cast<std::size_t>(in) != core.size()) {
                return name +
                       " shares a physical core with what is not it (both SMT siblings "
                       "go to the service VM)";
            }
        }
        locked[*node] += vm.memory_mib;
        used.insert(*node);
    }
    for (const auto& n : t.nodes) {
        if (locked[n.id] > n.memory_mib) {
            return "the service VMs on socket " + std::to_string(n.id) + " lock " +
                   std::to_string(locked[n.id]) + " MiB of its " + std::to_string(n.memory_mib);
        }
    }
    if (used.size() == t.nodes.size()) {
        return "no socket is left without a service VM for the tenants";
    }
    return std::nullopt;
}

// ---- codec ------------------------------------------------------------------------

inline auto put(registry_codec::writer& w, const service_layout& layout) -> void {
    w.boolean(layout.mixed).u32(static_cast<std::uint32_t>(layout.vms.size()));
    for (const auto& vm : layout.vms) {
        w.u8(static_cast<std::uint8_t>(vm.service))
            .u32(static_cast<std::uint32_t>(vm.drives.size()));
        for (const auto& d : vm.drives) {
            w.str(d);
        }
        w.str(vm.cpus).u64(vm.memory_mib).str(vm.net);
    }
}

[[nodiscard]] inline auto get_layout(registry_codec::reader& r) -> service_layout {
    service_layout out;
    out.mixed = r.boolean();
    const auto n = r.count(21, layout_limits::vms);
    for (std::uint32_t i = 0; i < n; ++i) {
        service_vm vm;
        vm.service =
            r.enumeration<service_kind>(1, static_cast<std::uint8_t>(service_kind::s3_storage));
        const auto d = r.count(4, layout_limits::drives);
        for (std::uint32_t k = 0; k < d; ++k) {
            vm.drives.push_back(r.str(layout_limits::serial));
        }
        vm.cpus = r.str(layout_limits::cpus);
        vm.memory_mib = r.u64();
        vm.net = r.str(layout_limits::net);
        out.vms.push_back(std::move(vm));
    }
    return out;
}

inline auto put(registry_codec::writer& w, const host_topology& t) -> void {
    w.boolean(t.iommu_strict).u32(static_cast<std::uint32_t>(t.nodes.size()));
    for (const auto& n : t.nodes) {
        w.u32(n.id).str(n.cpus).u64(n.memory_mib);
    }
    w.u32(static_cast<std::uint32_t>(t.cores.size()));
    for (const auto& c : t.cores) {
        w.str(c);
    }
    w.u32(static_cast<std::uint32_t>(t.drive_nodes.size()));
    for (const auto& [serial, node] : t.drive_nodes) {
        w.str(serial).u32(node);
    }
}

[[nodiscard]] inline auto get_topology(registry_codec::reader& r) -> host_topology {
    host_topology out;
    out.iommu_strict = r.boolean();
    const auto n = r.count(16, topology_limits::nodes);
    for (std::uint32_t i = 0; i < n; ++i) {
        numa_node node;
        node.id = r.u32();
        node.cpus = r.str(layout_limits::cpus);
        node.memory_mib = r.u64();
        out.nodes.push_back(std::move(node));
    }
    const auto c = r.count(4, topology_limits::cores);
    for (std::uint32_t i = 0; i < c; ++i) {
        out.cores.push_back(r.str(layout_limits::cpus));
    }
    const auto d = r.count(8, topology_limits::drives);
    for (std::uint32_t i = 0; i < d; ++i) {
        auto serial = r.str(layout_limits::serial);
        out.drive_nodes.insert_or_assign(std::move(serial), r.u32());
    }
    return out;
}

}  // namespace kythira::metal
