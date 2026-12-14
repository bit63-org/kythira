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
/// socket split (17.11), needs the host's own report and is checked at
/// boot (task 9's checks, task 19's mixed rules).

#include <kythira/metal/registry_codec.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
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

}  // namespace kythira::metal
