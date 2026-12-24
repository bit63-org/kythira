// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// Checks before service (task 9, Requirement 7): what a host reports about
// itself before it may go `ready`, and the minimums it is judged against.
//
// The report (Requirement 7.1) is memory, CPUs, every data drive's health
// and IOMMU group, every link's speed (ports and the storage network
// functions a service layout names), the IOMMU and Secure Boot states, and
// for a host with a service layout its topology (task 19). The minimums
// (7.2) are per role; a storage `vm_host` with a layout also meets each
// service VM's: its drives present, healthy and alone in their IOMMU
// groups, its network function present at the service's link minimum, and
// its cores and memory free after helm takes its share.
//
// Everything here is a pure function of the report, the host's role and
// layout and the minimums, so every registry member judges a report the
// same way.

#include <kythira/metal/registry_codec.hpp>
#include <kythira/metal/service_layout.hpp>

#include <algorithm>
#include <cstdint>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace kythira::metal {

struct checked_drive {
    std::string serial;
    /// SMART overall health, or the NVMe health log's critical warning
    /// clear and its spare above threshold.
    bool healthy = false;
    /// The IOMMU group of the drive's PCIe function, and whether it is the
    /// group's only device (bridges aside).
    std::uint32_t iommu_group = 0;
    bool alone = false;

    friend auto operator==(const checked_drive&, const checked_drive&) -> bool = default;
};

struct checked_link {
    /// A port's interface name, or a service layout's network function as
    /// the layout names it (`vf <pci address>/<index>`, `port <pci address>`).
    std::string name;
    /// The negotiated speed; 0 for no link.
    std::uint32_t mbps = 0;
    /// It carries storage traffic (the role's storage link minimum applies).
    bool storage = false;

    friend auto operator==(const checked_link&, const checked_link&) -> bool = default;
};

struct self_check_report {
    std::uint64_t memory_bytes = 0;
    std::uint32_t cpus = 0;
    std::vector<checked_drive> drives;
    std::vector<checked_link> links;
    bool iommu = false;
    bool secure_boot = false;
    /// The host's topology (task 19); a mixed host's checks need one.
    std::optional<host_topology> topology;

    friend auto operator==(const self_check_report&, const self_check_report&) -> bool = default;
};

namespace check_limits {
inline constexpr std::size_t drives = 256;
inline constexpr std::size_t links = 256;
inline constexpr std::size_t name = 128;
inline constexpr std::uint32_t max_mbps = 1'600'000;  // 1.6 Tb/s
/// The storage link floor an override may go down to (Requirement 7.2).
inline constexpr std::uint32_t link_floor_mbps = 1000;
}  // namespace check_limits

/// The storage link a service needs (Requirement 7.2): khold's 25 GbE,
/// the test hardware's; S3 the 1 GbE floor.
[[nodiscard]] constexpr auto service_link_minimum(service_kind s) noexcept -> std::uint32_t {
    return s == service_kind::khold ? 25'000 : check_limits::link_floor_mbps;
}

/// What a role asks of a host (Requirement 7.2).
struct check_minimums {
    std::uint64_t memory_bytes = 0;
    std::uint32_t cpus = 0;
    bool iommu = false;
    bool secure_boot = false;
    /// Some storage link at this speed or faster; 0 for none required.
    std::uint32_t storage_link_mbps = 0;
    /// What helm and the host's boards keep for themselves on a `vm_host`
    /// before any service VM is placed.
    std::uint32_t reserved_cpus = 0;
    std::uint64_t reserved_memory_mib = 0;
    /// The operator's storage link minimum for the service VMs' network
    /// functions, in place of each service's; 0 for none.
    std::uint32_t link_override_mbps = 0;
};

/// Why `r` cannot be a host's report, from the report alone, or nothing.
[[nodiscard]] inline auto check_report_fault(const self_check_report& r)
    -> std::optional<std::string> {
    if (r.drives.size() > check_limits::drives || r.links.size() > check_limits::links) {
        return "a self-check reports at most 256 drives and 256 links";
    }
    std::set<std::string> seen;
    for (const auto& d : r.drives) {
        if (d.serial.empty() || d.serial.size() > check_limits::name) {
            return "a drive's serial is 1 to 128 bytes";
        }
        if (!seen.insert(d.serial).second) {
            return "drive " + d.serial + " is reported twice";
        }
    }
    seen.clear();
    for (const auto& l : r.links) {
        if (l.name.empty() || l.name.size() > check_limits::name) {
            return "a link's name is 1 to 128 bytes";
        }
        if (l.mbps > check_limits::max_mbps) {
            return "link " + l.name + " reports a speed past 1.6 Tb/s";
        }
        if (!seen.insert(l.name).second) {
            return "link " + l.name + " is reported twice";
        }
    }
    if (r.topology) {
        if (auto e = topology_fault(*r.topology)) {
            return e;
        }
    }
    return std::nullopt;
}

namespace check_detail {

[[nodiscard]] inline auto mib(std::uint64_t bytes) -> std::uint64_t {
    return bytes / (std::uint64_t{1} << 20U);
}

[[nodiscard]] inline auto mbps_text(std::uint32_t mbps) -> std::string {
    if (mbps % 1000 == 0) {
        return std::to_string(mbps / 1000) + " Gb/s";
    }
    return std::to_string(mbps) + " Mb/s";
}

}  // namespace check_detail

/// Every check `r` fails against `min` and the host's `layout`, each a
/// line the operator reads (Requirement 7.2); empty when it passes.
[[nodiscard]] inline auto check_failures(const self_check_report& r, const check_minimums& min,
                                         const service_layout& layout) -> std::vector<std::string> {
    namespace cd = check_detail;
    std::vector<std::string> out;
    if (r.memory_bytes < min.memory_bytes) {
        out.push_back("memory " + std::to_string(cd::mib(r.memory_bytes)) + " MiB is below " +
                      std::to_string(cd::mib(min.memory_bytes)) + " MiB");
    }
    if (r.cpus < min.cpus) {
        out.push_back(std::to_string(r.cpus) + " CPUs are below " + std::to_string(min.cpus));
    }
    if (min.iommu && !r.iommu) {
        out.push_back("the IOMMU is off");
    }
    if (min.secure_boot && !r.secure_boot) {
        out.push_back("Secure Boot is off");
    }
    for (const auto& d : r.drives) {
        if (!d.healthy) {
            out.push_back("drive " + d.serial + " is unhealthy");
        }
    }
    if (min.storage_link_mbps != 0) {
        const bool met = std::ranges::any_of(r.links, [&](const checked_link& l) {
            return l.storage && l.mbps >= min.storage_link_mbps;
        });
        if (!met) {
            out.push_back("no storage link at " + cd::mbps_text(min.storage_link_mbps));
        }
    }
    if (layout.empty()) {
        return out;
    }
    // Each service VM's own minimums.
    std::uint64_t cpus_wanted = 0;
    std::uint64_t memory_wanted = 0;
    for (const auto& vm : layout.vms) {
        const auto who = std::string(to_string(vm.service)) + " service VM";
        for (const auto& serial : vm.drives) {
            const auto it = std::ranges::find(r.drives, serial, &checked_drive::serial);
            if (it == r.drives.end()) {
                out.push_back(who + ": drive " + serial + " is missing");
            } else if (!it->alone) {
                out.push_back(who + ": drive " + serial + " shares IOMMU group " +
                              std::to_string(it->iommu_group));
            }
        }
        const auto net = std::ranges::find(r.links, vm.net, &checked_link::name);
        const auto want =
            min.link_override_mbps != 0 ? min.link_override_mbps : service_link_minimum(vm.service);
        if (net == r.links.end()) {
            out.push_back(who + ": network function " + vm.net + " is missing");
        } else if (net->mbps < want) {
            out.push_back(who + ": network function " + vm.net + " is at " +
                          cd::mbps_text(net->mbps) + ", below " + cd::mbps_text(want));
        }
        if (auto list = parse_cpu_list(vm.cpus)) {
            cpus_wanted += list->size();
        }
        memory_wanted += vm.memory_mib;
    }
    const std::uint64_t cpus_free = r.cpus > min.reserved_cpus ? r.cpus - min.reserved_cpus : 0;
    if (cpus_wanted > cpus_free) {
        out.push_back("the service VMs take " + std::to_string(cpus_wanted) + " CPUs, and " +
                      std::to_string(cpus_free) + " are free after helm");
    }
    const auto memory = cd::mib(r.memory_bytes);
    const std::uint64_t memory_free =
        memory > min.reserved_memory_mib ? memory - min.reserved_memory_mib : 0;
    if (memory_wanted > memory_free) {
        out.push_back("the service VMs take " + std::to_string(memory_wanted) + " MiB, and " +
                      std::to_string(memory_free) + " MiB are free after helm");
    }
    if (layout.mixed) {
        if (!r.topology) {
            out.push_back("a mixed host reported no topology with its checks");
        } else if (auto f = socket_split_fault(layout, *r.topology)) {
            out.push_back("the socket split is not met: " + *f);
        }
    }
    return out;
}

/// The registry codec's form of a report (snapshot v6, `report_checks`).
inline auto put(registry_codec::writer& w, const self_check_report& r) -> void {
    w.u64(r.memory_bytes).u32(r.cpus).boolean(r.iommu).boolean(r.secure_boot);
    w.u32(static_cast<std::uint32_t>(r.drives.size()));
    for (const auto& d : r.drives) {
        w.str(d.serial).boolean(d.healthy).u32(d.iommu_group).boolean(d.alone);
    }
    w.u32(static_cast<std::uint32_t>(r.links.size()));
    for (const auto& l : r.links) {
        w.str(l.name).u32(l.mbps).boolean(l.storage);
    }
    w.boolean(r.topology.has_value());
    if (r.topology) {
        put(w, *r.topology);
    }
}

[[nodiscard]] inline auto get_check_report(registry_codec::reader& r) -> self_check_report {
    self_check_report out;
    out.memory_bytes = r.u64();
    out.cpus = r.u32();
    out.iommu = r.boolean();
    out.secure_boot = r.boolean();
    const auto d = r.count(10, check_limits::drives);
    for (std::uint32_t i = 0; i < d; ++i) {
        checked_drive x;
        x.serial = r.str(check_limits::name);
        x.healthy = r.boolean();
        x.iommu_group = r.u32();
        x.alone = r.boolean();
        out.drives.push_back(std::move(x));
    }
    const auto l = r.count(9, check_limits::links);
    for (std::uint32_t i = 0; i < l; ++i) {
        checked_link x;
        x.name = r.str(check_limits::name);
        x.mbps = r.u32();
        x.storage = r.boolean();
        out.links.push_back(std::move(x));
    }
    if (r.boolean()) {
        out.topology = get_topology(r);
    }
    return out;
}

}  // namespace kythira::metal
