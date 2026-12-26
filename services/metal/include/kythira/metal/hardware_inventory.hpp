// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file hardware_inventory.hpp
/// @brief What the discovery image reads about its machine from sysfs and
///        procfs (.kiro/specs/metal-host-lifecycle/ task 6b, Requirements
///        3.1 and 3.4).
///
/// Everything is read under a root directory, `/` on the machine and a
/// made-up tree in the tests, so the same code is checked without
/// hardware:
///
/// - the SMBIOS system serial: `sys/class/dmi/id/product_serial`;
/// - CPU: the first `model name` of `proc/cpuinfo`, and its physical cores
///   (distinct `physical id`/`core id` pairs; the processor count when the
///   kernel gives neither);
/// - memory: `MemTotal` of `proc/meminfo`;
/// - NICs: every `sys/class/net/<if>` backed by a device (no loopback,
///   bridge or tunnel), its MAC from `address` and its link speed from
///   `speed` (0 while the link is down, when the kernel refuses to read
///   it);
/// - drives: every `sys/block/<dev>` backed by a device, other than
///   optical drives: size from `size` (512-byte sectors), `rotational`
///   from `queue/rotational`, model from `device/model` and serial from
///   `device/serial` (NVMe, and SCSI where the driver gives one), the
///   block device's own `serial` (virtio) or VPD page 0x80 (SATA and SAS).
///
/// The image runs from memory, so no drive is on its boot path: every
/// drive is reported with `boot` false and the operator confirms the
/// derived class at registration (Requirement 3.4).
///
/// Text the decoder would refuse (`discovery.hpp`: printable ASCII, 128
/// bytes) is cleaned rather than dropped: firmware strings carry trailing
/// spaces and NULs, and an odd byte in a drive's model is no reason to
/// lose the machine's report. Lists are cut at the decoder's bounds.

#include <kythira/metal/discovery_report.hpp>

#include <algorithm>
#include <charconv>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace kythira::metal::inventory {

namespace fs = std::filesystem;

namespace detail {

/// A file's contents, or nothing when it cannot be read (sysfs answers
/// some reads, such as a down link's speed, with an error).
inline auto read_file(const fs::path& p) -> std::optional<std::string> {
    std::ifstream f(p, std::ios::binary);
    if (!f) {
        return std::nullopt;
    }
    std::string s{std::istreambuf_iterator<char>(f), {}};
    if (f.bad()) {
        return std::nullopt;
    }
    return s;
}

inline auto trim(std::string_view s) -> std::string_view {
    const auto blank = [](char c) {
        return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\0';
    };
    while (!s.empty() && blank(s.front())) {
        s.remove_prefix(1);
    }
    while (!s.empty() && blank(s.back())) {
        s.remove_suffix(1);
    }
    return s;
}

inline auto to_u64(std::string_view s) -> std::optional<std::uint64_t> {
    s = trim(s);
    std::uint64_t v = 0;
    const auto [end, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
    if (ec != std::errc{} || end != s.data() + s.size() || s.empty()) {
        return std::nullopt;
    }
    return v;
}

inline auto read_u64(const fs::path& p) -> std::optional<std::uint64_t> {
    auto s = read_file(p);
    return s ? to_u64(*s) : std::nullopt;
}

/// Sorted entries of a directory, or none if it does not exist.
inline auto entries(const fs::path& dir) -> std::vector<std::string> {
    std::vector<std::string> out;
    std::error_code ec;
    for (fs::directory_iterator it(dir, ec), end; !ec && it != end; it.increment(ec)) {
        out.push_back(it->path().filename().string());
    }
    std::ranges::sort(out);
    return out;
}

inline auto has_device(const fs::path& node) -> bool {
    std::error_code ec;
    return fs::exists(node / "device", ec);
}

}  // namespace detail

/// `s` as the decoder accepts text: trimmed, each byte outside printable
/// ASCII replaced by `?`, at most `discovery_limits::text` bytes.
[[nodiscard]] inline auto clean_text(std::string_view s) -> std::string {
    s = detail::trim(s);
    std::string out;
    for (const char c : s.substr(0, discovery_limits::text)) {
        const auto u = static_cast<unsigned char>(c);
        out += (u >= 0x20 && u < 0x7f) ? c : '?';
    }
    return std::string(detail::trim(out));
}

/// A MAC as the decoder wants it (lowercase, colon-separated), or nothing
/// for one that is not six octets or is all zero.
[[nodiscard]] inline auto nic_mac(std::string_view s) -> std::optional<std::string> {
    s = detail::trim(s);
    if (s.size() != 17) {
        return std::nullopt;
    }
    std::string out;
    bool zero = true;
    for (std::size_t i = 0; i < s.size(); ++i) {
        const char c = s[i];
        if (i % 3 == 2) {
            if (c != ':' && c != '-') {
                return std::nullopt;
            }
            out += ':';
            continue;
        }
        const bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if (!hex) {
            return std::nullopt;
        }
        const char lower = (c >= 'A' && c <= 'F') ? static_cast<char>(c - 'A' + 'a') : c;
        zero = zero && lower == '0';
        out += lower;
    }
    if (zero) {
        return std::nullopt;
    }
    return out;
}

/// The serial a SCSI VPD page 0x80 (Unit Serial Number) carries.
[[nodiscard]] inline auto vpd_serial(std::string_view page) -> std::string {
    if (page.size() < 4 || static_cast<unsigned char>(page[1]) != 0x80) {
        return {};
    }
    const std::size_t n = (static_cast<std::size_t>(static_cast<unsigned char>(page[2])) << 8U) |
                          static_cast<unsigned char>(page[3]);
    return clean_text(page.substr(4, n));
}

[[nodiscard]] inline auto system_serial(const fs::path& root) -> std::string {
    auto s = detail::read_file(root / "sys/class/dmi/id/product_serial");
    return s ? clean_text(*s) : std::string{};
}

struct cpu_info {
    std::string model;
    std::uint64_t cores = 0;
};

[[nodiscard]] inline auto cpu(const fs::path& root) -> cpu_info {
    cpu_info out;
    auto text = detail::read_file(root / "proc/cpuinfo");
    if (!text) {
        return out;
    }
    std::set<std::pair<std::string, std::string>> cores;
    std::uint64_t processors = 0;
    std::string physical;
    std::istringstream in(*text);
    for (std::string line; std::getline(in, line);) {
        const auto colon = line.find(':');
        if (colon == std::string::npos) {
            continue;
        }
        const auto key = detail::trim(std::string_view(line).substr(0, colon));
        const auto value = detail::trim(std::string_view(line).substr(colon + 1));
        if (key == "processor") {
            ++processors;
            physical.clear();
        } else if (key == "model name" && out.model.empty()) {
            out.model = clean_text(value);
        } else if (key == "physical id") {
            physical = value;
        } else if (key == "core id") {
            cores.emplace(physical, value);
        }
    }
    out.cores = cores.empty() ? processors : cores.size();
    return out;
}

[[nodiscard]] inline auto memory_bytes(const fs::path& root) -> std::uint64_t {
    auto text = detail::read_file(root / "proc/meminfo");
    if (!text) {
        return 0;
    }
    std::istringstream in(*text);
    for (std::string line; std::getline(in, line);) {
        if (line.starts_with("MemTotal:")) {
            auto v = std::string_view(line).substr(9);
            v = detail::trim(v);
            if (v.ends_with("kB")) {
                v.remove_suffix(2);
            }
            if (auto kb = detail::to_u64(v)) {
                return *kb * 1024;
            }
        }
    }
    return 0;
}

/// Physical interfaces, by name.
[[nodiscard]] inline auto nics(const fs::path& root) -> std::vector<discovered_nic> {
    std::vector<discovered_nic> out;
    const auto dir = root / "sys/class/net";
    std::set<std::string> seen;
    for (const auto& name : detail::entries(dir)) {
        const auto node = dir / name;
        if (!detail::has_device(node)) {
            continue;
        }
        auto address = detail::read_file(node / "address");
        auto mac = address ? nic_mac(*address) : std::nullopt;
        if (!mac || !seen.insert(*mac).second) {
            continue;
        }
        // `speed` reads -1 or fails while the link is down.
        auto speed = detail::read_file(node / "speed");
        std::uint64_t mbps = 0;
        if (speed) {
            mbps = detail::to_u64(*speed).value_or(0);
        }
        out.push_back({.mac = *mac, .speed_mbps = mbps});
        if (out.size() == discovery_limits::nics) {
            break;
        }
    }
    return out;
}

/// Drives, by name.
/// A drive and where it is: its block device's name (`nvme0n1`, `sda`)
/// and, for an NVMe namespace, its controller's (`nvme0`), whose
/// character device takes admin commands. The wipe image works on these.
struct block_drive {
    std::string name;
    std::string nvme_controller;
    discovered_drive drive;
};

[[nodiscard]] inline auto block_drives(const fs::path& root) -> std::vector<block_drive> {
    std::vector<block_drive> out;
    const auto dir = root / "sys/block";
    for (const auto& name : detail::entries(dir)) {
        const auto node = dir / name;
        if (!detail::has_device(node) || name.starts_with("sr")) {
            continue;
        }
        block_drive b;
        b.name = name;
        auto& d = b.drive;
        d.bytes = detail::read_u64(node / "size").value_or(0) * 512;
        if (d.bytes == 0) {
            continue;  // an empty card reader slot, a drive with no medium
        }
        d.rotational = detail::read_u64(node / "queue/rotational").value_or(0) != 0;
        if (auto model = detail::read_file(node / "device/model")) {
            d.model = clean_text(*model);
        }
        if (auto s = detail::read_file(node / "device/serial")) {
            d.serial = clean_text(*s);
        }
        if (d.serial.empty()) {
            if (auto s = detail::read_file(node / "serial")) {
                d.serial = clean_text(*s);
            }
        }
        if (d.serial.empty()) {
            if (auto page = detail::read_file(node / "device/vpd_pg80")) {
                d.serial = vpd_serial(*page);
            }
        }
        if (name.starts_with("nvme")) {
            // /sys/block/nvme0n1/device is the controller, nvme0.
            std::error_code ec;
            const auto ctrl = fs::read_symlink(node / "device", ec);
            if (!ec && ctrl.filename().string().starts_with("nvme")) {
                b.nvme_controller = ctrl.filename().string();
            } else if (const auto n = name.find('n', 4); n != std::string::npos) {
                b.nvme_controller = name.substr(0, n);
            }
        }
        out.push_back(std::move(b));
        if (out.size() == discovery_limits::drives) {
            break;
        }
    }
    return out;
}

[[nodiscard]] inline auto drives(const fs::path& root) -> std::vector<discovered_drive> {
    std::vector<discovered_drive> out;
    for (auto& b : block_drives(root)) {
        out.push_back(std::move(b.drive));
    }
    return out;
}

/// The whole report but the booting MAC and the EK hash, which come from
/// the provisioning file and the TPM.
[[nodiscard]] inline auto read(const fs::path& root) -> discovery_report {
    discovery_report r;
    r.serial = system_serial(root);
    auto c = cpu(root);
    r.cpu_model = std::move(c.model);
    r.cpu_cores = c.cores;
    r.memory_bytes = memory_bytes(root);
    r.nics = nics(root);
    for (const auto& n : r.nics) {
        r.macs.push_back(n.mac);
    }
    r.drives = drives(root);
    return r;
}

}  // namespace kythira::metal::inventory
