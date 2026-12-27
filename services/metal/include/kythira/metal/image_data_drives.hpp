// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file image_data_drives.hpp
/// @brief The host image's data drives and the service's settings
///        (.kiro/specs/metal-host-lifecycle/ task 7b-2b, Requirements 4.4,
///        7.3 and 7.4).
///
/// A storage role (`khold`, `s3_storage`) runs its node "with data on the
/// local drives" from an image that has no writable root of its own: the
/// machine netboots, so every block drive it has is a data drive. Before it
/// starts the service the init:
///
/// - orders the drives by serial (then kernel name), so drive N is the same
///   drive at every boot whatever order the kernel found them in;
/// - formats a drive with ext4 only when it holds no ext4 file system
///   (the magic 0xEF53 at byte 1080). A role change wipes the drives first
///   (Requirement 7.2), so a new role meets blank drives; an image upgrade
///   with the same role finds its file systems and keeps them
///   (Requirement 7.3). A drive that has a file system but will not mount
///   stops the boot instead of being formatted again, because formatting
///   would turn a fault into lost data;
/// - mounts each at `/var/lib/kythira/drive<N>` (nosuid, nodev, noexec).
///
/// The service's settings come from two places: the image's own
/// `/etc/kythira/service.env` (`KEY=VALUE` lines, measured into PCR 11 with
/// the rest of the UKI, for what is the same on every host of the image:
/// controller keys, ports, peers by name), then what the init knows of this
/// host, which wins: its id, its drives, and its TLS identity in the names
/// the role's node reads (`KYTHIRA_NODE_*` for khold, `KYTHIRA_S3_*` for
/// S3's blob store).
///
/// Pure where it can be, with the device operations passed in, so the unit
/// tests run it against scripted drives. Image-side rules: no
/// `std::expected`, nothing of the registry.

#include <kythira/metal/hardware_inventory.hpp>
#include <kythira/metal/tpm2_wire.hpp>

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::metal::image_drives {

using tpm2::decoded;
namespace fs = std::filesystem;

/// Where the image mounts its data drives.
inline constexpr std::string_view mount_base = "/var/lib/kythira";
/// The image's per-image service settings.
inline constexpr std::string_view service_env_path = "/etc/kythira/service.env";
/// Where the image keeps mke2fs.
inline constexpr std::string_view mkfs_path = "/usr/sbin/mke2fs";
/// The label every data file system is made with.
inline constexpr std::string_view label = "kythira-data";
/// ext4's superblock magic and where it sits on the device.
inline constexpr std::uint64_t ext4_magic_offset = 1024 + 0x38;

/// One data drive: its kernel name, serial, device node and mount point.
struct data_drive {
    std::string name;
    std::string serial;
    fs::path device;
    fs::path mount;
};

/// The data drives of `drives`, ordered by serial and then name, with
/// their device nodes under `dev` and mount points under `base`.
[[nodiscard]] inline auto plan(std::vector<inventory::block_drive> drives,
                               const fs::path& dev = "/dev",
                               const fs::path& base = fs::path(mount_base))
    -> std::vector<data_drive> {
    std::sort(drives.begin(), drives.end(), [](const auto& a, const auto& b) {
        return a.drive.serial != b.drive.serial ? a.drive.serial < b.drive.serial : a.name < b.name;
    });
    std::vector<data_drive> out;
    for (std::size_t i = 0; i < drives.size(); ++i) {
        out.push_back({drives[i].name, drives[i].drive.serial, dev / drives[i].name,
                       base / ("drive" + std::to_string(i))});
    }
    return out;
}

/// Whether the two bytes at `ext4_magic_offset` are ext4's magic.
[[nodiscard]] inline auto is_ext4_magic(std::uint8_t lo, std::uint8_t hi) -> bool {
    return lo == 0x53 && hi == 0xEF;
}

/// The arguments mke2fs is run with: ext4, no reserved blocks (no root
/// user writes here but the node), the label, lazy table initialization so
/// a large drive is ready in seconds, and no discard (a wiped drive is
/// already discarded, and a discard of a large one can take minutes).
[[nodiscard]] inline auto mkfs_arguments(const fs::path& device) -> std::vector<std::string> {
    return {std::string(mkfs_path),
            "-q",
            "-F",
            "-t",
            "ext4",
            "-m",
            "0",
            "-L",
            std::string(label),
            "-E",
            "lazy_itable_init=1,lazy_journal_init=1,nodiscard",
            device.string()};
}

/// What preparing the drives does to the machine, passed in so the tests
/// script it.
struct operations {
    /// The two bytes at `ext4_magic_offset` of a device, or why not.
    std::function<decoded<std::pair<std::uint8_t, std::uint8_t>>(const fs::path&)> read_magic;
    /// Runs mke2fs with `arguments`; its exit status, or why it did not run.
    std::function<decoded<int>(const std::vector<std::string>& arguments)> run;
    /// Mounts `device` as ext4 at `mount`, creating it; empty or why not.
    std::function<std::string(const fs::path& device, const fs::path& mount)> mount;
};

/// What became of one drive.
struct prepared {
    data_drive drive;
    bool formatted = false;
};

/// Formats what has no file system and mounts every drive, in order;
/// stops at the first drive that cannot be made ready.
[[nodiscard]] inline auto prepare(const std::vector<data_drive>& drives, const operations& ops)
    -> decoded<std::vector<prepared>> {
    using result = decoded<std::vector<prepared>>;
    std::vector<prepared> out;
    for (const auto& d : drives) {
        auto magic = ops.read_magic(d.device);
        if (!magic.ok()) {
            return result::fail("drive " + d.serial + " (" + d.name + "): " + magic.error());
        }
        prepared p{d, false};
        if (!is_ext4_magic(magic->first, magic->second)) {
            auto status = ops.run(mkfs_arguments(d.device));
            if (!status.ok()) {
                return result::fail("drive " + d.serial + " (" + d.name +
                                    "): cannot run mke2fs: " + status.error());
            }
            if (*status != 0) {
                return result::fail("drive " + d.serial + " (" + d.name + "): mke2fs exited " +
                                    std::to_string(*status));
            }
            p.formatted = true;
        }
        if (auto why = ops.mount(d.device, d.mount); !why.empty()) {
            // A file system that was there and will not mount is not
            // formatted again: that would turn a fault into lost data.
            return result::fail("drive " + d.serial + " (" + d.name + "): " + why);
        }
        out.push_back(std::move(p));
    }
    return out;
}

/// The two magic bytes of the device at `path`, read directly.
[[nodiscard]] inline auto read_device_magic(const fs::path& path)
    -> decoded<std::pair<std::uint8_t, std::uint8_t>> {
    using result = decoded<std::pair<std::uint8_t, std::uint8_t>>;
    std::ifstream f(path, std::ios::binary);
    if (!f) {
        return result::fail("cannot open " + path.string());
    }
    f.seekg(static_cast<std::streamoff>(ext4_magic_offset));
    char b[2] = {};
    if (!f.read(b, 2)) {
        return result::fail("cannot read " + path.string());
    }
    return std::pair{static_cast<std::uint8_t>(b[0]), static_cast<std::uint8_t>(b[1])};
}

// ---- the service's settings --------------------------------------------------------

/// The `KEY=VALUE` lines of an image's service.env: blank lines and `#`
/// comments skipped; a line that is neither, a key that is not
/// `[A-Z_][A-Z0-9_]*`, or a key given twice is refused, so a typo fails
/// the image's own boot test rather than starting a misconfigured node.
[[nodiscard]] inline auto parse_service_env(std::string_view text)
    -> decoded<std::vector<std::pair<std::string, std::string>>> {
    using result = decoded<std::vector<std::pair<std::string, std::string>>>;
    std::vector<std::pair<std::string, std::string>> out;
    std::size_t at = 0;
    int line_no = 0;
    while (at < text.size()) {
        const auto nl = text.find('\n', at);
        auto line = text.substr(at, nl == std::string_view::npos ? text.size() - at : nl - at);
        at = nl == std::string_view::npos ? text.size() : nl + 1;
        ++line_no;
        if (line.empty() || line.front() == '#') {
            continue;
        }
        const auto eq = line.find('=');
        if (eq == std::string_view::npos || eq == 0) {
            return result::fail("service.env line " + std::to_string(line_no) +
                                ": expected KEY=VALUE");
        }
        const auto key = line.substr(0, eq);
        for (std::size_t i = 0; i < key.size(); ++i) {
            const char c = key[i];
            const bool ok = c == '_' || (c >= 'A' && c <= 'Z') || (i > 0 && c >= '0' && c <= '9');
            if (!ok) {
                return result::fail("service.env line " + std::to_string(line_no) + ": '" +
                                    std::string(key) + "' is not a variable name");
            }
        }
        for (const auto& [k, _] : out) {
            if (k == key) {
                return result::fail("service.env line " + std::to_string(line_no) + ": " +
                                    std::string(key) + " is set twice");
            }
        }
        out.emplace_back(std::string(key), std::string(line.substr(eq + 1)));
    }
    return out;
}

/// What the init knows of this host that the role's node reads.
struct host_facts {
    std::uint64_t host_id = 0;
    std::string role;
    std::string state_dir;
    std::vector<fs::path> mounts;
};

/// The settings the init gives the role's node, beside the TLS identity
/// (`image_init::service_environment`): the host id as the node id, the
/// first drive as its data directory (a tmpfs directory under the state
/// directory when there is none), every drive to khold, and S3's own
/// names for the same things.
[[nodiscard]] inline auto role_environment(const host_facts& h)
    -> std::vector<std::pair<std::string, std::string>> {
    std::string drives;
    for (const auto& m : h.mounts) {
        drives += (drives.empty() ? "" : ",") + m.string();
    }
    const std::string data = h.mounts.empty() ? h.state_dir + "/data" : h.mounts.front().string();
    const std::string id = std::to_string(h.host_id);
    std::vector<std::pair<std::string, std::string>> out = {
        {"KYTHIRA_METAL_DATA_DRIVES", drives},
        {"KYTHIRA_NODE_ID", id},
        {"KYTHIRA_NODE_DATA_DIR", data},
    };
    if (h.role == "khold" && !drives.empty()) {
        out.emplace_back("KYTHIRA_KHOLD_DRIVES", drives);
    }
    if (h.role == "s3_storage") {
        const std::string dir = h.state_dir;
        out.emplace_back("KYTHIRA_S3_NODE_ID", id);
        out.emplace_back("KYTHIRA_S3_DATA_DIR", data);
        out.emplace_back("KYTHIRA_S3_TLS_CERT", dir + "/node.pem");
        out.emplace_back("KYTHIRA_S3_TLS_KEY", dir + "/tls.key");
        out.emplace_back("KYTHIRA_S3_INTERNAL_TLS_CERT", dir + "/node.pem");
        out.emplace_back("KYTHIRA_S3_INTERNAL_TLS_KEY", dir + "/tls.key");
        out.emplace_back("KYTHIRA_S3_INTERNAL_TLS_CA", dir + "/chain.pem");
    }
    return out;
}

/// `image` (service.env) under `host` (the init's): one value per name,
/// the host's winning, in a stable order.
[[nodiscard]] inline auto merge_environment(
    const std::vector<std::pair<std::string, std::string>>& image,
    const std::vector<std::pair<std::string, std::string>>& host)
    -> std::vector<std::pair<std::string, std::string>> {
    std::map<std::string, std::string> all(image.begin(), image.end());
    for (const auto& [k, v] : host) {
        all[k] = v;
    }
    return {all.begin(), all.end()};
}

}  // namespace kythira::metal::image_drives
