// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file discovery_report.hpp
/// @brief The discovery report's shape and encoder, and the provisioning
///        file headers, apart from the registry (task 6b).
///
/// The boot images' init (`image_init.hpp`) builds and sends a report but
/// links nothing of Raft: `discovery.hpp`, which decodes and accepts
/// reports against the registry, includes the registry and with it a
/// future backend, which a static PID 1 has no use for and which the
/// No Folly build leg does not provide to a plain executable. So the
/// parts both sides share live here, and `discovery.hpp` includes this.

#include <kythira/metal/tpm2_wire.hpp>

#include <boost/json.hpp>

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::metal {

using tpm2::bytes;

/// The first line of a role or wipe image's provisioning file (task 5).
inline constexpr std::string_view provisioning_header = "kythira-metal-provisioning 1";
/// The first line of the discovery image's provisioning file.
inline constexpr std::string_view discovery_provisioning_header = "kythira-metal-discovery 1";

/// Bounds on a discovery report.
namespace discovery_limits {
inline constexpr std::size_t text = 128;
inline constexpr std::size_t macs = 16;  ///< registry_limits::macs (discovery.hpp checks)
inline constexpr std::size_t drives = 64;
inline constexpr std::size_t nics = macs;
}  // namespace discovery_limits

struct discovered_drive {
    std::string serial;
    std::string model;
    std::uint64_t bytes = 0;
    /// On the boot path (the drive the image runs from, if any).
    bool boot = false;
    bool rotational = false;

    friend auto operator==(const discovered_drive&, const discovered_drive&) -> bool = default;
};

struct discovered_nic {
    std::string mac;
    std::uint64_t speed_mbps = 0;

    friend auto operator==(const discovered_nic&, const discovered_nic&) -> bool = default;
};

struct discovery_report {
    std::string mac;
    std::vector<std::string> macs;
    std::string serial;
    bytes ek_hash;
    std::string cpu_model;
    std::uint64_t cpu_cores = 0;
    std::uint64_t memory_bytes = 0;
    std::vector<discovered_drive> drives;
    std::vector<discovered_nic> nics;

    friend auto operator==(const discovery_report&, const discovery_report&) -> bool = default;
};

namespace discovery_detail {

[[nodiscard]] inline auto hex(const bytes& b) -> std::string {
    static constexpr std::string_view digits = "0123456789abcdef";
    std::string out;
    out.reserve(b.size() * 2);
    for (const auto c : b) {
        out.push_back(digits[c >> 4U]);
        out.push_back(digits[c & 0xFU]);
    }
    return out;
}

}  // namespace discovery_detail

[[nodiscard]] inline auto encode_discovery_report(const discovery_report& r) -> std::string {
    namespace json = boost::json;
    json::object o;
    o["mac"] = r.mac;
    json::array macs;
    for (const auto& m : r.macs) {
        macs.emplace_back(m);
    }
    o["macs"] = std::move(macs);
    o["serial"] = r.serial;
    o["ek_hash"] = discovery_detail::hex(r.ek_hash);
    o["cpu"] = json::object{{"model", r.cpu_model}, {"cores", r.cpu_cores}};
    o["memory_bytes"] = r.memory_bytes;
    json::array drives;
    for (const auto& d : r.drives) {
        drives.emplace_back(json::object{{"serial", d.serial},
                                         {"model", d.model},
                                         {"bytes", d.bytes},
                                         {"boot", d.boot},
                                         {"rotational", d.rotational}});
    }
    o["drives"] = std::move(drives);
    json::array nics;
    for (const auto& n : r.nics) {
        nics.emplace_back(json::object{{"mac", n.mac}, {"speed_mbps", n.speed_mbps}});
    }
    o["nics"] = std::move(nics);
    return json::serialize(o);
}

}  // namespace kythira::metal
