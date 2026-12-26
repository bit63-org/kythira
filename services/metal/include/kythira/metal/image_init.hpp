// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file image_init.hpp
/// @brief What a Kythira boot image's init does, apart from the machine
///        (.kiro/specs/metal-host-lifecycle/ task 6b; tasks 7 and 12c add
///        the host and wipe images' steps).
///
/// The init (`cmd/metal_image/main.cpp`, `kythira-metal-image`) is PID 1
/// of a signed UKI. iPXE fetches the provisioning file as the systemd
/// credential beside the UKI, which systemd-stub packs into the root as
/// `/.extra/credentials/provisioning.cred` (boot_layer.hpp, task 6b-2).
/// Before a byte of it is read the init extends PCR 15 with its SHA-256
/// (`measure_provisioning`): the quote at enrollment covers the file, and
/// a file the TPM never saw is one the boot node could change unnoticed.
/// A machine with no TPM skips the measurement and reports no EK hash; the
/// data layer then decides (enrollment windows, Requirement 6.9).
///
/// The discovery image (`kythira-metal-discovery 1`) then reads the
/// machine (hardware_inventory.hpp), adds the EK hash, POSTs the report to
/// its boot node's `/v1/discovery` and powers off. A refused report (4xx)
/// is not sent again; a 503 or a failed connection is, `discovery_attempts`
/// times with a growing pause, and the machine powers off either way: it
/// netboots discovery again next time it is powered.

#include <kythira/metal/discovery_report.hpp>
#include <kythira/metal/enrollment.hpp>
#include <kythira/metal/hardware_inventory.hpp>
#include <kythira/metal/host_tpm.hpp>
#include <kythira/metal/image_https.hpp>
#include <kythira/metal/tpm2_crypto.hpp>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <functional>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::metal::image_init {

/// What a discovery provisioning file says.
struct discovery_provisioning {
    std::string mac;
    std::string boot_node;
    std::string boot_url;
};

/// Strict: the header first, each of `mac`, `boot_node` and `boot_url`
/// exactly once, nothing else, every line ended.
[[nodiscard]] inline auto parse_discovery_provisioning(std::string_view text)
    -> tpm2::decoded<discovery_provisioning> {
    if (!text.ends_with('\n')) {
        return tpm2::failed("the provisioning file does not end with a newline");
    }
    std::vector<std::string_view> lines;
    for (std::size_t at = 0; at < text.size();) {
        const auto eol = text.find('\n', at);
        lines.push_back(text.substr(at, eol - at));
        at = eol + 1;
    }
    if (lines.empty() || lines.front() != discovery_provisioning_header) {
        return tpm2::failed("not a discovery provisioning file (header \"" +
                            std::string(discovery_provisioning_header) + "\")");
    }
    discovery_provisioning out;
    for (std::size_t i = 1; i < lines.size(); ++i) {
        const auto line = lines[i];
        const auto space = line.find(' ');
        if (space == std::string_view::npos) {
            return tpm2::failed("line " + std::to_string(i + 1) + " has no value");
        }
        const auto key = line.substr(0, space);
        const auto value = std::string(line.substr(space + 1));
        std::string* slot = nullptr;
        if (key == "mac") {
            slot = &out.mac;
        } else if (key == "boot_node") {
            slot = &out.boot_node;
        } else if (key == "boot_url") {
            slot = &out.boot_url;
        } else {
            return tpm2::failed("unknown key \"" + std::string(key) + "\"");
        }
        if (!slot->empty()) {
            return tpm2::failed("\"" + std::string(key) + "\" given twice");
        }
        if (value.empty()) {
            return tpm2::failed("\"" + std::string(key) + "\" is empty");
        }
        *slot = value;
    }
    if (out.mac.empty() || out.boot_node.empty() || out.boot_url.empty()) {
        return tpm2::failed("the file lacks mac, boot_node or boot_url");
    }
    if (detail::canonical_mac(out.mac) != out.mac) {
        return tpm2::failed("mac " + out.mac + " is not a canonical MAC address");
    }
    if (auto u = image_https::parse_url(out.boot_url); !u) {
        return tpm2::failed(u.error());
    }
    return out;
}

/// Extends PCR 15 with the file's SHA-256 and returns that digest.
[[nodiscard]] inline auto measure_provisioning(const host_tpm::transport& tpm,
                                               std::string_view file)
    -> tpm2::decoded<tpm2::bytes> {
    const auto* p = reinterpret_cast<const std::uint8_t*>(file.data());
    auto digest = tpm2::digest(tpm2::alg::sha256, tpm2::byte_view(p, file.size()));
    if (auto r = host_tpm::extend(tpm, provisioning_pcr, digest); !r.ok()) {
        return tpm2::decoded<tpm2::bytes>::fail(r.error());
    }
    return digest;
}

/// The report for this machine: the inventory, the booting MAC (listed
/// in `macs` even when sysfs did not show that interface) and the EK hash.
[[nodiscard]] inline auto discovery_report_for(discovery_report inventory, const std::string& mac,
                                               const tpm2::bytes& ek_hash) -> discovery_report {
    inventory.mac = mac;
    if (std::ranges::find(inventory.macs, mac) == inventory.macs.end()) {
        if (inventory.macs.size() == discovery_limits::macs) {
            inventory.macs.pop_back();
        }
        inventory.macs.push_back(mac);
    }
    inventory.ek_hash = ek_hash;
    return inventory;
}

inline constexpr int discovery_attempts = 6;

/// How a report went: the last status (0 for no answer) and what to log.
struct posted {
    bool accepted = false;
    int status = 0;
    std::string detail;
    int attempts = 0;
};

using sender = std::function<tpm2::decoded<image_https::response>(std::string_view url,
                                                                  const image_https::request&)>;
using sleeper = std::function<void(std::chrono::seconds)>;

/// POSTs `report` to `boot_url`'s `/v1/discovery`, retrying what may
/// succeed later (no answer, 5xx) with pauses of 2, 4, 8 ... seconds.
[[nodiscard]] inline auto post_discovery(const discovery_report& report, std::string_view boot_url,
                                         const sender& send, const sleeper& sleep,
                                         int attempts = discovery_attempts) -> posted {
    image_https::request req;
    req.body = encode_discovery_report(report);
    const auto url = std::string(boot_url) + "/v1/discovery";
    posted out;
    for (int i = 0; i < attempts; ++i) {
        if (i > 0) {
            sleep(std::chrono::seconds(2LL << (i - 1)));
        }
        out.attempts = i + 1;
        auto r = send(url, req);
        if (!r) {
            out.status = 0;
            out.detail = r.error();
            continue;
        }
        out.status = r->status;
        out.detail = r->body;
        if (r->status >= 200 && r->status < 300) {
            out.accepted = true;
            return out;
        }
        if (r->status < 500) {
            return out;  // refused: the same report would be refused again
        }
    }
    return out;
}

}  // namespace kythira::metal::image_init
