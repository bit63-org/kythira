// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The wipe image's report (task 12, Requirement 11): what it did to each
// data drive and to the TPM before the host retires.
//
// On each data drive the wipe image destroys the key material first (the
// data is encrypted at rest, so that alone makes it unreadable), then runs
// NVMe Sanitize with crypto erase (block erase where crypto erase is not
// supported, ATA Secure Erase on SATA) and reads the sanitize status back
// (11.2). A drive that could not be sanitized is reported by serial as
// needing physical destruction, and the host still retires with that
// recorded (11.5). The TPM owner hierarchy is cleared last (11.3); a
// report without it fails the wipe step, since a host that keeps its
// TPM's keys has not left with no credentials.
//
// Pure functions of the report, so every registry member judges it the
// same way.

#include <kythira/metal/registry_codec.hpp>

#include <cstdint>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::metal {

/// How a drive was sanitized.
enum class sanitize_method : std::uint8_t {
    /// Nothing ran (no supported command, or the drive refused).
    none = 1,
    /// NVMe Sanitize, crypto erase.
    crypto_erase,
    /// NVMe Sanitize, block erase.
    block_erase,
    /// ATA Secure Erase (enhanced where offered).
    ata_secure_erase,
};
inline constexpr std::uint8_t last_sanitize_method =
    static_cast<std::uint8_t>(sanitize_method::ata_secure_erase);

[[nodiscard]] constexpr auto to_string(sanitize_method m) noexcept -> std::string_view {
    switch (m) {
        case sanitize_method::none:
            return "none";
        case sanitize_method::crypto_erase:
            return "crypto_erase";
        case sanitize_method::block_erase:
            return "block_erase";
        case sanitize_method::ata_secure_erase:
            return "ata_secure_erase";
    }
    return "none";
}

[[nodiscard]] constexpr auto parse_sanitize_method(std::string_view s) noexcept
    -> std::optional<sanitize_method> {
    for (std::uint8_t i = 1; i <= last_sanitize_method; ++i) {
        const auto m = static_cast<sanitize_method>(i);
        if (to_string(m) == s) {
            return m;
        }
    }
    return std::nullopt;
}

struct wiped_drive {
    std::string serial;
    /// The drive's encryption key material was destroyed.
    bool key_destroyed = false;
    sanitize_method method = sanitize_method::none;
    /// The sanitize status read back says it completed.
    bool sanitized = false;
    /// What the drive or the tool said, for the operator.
    std::string detail;

    friend auto operator==(const wiped_drive&, const wiped_drive&) -> bool = default;
};

struct wipe_report {
    std::vector<wiped_drive> drives;
    /// The TPM owner hierarchy was cleared (on an antikythera host, helm
    /// destroyed its secure-element keys).
    bool tpm_cleared = false;

    friend auto operator==(const wipe_report&, const wipe_report&) -> bool = default;
};

namespace wipe_limits {
inline constexpr std::size_t drives = 256;
inline constexpr std::size_t serial = 128;
inline constexpr std::size_t detail = 512;
/// The one-use token the wipe image presents (Requirement 11.4).
inline constexpr std::size_t token = 32;
}  // namespace wipe_limits

/// Why `r` is not a report the registry keeps, or nothing.
[[nodiscard]] inline auto wipe_report_fault(const wipe_report& r) -> std::optional<std::string> {
    if (r.drives.size() > wipe_limits::drives) {
        return "a wipe reports at most 256 drives";
    }
    std::set<std::string> seen;
    for (const auto& d : r.drives) {
        if (d.serial.empty() || d.serial.size() > wipe_limits::serial) {
            return "a drive's serial is 1 to 128 bytes";
        }
        if (d.detail.size() > wipe_limits::detail) {
            return "drive " + d.serial + "'s detail is past 512 bytes";
        }
        if (!seen.insert(d.serial).second) {
            return "drive " + d.serial + " is reported twice";
        }
        if (d.sanitized && d.method == sanitize_method::none) {
            return "drive " + d.serial + " is sanitized by no method";
        }
    }
    return std::nullopt;
}

/// The drives that need physical destruction (Requirement 11.5): any whose
/// sanitize did not complete. A completed sanitize leaves nothing to read
/// whether or not the key was destroyed first, and a destroyed key alone
/// is not enough: the drive's own claim to have destroyed it is not read
/// back the way a sanitize status is.
[[nodiscard]] inline auto drives_to_destroy(const wipe_report& r) -> std::vector<std::string> {
    std::vector<std::string> out;
    for (const auto& d : r.drives) {
        if (!d.sanitized) {
            out.push_back(d.serial);
        }
    }
    return out;
}

/// One line for the step and the event: what the wipe did.
[[nodiscard]] inline auto wipe_summary(const wipe_report& r) -> std::string {
    const auto destroy = drives_to_destroy(r);
    std::string out = std::to_string(r.drives.size() - destroy.size()) + " of " +
                      std::to_string(r.drives.size()) + " drives sanitized";
    if (!destroy.empty()) {
        out += "; for physical destruction:";
        for (const auto& s : destroy) {
            out += " " + s;
        }
    }
    out += r.tpm_cleared ? "; TPM cleared" : "; the TPM owner hierarchy was not cleared";
    return out;
}

inline auto put(registry_codec::writer& w, const wipe_report& r) -> void {
    w.boolean(r.tpm_cleared).u32(static_cast<std::uint32_t>(r.drives.size()));
    for (const auto& d : r.drives) {
        w.str(d.serial)
            .boolean(d.key_destroyed)
            .u8(static_cast<std::uint8_t>(d.method))
            .boolean(d.sanitized)
            .str(d.detail);
    }
}

[[nodiscard]] inline auto get_wipe_report(registry_codec::reader& r) -> wipe_report {
    wipe_report out;
    out.tpm_cleared = r.boolean();
    const auto n = r.count(12, wipe_limits::drives);
    for (std::uint32_t i = 0; i < n; ++i) {
        wiped_drive d;
        d.serial = r.str(wipe_limits::serial);
        d.key_destroyed = r.boolean();
        d.method = r.enumeration<sanitize_method>(1, last_sanitize_method);
        d.sanitized = r.boolean();
        d.detail = r.str(wipe_limits::detail);
        out.drives.push_back(std::move(d));
    }
    return out;
}

}  // namespace kythira::metal
