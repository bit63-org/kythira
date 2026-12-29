// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file akpv_frame.hpp
/// @brief antikythera's provisioning frame ("AKPV"), as metal reads it: in
///        a service VM's init (task 7c-3) and in the data layer, which
///        checks the frame a service VM sends against its host's attested
///        PCR 15 and layout (task 16).

#include <kythira/metal/tpm2_wire.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace kythira::metal {

/// antikythera's provisioning frame (`proto/provisioning.hpp`, "AKPV"): what
/// helm gives hull for one boot of an antikythera host, measured into PCR
/// 15 by hull-init before it reads a byte. hull passes these exact bytes to
/// a service VM as `/kythira/host-provisioning` (AK hull task 12), so the
/// host's PCR 15, which the VM's quote through hull's TPM proxy covers, is
/// the measurement of the file the VM read. Little-endian:
///
///     0x00 magic u32 "AKPV"   0x04 version u16 (1 to 4)
///     0x06 mailbox u8 (0, 1)  0x07 reserved u8 (0)
///     0x08 server_id u64      0x10 boot_epoch u64     0x18 sequence_floor u64
///     version 2: 0x20 cell_id u32, 0x24 reserved u32 (0)
///     version 3: 0x20 cell_id u32, 0x24 layout_length u16 (1-2048),
///                0x26 flags u8 (bit 0: cell_id set), 0x27 reserved u8,
///                0x28 layout: the host's `service-vm` lines, printable
///                ASCII, each ending in '\n', as metal renders them
///     version 4: version 3's head, but layout_length may be 0; then
///                0x28 profile_sha256 [32] (the host's model profile,
///                antikythera host-model-profiles; never all zero) and
///                0x48 layout
///
/// Version 4 is the frame of a host booted with a model profile. Only the
/// frame reaches the VM (the profile follows it in hull's partition, not
/// in the VM's initrd); the VM keeps the digest so what it reports names
/// the profile its host's PCR 15 covers.
/// Decoded as strictly as antikythera does: exact length for the version,
/// reserved bytes and unknown flags zero, a non-zero server and epoch.
struct akpv_frame {
    std::uint16_t version = 0;
    std::uint8_t mailbox = 0;
    std::uint64_t server_id = 0;
    std::uint64_t boot_epoch = 0;
    std::uint64_t sequence_floor = 0;
    std::optional<std::uint32_t> cell_id;
    /// Version 4: the model profile's SHA-256, 32 raw bytes; else empty.
    std::string profile_sha256;
    std::string layout;

    friend auto operator==(const akpv_frame&, const akpv_frame&) -> bool = default;
};

inline constexpr std::uint32_t akpv_magic = 0x5650'4B41;  // "AKPV" as little-endian bytes
inline constexpr std::size_t akpv_v1_size = 0x20;
inline constexpr std::size_t akpv_head_size = 0x28;
inline constexpr std::size_t akpv_v4_head_size = 0x48;
inline constexpr std::size_t akpv_max_layout = 2048;

/// Whether `bytes` starts with the frame's magic (else it is metal's text
/// file, which the QEMU check still hands a VM it plays hull for).
[[nodiscard]] inline auto is_akpv_frame(std::string_view bytes) -> bool {
    return bytes.size() >= 4 && bytes.substr(0, 4) == "AKPV";
}

namespace detail {

inline auto akpv_le(std::string_view b, std::size_t at, std::size_t n) -> std::uint64_t {
    std::uint64_t v = 0;
    for (std::size_t i = 0; i < n; ++i) {
        v |= static_cast<std::uint64_t>(static_cast<unsigned char>(b[at + i])) << (8U * i);
    }
    return v;
}

}  // namespace detail

[[nodiscard]] inline auto decode_akpv_frame(std::string_view b) -> tpm2::decoded<akpv_frame> {
    using result = tpm2::decoded<akpv_frame>;
    if (b.size() < akpv_v1_size) {
        return result::fail("the host's frame is truncated");
    }
    if (detail::akpv_le(b, 0, 4) != akpv_magic) {
        return result::fail("the host's frame has no AKPV magic");
    }
    akpv_frame f;
    f.version = static_cast<std::uint16_t>(detail::akpv_le(b, 4, 2));
    f.mailbox = static_cast<std::uint8_t>(detail::akpv_le(b, 6, 1));
    f.server_id = detail::akpv_le(b, 8, 8);
    f.boot_epoch = detail::akpv_le(b, 0x10, 8);
    f.sequence_floor = detail::akpv_le(b, 0x18, 8);
    std::size_t size = akpv_v1_size;
    if (f.version >= 2 && f.version <= 4) {
        size = f.version == 4 ? akpv_v4_head_size : akpv_head_size;
        if (b.size() < size) {
            return result::fail("the host's frame is truncated");
        }
    } else if (f.version != 1) {
        return result::fail("the host's frame is version " + std::to_string(f.version) +
                            " (1 to 4 are known)");
    }
    bool zero = detail::akpv_le(b, 7, 1) == 0;
    if (f.version == 2) {
        f.cell_id = static_cast<std::uint32_t>(detail::akpv_le(b, 0x20, 4));
        zero = zero && detail::akpv_le(b, 0x24, 4) == 0;
    } else if (f.version == 3 || f.version == 4) {
        const auto cell = static_cast<std::uint32_t>(detail::akpv_le(b, 0x20, 4));
        const auto length = detail::akpv_le(b, 0x24, 2);
        const auto flags = detail::akpv_le(b, 0x26, 1);
        zero = zero && detail::akpv_le(b, 0x27, 1) == 0 && (flags & ~std::uint64_t{1}) == 0;
        if ((flags & 1U) != 0) {
            f.cell_id = cell;
        } else {
            zero = zero && cell == 0;
        }
        // Version 4 may carry no layout: a host with a profile and no
        // service VMs. A VM's own host always has one (service_vm_host).
        if ((length == 0 && f.version == 3) || length > akpv_max_layout) {
            return result::fail("the host's frame has a layout of " + std::to_string(length) +
                                (f.version == 3 ? " bytes (1 to 2048)" : " bytes (0 to 2048)"));
        }
        if (f.version == 4) {
            f.profile_sha256 = std::string(b.substr(akpv_head_size, 32));
            if (std::ranges::all_of(f.profile_sha256, [](char c) { return c == 0; })) {
                return result::fail("the host's frame names an all-zero model profile");
            }
        }
        size += length;
        if (b.size() < size) {
            return result::fail("the host's frame is truncated");
        }
        f.layout =
            std::string(b.substr(f.version == 4 ? akpv_v4_head_size : akpv_head_size, length));
    }
    if (b.size() > size) {
        return result::fail("the host's frame has bytes after its end");
    }
    if (!zero) {
        return result::fail("the host's frame has reserved bits set");
    }
    if (f.server_id == 0 || f.boot_epoch == 0) {
        return result::fail("the host's frame names no server or boot");
    }
    if (f.mailbox > 1) {
        return result::fail("the host's frame has an unknown mailbox transport");
    }
    if (!f.layout.empty()) {
        const bool text = std::ranges::all_of(
            f.layout, [](char c) { return c == '\n' || (c >= 0x20 && c <= 0x7E); });
        if (!text || f.layout.back() != '\n') {
            return result::fail("the host's frame's layout is not lines of text");
        }
    }
    return f;
}

}  // namespace kythira::metal
