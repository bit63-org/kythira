// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file image_boot_cache.hpp
/// @brief A Kythira host image's last-known-good copy of itself
///        (.kiro/specs/az-cold-start/ task 4, Requirements 4.1-4.4; it
///        amends metal-host-lifecycle Requirement 4).
///
/// A host that netboots every time needs the boot layer and S3 to come
/// back first after a power outage, and a whole zone downloads every image
/// at once. So a host keeps the image it last booted and passed with,
/// beside the one before it, in a boot-cache partition of its first data
/// drive (by serial, `image_data_drives.hpp`):
///
/// - The drive gets a GPT with two partitions when the init first finds it
///   blank (no partition table, no file system; a wiped drive): `kythira-boot-cache` (an EFI system
///   partition of `cache_bytes`, FAT32) and `kythira-data` (the rest, the data file system a
///   storage role used to put on the whole drive). A drive that already holds a whole-drive ext4
///   file system or another partition table is left alone, and that host keeps netbooting until its
///   next wipe; a drive with no other use (any role but khold and S3) still takes the partition.
/// - The partition holds signed images and nothing else that runs: the
///   LKG UKI as `\EFI\BOOT\BOOTX64.EFI`, the firmware's removable-media
///   path, with the provisioning file it was booted with beside it as
///   systemd-stub reads it (`BOOTX64.EFI.extra.d/provisioning.cred`) and a
///   marker credential (`boot-cache.cred`) that tells the init where it
///   came from; and under `kythira/` the record of each copy (`lkg`), the
///   certificate it enrolled with and its keys' unique values sealed in
///   the TPM to the boot's PCRs 7, 11 and 15. `kythira/previous/` keeps
///   the copy before. It is not an operating system install: there is no
///   writable root, and nothing on it runs unmeasured.
/// - The host's boot order puts this partition before the network. Every
///   boot the metal workflow plans (provision, reprovision, wipe) sets a
///   one-time network boot through the BMC, so it netboots regardless; an
///   unplanned power-on (an outage, a crash) boots the cached copy.
///
/// Promotion (Requirement 4.3): after the image enrolled with a quote over
/// its PCRs and its self-checks were taken, the init asks its boot node
/// what it should be booting (`GET /v1/lkg?host=<id>`). When that is the
/// image and provisioning file it booted, it writes them to the cache
/// (fetching the image's bytes when it netbooted, checked against their
/// digest), moving a different image's copy to `previous/`, and seals the
/// keys of this enrollment. A host that cannot pass never becomes the LKG.
///
/// A cached boot (Requirement 4.2): the init asks its boot node the same
/// question for up to `answer_budget` (30 s). The same image and file:
/// it enrolls and runs as a netbooted host would. A rollback to the image
/// in `previous/`: it swaps the copies, writes the new provisioning file
/// and reboots into it without downloading anything. Anything else (a new
/// image, a wipe, a host that must not boot): it moves the copy to
/// `previous/`, which leaves no `BOOTX64.EFI`, and reboots, so the
/// firmware netboots. No answer: the boot layer is down, as after a
/// zone outage, and the init unseals its keys, writes the certificate it
/// last enrolled with and starts the service without posting self-checks
/// (they passed when the copy was promoted). If the keys do not unseal
/// (the PCRs differ: new firmware policy, a different file) it waits for
/// the boot node instead.
///
/// Image-side rules, as image_init.hpp: no `std::expected`, nothing of the
/// registry. The disk layout, the record, the decision and the file moves
/// are pure or take a directory, so the unit tests run them in a
/// temporary one; the TPM half speaks raw commands, tested against swtpm.

#include <kythira/metal/discovery_report.hpp>
#include <kythira/metal/enrollment_json.hpp>
#include <kythira/metal/host_attestation.hpp>
#include <kythira/metal/host_tpm.hpp>
#include <kythira/metal/tpm2_crypto.hpp>
#include <kythira/metal/tpm2_wire.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace kythira::metal::boot_cache {

using tpm2::byte_view;
using tpm2::bytes;
using tpm2::decoded;
namespace fs = std::filesystem;

// ---- the drive ---------------------------------------------------------------------

/// The partitions' GPT names.
inline constexpr std::string_view cache_partition_name = "kythira-boot-cache";
inline constexpr std::string_view data_partition_name = "kythira-data";
/// The cache partition's size: two images of up to 512 MiB.
inline constexpr std::uint64_t cache_bytes = std::uint64_t{1} << 30U;
/// Partitions start on 1 MiB boundaries.
inline constexpr std::uint64_t alignment_bytes = std::uint64_t{1} << 20U;
/// The FAT label mkfs.fat gives the cache.
inline constexpr std::string_view fat_label = "KYTHIRALKG";
/// Where the image keeps mkfs.fat, and where the init mounts the cache.
inline constexpr std::string_view mkfat_path = "/usr/sbin/mkfs.fat";
inline constexpr std::string_view mount_point = "/run/kythira/boot-cache";

/// A GUID in its on-disk (mixed-endian) form.
using guid = std::array<std::uint8_t, 16>;

/// `C12A7328-F81F-11D2-BA4B-00A0C93EC93B`, the EFI system partition.
inline constexpr guid esp_type = {0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11,
                                  0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B};
/// `0FC63DAF-8483-4772-8E79-3D69D8477DE4`, Linux file system data.
inline constexpr guid linux_data_type = {0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47,
                                         0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4};

/// CRC-32 (IEEE 802.3, reflected), as GPT checksums its header and
/// entries.
[[nodiscard]] inline auto crc32(byte_view data) -> std::uint32_t {
    std::uint32_t c = 0xFFFFFFFFU;
    for (const auto b : data) {
        c ^= b;
        for (int k = 0; k < 8; ++k) {
            c = (c >> 1U) ^ (0xEDB88320U & (0U - (c & 1U)));
        }
    }
    return ~c;
}

/// The bytes to write to a drive of `sectors` logical sectors of
/// `sector_bytes` for the two-partition layout: `head` at sector 0 (the
/// protective MBR, the primary header and entries) and `tail` ending at
/// the last sector (the backup entries and header). GUIDs are the
/// caller's, random on a machine and fixed in the tests.
struct gpt_image {
    bytes head;
    bytes tail;
    std::uint64_t tail_sector = 0;
    /// Each partition's first and last sector.
    std::pair<std::uint64_t, std::uint64_t> cache;
    std::pair<std::uint64_t, std::uint64_t> data;
};

/// The GPT entry array: 128 entries of 128 bytes.
inline constexpr std::uint32_t gpt_entries = 128;
inline constexpr std::uint32_t gpt_entry_bytes = 128;

namespace detail {

inline void put_le(bytes& out, std::size_t at, std::uint64_t v, int n) {
    for (int i = 0; i < n; ++i) {
        out.at(at + static_cast<std::size_t>(i)) = static_cast<std::uint8_t>(v >> (8U * i));
    }
}

[[nodiscard]] inline auto get_le(byte_view in, std::size_t at, int n) -> std::uint64_t {
    std::uint64_t v = 0;
    for (int i = 0; i < n; ++i) {
        v |= std::uint64_t{in[at + static_cast<std::size_t>(i)]} << (8U * i);
    }
    return v;
}

inline void put_name(bytes& out, std::size_t at, std::string_view name) {
    for (std::size_t i = 0; i < name.size() && i < 36; ++i) {
        out.at(at + (2 * i)) = static_cast<std::uint8_t>(name[i]);
    }
}

[[nodiscard]] inline auto get_name(byte_view in, std::size_t at) -> std::string {
    std::string out;
    for (std::size_t i = 0; i < 36; ++i) {
        const auto lo = in[at + (2 * i)];
        const auto hi = in[at + (2 * i) + 1];
        if (lo == 0 && hi == 0) {
            break;
        }
        out += hi == 0 && lo < 0x80 ? static_cast<char>(lo) : '?';
    }
    return out;
}

[[nodiscard]] inline auto header(std::uint64_t self, std::uint64_t other, std::uint64_t first,
                                 std::uint64_t last, const guid& disk, std::uint64_t entries_at,
                                 std::uint32_t entries_crc, std::uint32_t sector_bytes) -> bytes {
    bytes h(sector_bytes, 0);
    const std::string_view sig = "EFI PART";
    std::copy(sig.begin(), sig.end(), h.begin());
    put_le(h, 8, 0x00010000U, 4);
    put_le(h, 12, 92, 4);
    put_le(h, 24, self, 8);
    put_le(h, 32, other, 8);
    put_le(h, 40, first, 8);
    put_le(h, 48, last, 8);
    std::copy(disk.begin(), disk.end(), h.begin() + 56);
    put_le(h, 72, entries_at, 8);
    put_le(h, 80, gpt_entries, 4);
    put_le(h, 84, gpt_entry_bytes, 4);
    put_le(h, 88, entries_crc, 4);
    put_le(h, 16, crc32(byte_view(h).first(92)), 4);
    return h;
}

}  // namespace detail

/// The layout for a drive of `sectors` sectors of `sector_bytes` (512 or
/// 4096), or why it does not fit: a drive must hold the cache and at
/// least as much again for data.
[[nodiscard]] inline auto gpt_layout(std::uint64_t sectors, std::uint32_t sector_bytes,
                                     const guid& disk, const guid& cache_part,
                                     const guid& data_part) -> decoded<gpt_image> {
    using result = decoded<gpt_image>;
    if (sector_bytes != 512 && sector_bytes != 4096) {
        return result::fail("a logical sector of " + std::to_string(sector_bytes) +
                            " bytes (only 512 and 4096 are supported)");
    }
    const std::uint64_t entry_sectors = (gpt_entries * gpt_entry_bytes) / sector_bytes;
    const std::uint64_t align = alignment_bytes / sector_bytes;
    const std::uint64_t cache_sectors = cache_bytes / sector_bytes;
    if (sectors < (2 * cache_sectors) + (3 * align)) {
        return result::fail("the drive is smaller than twice the boot cache");
    }
    const std::uint64_t last = sectors - 1;
    const std::uint64_t first_usable = 2 + entry_sectors;
    const std::uint64_t last_usable = last - 1 - entry_sectors;
    gpt_image out;
    out.cache = {align, align + cache_sectors - 1};
    const std::uint64_t data_first = align + cache_sectors;
    const std::uint64_t data_last = ((last_usable + 1) / align * align) - 1;
    out.data = {data_first, data_last};

    bytes entries(static_cast<std::size_t>(gpt_entries) * gpt_entry_bytes, 0);
    const auto entry = [&](std::size_t i, const guid& type, const guid& id,
                           std::pair<std::uint64_t, std::uint64_t> span, std::string_view name) {
        const std::size_t at = i * gpt_entry_bytes;
        std::copy(type.begin(), type.end(), entries.begin() + static_cast<std::ptrdiff_t>(at));
        std::copy(id.begin(), id.end(), entries.begin() + static_cast<std::ptrdiff_t>(at + 16));
        detail::put_le(entries, at + 32, span.first, 8);
        detail::put_le(entries, at + 40, span.second, 8);
        detail::put_name(entries, at + 56, name);
    };
    entry(0, esp_type, cache_part, out.cache, cache_partition_name);
    entry(1, linux_data_type, data_part, out.data, data_partition_name);
    const auto entries_crc = crc32(entries);

    bytes mbr(sector_bytes, 0);
    mbr[446 + 1] = 0x00;
    mbr[446 + 2] = 0x02;  // CHS of LBA 1
    mbr[446 + 4] = 0xEE;  // GPT protective
    mbr[446 + 5] = 0xFF;
    mbr[446 + 6] = 0xFF;
    mbr[446 + 7] = 0xFF;
    detail::put_le(mbr, 446 + 8, 1, 4);
    detail::put_le(mbr, 446 + 12, std::min<std::uint64_t>(last, 0xFFFFFFFFU), 4);
    mbr[510] = 0x55;
    mbr[511] = 0xAA;

    out.head = mbr;
    const auto primary =
        detail::header(1, last, first_usable, last_usable, disk, 2, entries_crc, sector_bytes);
    out.head.insert(out.head.end(), primary.begin(), primary.end());
    out.head.insert(out.head.end(), entries.begin(), entries.end());

    const std::uint64_t backup_entries = last - entry_sectors;
    out.tail = entries;
    const auto backup = detail::header(last, 1, first_usable, last_usable, disk, backup_entries,
                                       entries_crc, sector_bytes);
    out.tail.insert(out.tail.end(), backup.begin(), backup.end());
    out.tail_sector = backup_entries;
    return out;
}

/// What the first data drive holds, from its first `head_bytes(sector)`
/// bytes.
enum class drive_kind : std::uint8_t {
    /// No partition table and no file system the image knows: it may lay
    /// the drive out.
    blank,
    /// A partition table that is not this file's (an MBR signature or
    /// another GPT): never laid out, so a drive the image did not make is
    /// not repartitioned for a cache.
    foreign,
    /// A whole-drive ext4 file system, the layout before the boot cache:
    /// kept, so the host keeps netbooting.
    whole_ext4,
    /// This file's two partitions.
    boot_cache,
};

/// How much of the drive `classify` reads: the MBR, the header and the
/// first two entries.
[[nodiscard]] constexpr auto head_bytes(std::uint32_t sector_bytes) -> std::size_t {
    return (std::size_t{2} * sector_bytes) + (std::size_t{2} * gpt_entry_bytes);
}

/// The kind of drive whose first bytes are `head`. Only a GPT whose
/// header checksums and whose first two entries are this file's names and
/// types counts as a boot-cache drive; ext4's magic where a whole-drive
/// file system has it is `whole_ext4`; any other partition table is
/// `foreign`; the rest is `blank`.
[[nodiscard]] inline auto classify(byte_view head, std::uint32_t sector_bytes) -> drive_kind {
    if (head.size() >= 1082 && head[1080] == 0x53 && head[1081] == 0xEF) {
        return drive_kind::whole_ext4;
    }
    const bool mbr = head.size() >= 512 && head[510] == 0x55 && head[511] == 0xAA;
    if (head.size() < head_bytes(sector_bytes)) {
        return mbr ? drive_kind::foreign : drive_kind::blank;
    }
    const auto h = head.subspan(sector_bytes, 92);
    if (std::string_view(reinterpret_cast<const char*>(h.data()), 8) != "EFI PART") {
        return mbr ? drive_kind::foreign : drive_kind::blank;
    }
    if (detail::get_le(h, 12, 4) != 92 || detail::get_le(h, 72, 8) != 2) {
        return drive_kind::foreign;
    }
    bytes copy(h.begin(), h.end());
    detail::put_le(copy, 16, 0, 4);
    if (crc32(copy) != detail::get_le(h, 16, 4)) {
        return drive_kind::foreign;
    }
    const auto e = head.subspan(std::size_t{2} * sector_bytes);
    const auto is = [&](std::size_t i, const guid& type, std::string_view name) {
        const auto at = i * gpt_entry_bytes;
        return std::equal(type.begin(), type.end(), e.begin() + static_cast<std::ptrdiff_t>(at)) &&
               detail::get_name(e, at + 56) == name;
    };
    return is(0, esp_type, cache_partition_name) && is(1, linux_data_type, data_partition_name)
               ? drive_kind::boot_cache
               : drive_kind::foreign;
}

/// The device node of partition `n` of `drive` (`/dev/nvme0n1` ->
/// `/dev/nvme0n1p1`, `/dev/sda` -> `/dev/sda1`), as the kernel names it.
[[nodiscard]] inline auto partition_device(const fs::path& drive, int n) -> fs::path {
    const auto name = drive.filename().string();
    const bool digit = !name.empty() && name.back() >= '0' && name.back() <= '9';
    return drive.parent_path() / (name + (digit ? "p" : "") + std::to_string(n));
}

/// The arguments mkfs.fat is run with on the cache partition.
[[nodiscard]] inline auto mkfat_arguments(const fs::path& device) -> std::vector<std::string> {
    return {std::string(mkfat_path), "-F", "32", "-n", std::string(fat_label), device.string()};
}

// ---- the cache's files --------------------------------------------------------------

/// Where firmware looks on a removable or unlisted ESP, and the
/// credentials systemd-stub picks up beside it.
inline constexpr std::string_view loader_path = "EFI/BOOT/BOOTX64.EFI";
inline constexpr std::string_view credentials_dir = "EFI/BOOT/BOOTX64.EFI.extra.d";
inline constexpr std::string_view provisioning_credential = "provisioning.cred";
/// The credential that marks a boot from the cache, and where the init
/// finds it.
inline constexpr std::string_view marker_credential = "boot-cache.cred";
inline constexpr std::string_view marker_text = "kythira-metal-boot-cache 1\n";
inline constexpr std::string_view marker_path = "/.extra/credentials/boot-cache.cred";
/// The records: `kythira/` for the current copy, `kythira/previous/` for
/// the one before (its image and provisioning file there too).
inline constexpr std::string_view current_dir = "kythira";
inline constexpr std::string_view previous_dir = "kythira/previous";
inline constexpr std::string_view record_header = "kythira-metal-lkg 1";

/// What one copy is: whose, which image (SHA-256 of the UKI's bytes, as
/// the boot layer names it) and which provisioning file (its SHA-256),
/// and when its certificate ends.
struct record {
    std::uint64_t host_id = 0;
    bytes image;
    bytes provisioning;
    std::string not_after;

    friend auto operator==(const record&, const record&) -> bool = default;
};

[[nodiscard]] inline auto render_record(const record& r) -> std::string {
    return std::string(record_header) + "\nhost_id " + std::to_string(r.host_id) + "\nimage " +
           discovery_detail::hex(r.image) + "\nprovisioning " +
           discovery_detail::hex(r.provisioning) + "\nnot_after " + r.not_after + "\n";
}

namespace detail {

[[nodiscard]] inline auto unhex32(std::string_view s) -> std::optional<bytes> {
    if (s.size() != 64) {
        return std::nullopt;
    }
    bytes out;
    for (std::size_t i = 0; i < 64; i += 2) {
        std::uint8_t v = 0;
        const auto [p, ec] = std::from_chars(s.data() + i, s.data() + i + 2, v, 16);
        if (ec != std::errc() || p != s.data() + i + 2) {
            return std::nullopt;
        }
        out.push_back(v);
    }
    return out;
}

}  // namespace detail

/// Strict: the header, then `host_id`, `image`, `provisioning` and
/// `not_after` once each in that order, every line ended. The partition
/// is FAT, which anyone with the drive can write, so a record is only a
/// hint: what it names is checked against the boot node or the TPM before
/// anything trusts it.
[[nodiscard]] inline auto parse_record(std::string_view text) -> decoded<record> {
    record out;
    std::size_t at = 0;
    const auto line = [&]() -> std::optional<std::string_view> {
        const auto nl = text.find('\n', at);
        if (nl == std::string_view::npos) {
            return std::nullopt;
        }
        auto l = text.substr(at, nl - at);
        at = nl + 1;
        return l;
    };
    const auto field = [&](std::string_view key) -> std::optional<std::string_view> {
        auto l = line();
        if (!l || !l->starts_with(key) || l->size() <= key.size() || (*l)[key.size()] != ' ') {
            return std::nullopt;
        }
        return l->substr(key.size() + 1);
    };
    if (auto h = line(); !h || *h != record_header) {
        return tpm2::failed("the LKG record does not open with '" + std::string(record_header) +
                            "'");
    }
    auto id = field("host_id");
    if (!id) {
        return tpm2::failed("the LKG record has no host_id line");
    }
    const auto [p, ec] = std::from_chars(id->data(), id->data() + id->size(), out.host_id);
    if (ec != std::errc() || p != id->data() + id->size() || out.host_id == 0) {
        return tpm2::failed("the LKG record's host_id is not a host id");
    }
    for (auto [key, slot] :
         {std::pair{"image", &out.image}, std::pair{"provisioning", &out.provisioning}}) {
        auto v = field(key);
        auto b = v ? detail::unhex32(*v) : std::nullopt;
        if (!b) {
            return tpm2::failed(std::string("the LKG record's ") + key +
                                " is not a SHA-256 digest");
        }
        *slot = std::move(*b);
    }
    auto na = field("not_after");
    if (!na || na->size() > 64) {
        return tpm2::failed("the LKG record has no not_after line");
    }
    out.not_after = std::string(*na);
    if (at != text.size()) {
        return tpm2::failed("the LKG record has lines after not_after");
    }
    return out;
}

/// SHA-256 of `text`.
[[nodiscard]] inline auto sha256(std::string_view text) -> bytes {
    return tpm2::digest(tpm2::alg::sha256,
                        byte_view(reinterpret_cast<const std::uint8_t*>(text.data()), text.size()));
}

// ---- the boot node's answer -------------------------------------------------------------

/// How long a cached boot waits for its boot node before it takes the
/// boot layer for down (Requirement 4.2).
inline constexpr std::chrono::seconds answer_budget{30};

/// What `GET /v1/lkg?host=<id>` says the host should be booting.
struct answer {
    /// `role_image`, `discovery`, `wipe` or `exit` (boot_layer.hpp).
    std::string action;
    /// For `role_image`: the image and the provisioning file served now.
    bytes image;
    bytes provisioning_sha256;
    std::string provisioning;
};

/// Strict JSON: `action` always; for `role_image` also `image`,
/// `provisioning_sha256` (both SHA-256 hex) and `provisioning`, whose
/// digest must be the one given.
[[nodiscard]] inline auto parse_answer(std::string_view body) -> decoded<answer> {
    auto o = metal::detail::parse_object(body);
    if (!o.ok()) {
        return tpm2::failed("the LKG answer: " + o.error());
    }
    answer out;
    const auto str = [&](const char* key) -> std::optional<std::string> {
        const auto* v = o->if_contains(key);
        if (v == nullptr || !v->is_string()) {
            return std::nullopt;
        }
        return std::string(v->as_string());
    };
    auto action = str("action");
    if (!action) {
        return tpm2::failed("the LKG answer has no action");
    }
    out.action = *action;
    if (out.action != "role_image") {
        return out;
    }
    auto image = str("image");
    auto sha = str("provisioning_sha256");
    auto file = str("provisioning");
    auto image_b = image ? detail::unhex32(*image) : std::nullopt;
    auto sha_b = sha ? detail::unhex32(*sha) : std::nullopt;
    if (!image_b || !sha_b || !file) {
        return tpm2::failed("the LKG answer for a role image lacks its image or file");
    }
    if (sha256(*file) != *sha_b) {
        return tpm2::failed("the LKG answer's provisioning file is not the one its digest names");
    }
    out.image = std::move(*image_b);
    out.provisioning_sha256 = std::move(*sha_b);
    out.provisioning = std::move(*file);
    return out;
}

/// What a cached boot does.
enum class choice : std::uint8_t {
    /// Boot on: the boot node names this copy, or cannot be reached.
    boot,
    /// Swap in `previous/` with the answer's provisioning file and reboot.
    rollback,
    /// Move this copy to `previous/` and reboot to the network.
    netboot,
};

/// The choice for a cached boot of `current` (with `previous` kept, if
/// any) given the boot node's answer, or none in `answer_budget`.
[[nodiscard]] inline auto decide(const record& current, const std::optional<record>& previous,
                                 const std::optional<answer>& a) -> choice {
    if (!a) {
        return choice::boot;
    }
    if (a->action != "role_image") {
        return choice::netboot;
    }
    if (a->image == current.image && a->provisioning_sha256 == current.provisioning) {
        return choice::boot;
    }
    if (previous && a->image == previous->image) {
        return choice::rollback;
    }
    return choice::netboot;
}

// ---- moving copies ------------------------------------------------------------------------

namespace detail {

[[nodiscard]] inline auto write_all(const fs::path& p, std::string_view text) -> bool {
    std::error_code ec;
    fs::create_directories(p.parent_path(), ec);
    const auto tmp = fs::path(p.string() + ".new");
    {
        std::ofstream f(tmp, std::ios::binary | std::ios::trunc);
        f.write(text.data(), static_cast<std::streamsize>(text.size()));
        if (!f.good()) {
            return false;
        }
    }
    fs::rename(tmp, p, ec);
    return !ec;
}

[[nodiscard]] inline auto read_all(const fs::path& p) -> std::optional<std::string> {
    std::ifstream f(p, std::ios::binary);
    if (!f) {
        return std::nullopt;
    }
    return std::string{std::istreambuf_iterator<char>(f), {}};
}

/// The files of one copy, relative to the cache: the image and file
/// where firmware and systemd-stub find them for the current copy, under
/// `previous/` for the other.
struct copy_paths {
    fs::path image;
    fs::path provisioning;
    fs::path dir;
};

[[nodiscard]] inline auto current_paths(const fs::path& root) -> copy_paths {
    return {root / loader_path, root / credentials_dir / provisioning_credential,
            root / current_dir};
}

[[nodiscard]] inline auto previous_paths(const fs::path& root) -> copy_paths {
    return {root / previous_dir / "BOOTX64.EFI", root / previous_dir / provisioning_credential,
            root / previous_dir};
}

inline constexpr std::array<std::string_view, 5> copy_files = {
    "lkg", "certificate.pem", "chain.pem", "sealed.pub", "sealed.priv"};

[[nodiscard]] inline auto move_copy(const copy_paths& from, const copy_paths& to) -> bool {
    std::error_code ec;
    fs::create_directories(to.dir, ec);
    fs::create_directories(to.image.parent_path(), ec);
    fs::create_directories(to.provisioning.parent_path(), ec);
    for (const auto& [a, b] :
         {std::pair{from.image, to.image}, std::pair{from.provisioning, to.provisioning}}) {
        fs::remove(b, ec);
        if (fs::exists(a)) {
            fs::rename(a, b, ec);
            if (ec) {
                return false;
            }
        }
    }
    for (const auto name : copy_files) {
        fs::remove(to.dir / name, ec);
        if (fs::exists(from.dir / name)) {
            fs::rename(from.dir / name, to.dir / name, ec);
            if (ec) {
                return false;
            }
        }
    }
    return true;
}

}  // namespace detail

/// The current copy's record, if the cache holds a whole one.
[[nodiscard]] inline auto current(const fs::path& root) -> std::optional<record> {
    if (!fs::exists(root / loader_path)) {
        return std::nullopt;
    }
    auto text = detail::read_all(root / current_dir / "lkg");
    if (!text) {
        return std::nullopt;
    }
    auto r = parse_record(*text);
    return r.ok() ? std::optional<record>(std::move(r).value()) : std::nullopt;
}

/// The previous copy's record, if the cache holds one.
[[nodiscard]] inline auto previous(const fs::path& root) -> std::optional<record> {
    if (!fs::exists(root / previous_dir / "BOOTX64.EFI")) {
        return std::nullopt;
    }
    auto text = detail::read_all(root / previous_dir / "lkg");
    if (!text) {
        return std::nullopt;
    }
    auto r = parse_record(*text);
    return r.ok() ? std::optional<record>(std::move(r).value()) : std::nullopt;
}

/// What a promotion writes: the record, the certificate and its chain,
/// the sealed keys, and (for a netbooted image) the image's bytes and its
/// provisioning file.
struct promotion {
    record lkg;
    std::string certificate_pem;
    std::string chain_pem;
    bytes sealed_public;
    bytes sealed_private;
    std::string provisioning;
    /// The UKI's bytes, when the cache does not hold this image already.
    std::optional<std::string> image;
};

/// Makes `p` the current copy under `root`. A different image's current
/// copy moves to `previous/` first, dropping the one there; the same
/// image's is rewritten in place (a new enrollment, or a new provisioning
/// file). The image and the record go last, so a copy interrupted part
/// way has no record and is not booted as one. Empty, or why not.
[[nodiscard]] inline auto promote(const fs::path& root, const promotion& p) -> std::string {
    const auto cur = current(root);
    const bool same_image = cur && cur->image == p.lkg.image;
    if (!same_image && !p.image) {
        return "the cache does not hold this image and none was given";
    }
    if (p.image && sha256(*p.image) != p.lkg.image) {
        return "the image's bytes are not the digest its record names";
    }
    if (sha256(p.provisioning) != p.lkg.provisioning) {
        return "the provisioning file is not the digest its record names";
    }
    const auto here = detail::current_paths(root);
    std::error_code ec;
    if (cur && !same_image) {
        if (!detail::move_copy(here, detail::previous_paths(root))) {
            return "cannot move the last copy to previous/";
        }
    }
    fs::remove(here.dir / "lkg", ec);
    const auto as_text = [](const bytes& b) {
        return std::string(reinterpret_cast<const char*>(b.data()), b.size());
    };
    const std::array<std::pair<fs::path, std::string_view>, 4> files = {{
        {here.provisioning, p.provisioning},
        {here.provisioning.parent_path() / marker_credential, marker_text},
        {here.dir / "certificate.pem", p.certificate_pem},
        {here.dir / "chain.pem", p.chain_pem},
    }};
    for (const auto& [path, text] : files) {
        if (!detail::write_all(path, text)) {
            return "cannot write " + path.string();
        }
    }
    if (!detail::write_all(here.dir / "sealed.pub", as_text(p.sealed_public)) ||
        !detail::write_all(here.dir / "sealed.priv", as_text(p.sealed_private))) {
        return "cannot write the sealed keys";
    }
    if (p.image && !same_image && !detail::write_all(here.image, *p.image)) {
        return "cannot write " + here.image.string();
    }
    if (!detail::write_all(here.dir / "lkg", render_record(p.lkg))) {
        return "cannot write the LKG record";
    }
    return {};
}

/// Moves the current copy to `previous/`, so the next boot netboots.
[[nodiscard]] inline auto retire_current(const fs::path& root) -> std::string {
    return detail::move_copy(detail::current_paths(root), detail::previous_paths(root))
               ? std::string()
               : "cannot move the copy to previous/";
}

/// Swaps the two copies and gives the one coming back `provisioning`, the
/// file its boot node serves now (its sealed keys no longer unseal: the
/// boot after enrolls and promotes it again).
[[nodiscard]] inline auto roll_back(const fs::path& root, std::string_view provisioning)
    -> std::string {
    const auto here = detail::current_paths(root);
    const auto there = detail::previous_paths(root);
    const auto aside = detail::copy_paths{root / "kythira/aside/BOOTX64.EFI",
                                          root / "kythira/aside" / provisioning_credential,
                                          root / "kythira/aside"};
    if (!detail::move_copy(here, aside) || !detail::move_copy(there, here) ||
        !detail::move_copy(aside, there)) {
        return "cannot swap the copies";
    }
    std::error_code ec;
    fs::remove_all(aside.dir, ec);
    auto r = current(root);
    if (!r) {
        return "the copy rolled back to has no record";
    }
    r->provisioning = sha256(provisioning);
    if (!detail::write_all(here.provisioning, provisioning) ||
        !detail::write_all(here.provisioning.parent_path() / marker_credential, marker_text) ||
        !detail::write_all(here.dir / "lkg", render_record(*r))) {
        return "cannot write the rolled-back copy's provisioning file";
    }
    return {};
}

// ---- sealing the keys (TPM) -----------------------------------------------------------

/// The PCRs the cached keys are sealed to: the Secure Boot policy (7), the
/// UKI (11) and the provisioning file (15). The same image booted from the
/// cache with the same file measures the same three; a firmware update
/// does not touch them, which PCRs 0 and 2 would.
inline constexpr std::array<unsigned, 3> sealed_pcrs = {7, 11, 15};

namespace cc {
inline constexpr std::uint32_t create = 0x00000153;
inline constexpr std::uint32_t load = 0x00000157;
inline constexpr std::uint32_t unseal = 0x0000015E;
inline constexpr std::uint32_t policy_pcr = 0x0000017F;
inline constexpr std::uint32_t policy_get_digest = 0x00000189;
}  // namespace cc

/// The owner hierarchy's storage key: ECC P-256, restricted decryption,
/// AES-128-CFB, zero unique, so every boot makes the same one again (the
/// TCG "SRK" template). A TPM clear (the wipe image's) changes the
/// hierarchy's seed, and with it this key: nothing sealed before a wipe
/// unseals after it.
[[nodiscard]] inline auto storage_key_template() -> tpm2::public_area {
    tpm2::public_area p;
    p.type = tpm2::alg::ecc;
    p.name_alg = tpm2::alg::sha256;
    p.attributes = tpm2::attr::fixed_tpm | tpm2::attr::fixed_parent |
                   tpm2::attr::sensitive_data_origin | tpm2::attr::user_with_auth |
                   tpm2::attr::no_da | tpm2::attr::restricted | tpm2::attr::decrypt;
    p.symmetric = {.algorithm = tpm2::alg::aes, .key_bits = 128, .mode = tpm2::alg::cfb};
    p.curve_id = tpm2::curve::nist_p256;
    p.ecc_x = bytes(32, 0);
    p.ecc_y = bytes(32, 0);
    p.marshaled = tpm2::marshal_tpmt_public(p);
    return p;
}

/// A `TPML_PCR_SELECTION` of the SHA-256 bank's `pcrs`.
[[nodiscard]] inline auto pcr_selection(const std::vector<unsigned>& pcrs) -> bytes {
    tpm2::writer w;
    w.u32(1);
    w.u16(tpm2::alg::sha256);
    w.u8(3);
    std::array<std::uint8_t, 3> select{};
    for (const auto p : pcrs) {
        select.at(p / 8) = static_cast<std::uint8_t>(select.at(p / 8) | (1U << (p % 8)));
    }
    w.raw(select);
    return std::move(w).take();
}

/// The policy digest `TPM2_PolicyPCR` leaves in a fresh session when the
/// selected PCRs hold `values` (ascending by index): what the sealed
/// object's `authPolicy` must be.
[[nodiscard]] inline auto pcr_policy_digest(const std::vector<unsigned>& pcrs,
                                            const std::vector<bytes>& values) -> bytes {
    bytes all;
    for (const auto& v : values) {
        all.insert(all.end(), v.begin(), v.end());
    }
    const auto pcr_digest = tpm2::digest(tpm2::alg::sha256, all);
    tpm2::writer w;
    w.raw(bytes(32, 0));
    w.u32(cc::policy_pcr);
    w.raw(pcr_selection(pcrs));
    w.raw(pcr_digest);
    return tpm2::digest(tpm2::alg::sha256, w.view());
}

/// A sealed data object's `TPMT_PUBLIC`: keyed-hash with no scheme, bound
/// to this TPM and its parent, usable only through `policy` (no password
/// use), outside dictionary-attack lockout.
[[nodiscard]] inline auto sealed_template(byte_view policy) -> bytes {
    tpm2::writer w;
    w.u16(tpm2::alg::keyedhash);
    w.u16(tpm2::alg::sha256);
    w.u32(tpm2::attr::fixed_tpm | tpm2::attr::fixed_parent | tpm2::attr::no_da);
    w.tpm2b(policy);
    w.u16(tpm2::alg::null);  // keyedhash scheme
    w.u16(0);                // unique
    return std::move(w).take();
}

/// `TPM2_Create(parent, {data: secret}, template)` under the empty
/// password.
[[nodiscard]] inline auto create_sealed_command(std::uint32_t parent, byte_view secret,
                                                byte_view tmpl) -> bytes {
    host_tpm::detail::command c(host_tpm::st_sessions, cc::create);
    c.body().u32(parent);
    c.password_session();
    auto& w = c.body();
    w.u16(static_cast<std::uint16_t>(4 + secret.size()));  // TPM2B_SENSITIVE_CREATE
    w.u16(0);                                              // userAuth
    w.tpm2b(secret);
    w.tpm2b(tmpl);
    w.u16(0);  // outsideInfo
    w.u32(0);  // creationPCR
    return std::move(c).take();
}

/// `TPM2_Load(parent, private, public)` under the empty password.
[[nodiscard]] inline auto load_command(std::uint32_t parent, byte_view priv, byte_view pub)
    -> bytes {
    host_tpm::detail::command c(host_tpm::st_sessions, cc::load);
    c.body().u32(parent);
    c.password_session();
    c.body().raw(priv);
    c.body().raw(pub);
    return std::move(c).take();
}

/// `TPM2_PolicyPCR(session, pcrs)` against the PCRs' current values.
[[nodiscard]] inline auto policy_pcr_command(std::uint32_t session,
                                             const std::vector<unsigned>& pcrs) -> bytes {
    host_tpm::detail::command c(host_tpm::st_no_sessions, cc::policy_pcr);
    c.body().u32(session);
    c.body().u16(0);  // pcrDigest: the TPM's own
    c.body().raw(pcr_selection(pcrs));
    return std::move(c).take();
}

/// `TPM2_Unseal(item)` authorized by policy `session`.
[[nodiscard]] inline auto unseal_command(std::uint32_t item, std::uint32_t session, byte_view nonce)
    -> bytes {
    host_tpm::detail::command c(host_tpm::st_sessions, cc::unseal);
    c.body().u32(item);
    host_tpm::detail::authorizations(c.body(), 0, session, nonce);
    return std::move(c).take();
}

/// What `seal` returns: the sealed object's `TPM2B_PUBLIC` and
/// `TPM2B_PRIVATE`, size prefixes included, as `TPM2_Load` takes them.
struct sealed {
    bytes public_blob;
    bytes private_blob;
};

namespace detail {

/// The storage key, made again; its handle is the caller's to flush.
[[nodiscard]] inline auto storage_key(const host_tpm::transport& tpm) -> decoded<std::uint32_t> {
    auto k = host_tpm::create_primary(tpm, host_tpm::rh_owner, storage_key_template());
    if (!k.ok()) {
        return tpm2::failed("the storage key: " + k.error());
    }
    return k->handle;
}

}  // namespace detail

/// Seals `secret` (at most 128 bytes) to the current values of
/// `sealed_pcrs`.
[[nodiscard]] inline auto seal(const host_tpm::transport& tpm, byte_view secret)
    -> decoded<sealed> {
    using result = decoded<sealed>;
    if (secret.empty() || secret.size() > 128) {
        return result::fail("a sealed secret is 1 to 128 bytes");
    }
    const std::vector<unsigned> pcrs(sealed_pcrs.begin(), sealed_pcrs.end());
    std::vector<bytes> values;
    for (const auto p : pcrs) {
        auto v = host_tpm::read_pcr(tpm, p);
        if (!v.ok()) {
            return result::fail(v.error());
        }
        values.push_back(std::move(v).value());
    }
    auto parent = detail::storage_key(tpm);
    if (!parent.ok()) {
        return result::fail(parent.error());
    }
    auto r = tpm(
        create_sealed_command(*parent, secret, sealed_template(pcr_policy_digest(pcrs, values))));
    (void)tpm(host_tpm::flush_context_command(*parent));
    if (!r.ok()) {
        return result::fail(r.error());
    }
    auto params = host_tpm::detail::parameters(*r, 0, "TPM2_Create");
    if (!params.ok()) {
        return result::fail(params.error());
    }
    tpm2::reader rd(*params);
    auto priv = rd.tpm2b();
    auto pub = rd.tpm2b();
    if (rd.failed() || priv.empty() || pub.empty()) {
        return result::fail("TPM2_Create: truncated response");
    }
    sealed out;
    tpm2::writer a;
    a.tpm2b(pub);
    out.public_blob = std::move(a).take();
    tpm2::writer b;
    b.tpm2b(priv);
    out.private_blob = std::move(b).take();
    return out;
}

/// The secret `s` holds, if the PCRs hold what they held when it was
/// sealed (and the TPM is the one that sealed it, not cleared since).
[[nodiscard]] inline auto unseal(const host_tpm::transport& tpm, const sealed& s)
    -> decoded<bytes> {
    using result = decoded<bytes>;
    auto parent = detail::storage_key(tpm);
    if (!parent.ok()) {
        return result::fail(parent.error());
    }
    auto loaded = tpm(load_command(*parent, s.private_blob, s.public_blob));
    (void)tpm(host_tpm::flush_context_command(*parent));
    if (!loaded.ok()) {
        return result::fail(loaded.error());
    }
    tpm2::reader lr(*loaded);
    auto lh = host_tpm::detail::read_header(lr, loaded->size());
    if (!lh.ok() || lh->code != 0) {
        return result::fail(
            "TPM2_Load: " +
            (lh.ok() ? "response code " + host_tpm::detail::hex32(lh->code) : lh.error()));
    }
    const auto item = lr.u32();
    struct flush_at_exit {
        const host_tpm::transport& tpm;
        std::uint32_t handle;
        flush_at_exit(const host_tpm::transport& t, std::uint32_t h) : tpm(t), handle(h) {}
        flush_at_exit(const flush_at_exit&) = delete;
        auto operator=(const flush_at_exit&) -> flush_at_exit& = delete;
        flush_at_exit(flush_at_exit&&) = delete;
        auto operator=(flush_at_exit&&) -> flush_at_exit& = delete;
        ~flush_at_exit() { (void)tpm(host_tpm::flush_context_command(handle)); }
    } const flush{tpm, item};
    auto nonce = host_tpm::random_bytes();
    if (!nonce.ok()) {
        return nonce;
    }
    auto started = tpm(host_tpm::start_policy_session_command(*nonce));
    if (!started.ok()) {
        return started;
    }
    auto session = host_tpm::parse_start_auth_session_response(*started);
    if (!session.ok()) {
        return result::fail(session.error());
    }
    const std::vector<unsigned> pcrs(sealed_pcrs.begin(), sealed_pcrs.end());
    if (auto p = host_tpm::run(tpm, policy_pcr_command(*session, pcrs), "TPM2_PolicyPCR");
        !p.ok()) {
        (void)tpm(host_tpm::flush_context_command(*session));
        return p;
    }
    auto next = host_tpm::random_bytes();
    if (!next.ok()) {
        (void)tpm(host_tpm::flush_context_command(*session));
        return next;
    }
    // The session is used once and flushed by the TPM (continueSession
    // clear); on a refusal it is flushed here.
    auto r = tpm(unseal_command(item, *session, *next));
    if (!r.ok()) {
        (void)tpm(host_tpm::flush_context_command(*session));
        return r;
    }
    auto params = host_tpm::detail::parameters(*r, 0, "TPM2_Unseal");
    if (!params.ok()) {
        (void)tpm(host_tpm::flush_context_command(*session));
        return result::fail(params.error());
    }
    tpm2::reader rd(*params);
    auto out = rd.tpm2b();
    if (rd.failed() || out.empty()) {
        return result::fail("TPM2_Unseal: no data");
    }
    return out;
}

/// The two keys' unique values as one sealed secret: AK then TLS key.
[[nodiscard]] inline auto join_uniques(const bytes& ak, const bytes& tls) -> bytes {
    bytes out(ak);
    out.insert(out.end(), tls.begin(), tls.end());
    return out;
}

[[nodiscard]] inline auto split_uniques(const bytes& secret)
    -> std::optional<std::pair<bytes, bytes>> {
    if (secret.size() != 64) {
        return std::nullopt;
    }
    return std::pair{bytes(secret.begin(), secret.begin() + 32),
                     bytes(secret.begin() + 32, secret.end())};
}

/// The sealed keys of the current copy, as written by `promote`.
[[nodiscard]] inline auto read_sealed(const fs::path& root) -> std::optional<sealed> {
    auto pub = detail::read_all(root / current_dir / "sealed.pub");
    auto priv = detail::read_all(root / current_dir / "sealed.priv");
    if (!pub || !priv || pub->empty() || priv->empty()) {
        return std::nullopt;
    }
    const auto as_bytes = [](const std::string& s) {
        return bytes(reinterpret_cast<const std::uint8_t*>(s.data()),
                     reinterpret_cast<const std::uint8_t*>(s.data()) + s.size());
    };
    return sealed{as_bytes(*pub), as_bytes(*priv)};
}

}  // namespace kythira::metal::boot_cache
