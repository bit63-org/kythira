// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file image_wipe.hpp
/// @brief The wipe image's steps (.kiro/specs/metal-host-lifecycle/ task
///        12c, Requirements 11.1-11.5, design "Wipe order").
///
/// A host moving into `wiping` netboots the wipe image with a role
/// image's provisioning file carrying `wipe_token` and `wipe_step`. The
/// init then, for every drive the machine shows:
///
/// - NVMe: reads the controller's sanitize capabilities (Identify
///   Controller, `SANICAP`), starts a Sanitize with crypto erase where
///   offered and block erase otherwise, and polls the Sanitize Status
///   log until it completes or fails;
/// - SATA (through SCSI generic, ATA PASS-THROUGH(16)): Secure Erase as
///   hdparm does it, enhanced where offered: IDENTIFY, SECURITY SET
///   PASSWORD with a random one-use password, SECURITY ERASE PREPARE and
///   ERASE UNIT, then IDENTIFY again to see security off. A drive the
///   firmware froze cannot be erased and is reported so;
/// - anything else (virtio, USB): nothing runs, and the drive is listed
///   for physical destruction.
///
/// `key_destroyed` is true where the drive's own media key went with the
/// erase: a completed crypto erase. Data the services sealed to the TPM
/// goes with the owner hierarchy, which `TPM2_Clear` destroys last. The
/// report goes to the boot node's `/v1/wipe` with the token, and the
/// machine powers off.
///
/// The device commands are behind two small interfaces (`nvme_admin`,
/// `ata_command`) so tests drive the logic against scripted drives; the
/// ioctl implementations are at the end.

#include <kythira/metal/hardware_inventory.hpp>
#include <kythira/metal/host_tpm.hpp>
#include <kythira/metal/image_https.hpp>
#include <kythira/metal/image_init.hpp>
#include <kythira/metal/wipe_json.hpp>
#include <kythira/metal/wipe_report.hpp>

#include <fcntl.h>
#include <linux/nvme_ioctl.h>
#include <scsi/sg.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <functional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::metal::image_wipe {

using tpm2::byte_view;
using tpm2::bytes;

// ---- NVMe ------------------------------------------------------------------------

/// One NVMe admin command and what came back. `status` is the NVMe
/// status field (0 is success), or a negative errno when the ioctl
/// itself failed.
struct nvme_command {
    std::uint8_t opcode = 0;
    std::uint32_t nsid = 0;
    std::uint32_t cdw10 = 0;
    std::uint32_t cdw11 = 0;
    bytes data;  ///< sized by the caller for a read; filled by the drive
    std::uint32_t timeout_ms = 60'000;
    int status = 0;
};

using nvme_admin = std::function<void(nvme_command&)>;

namespace nvme {
inline constexpr std::uint8_t get_log_page = 0x02;
inline constexpr std::uint8_t identify = 0x06;
inline constexpr std::uint8_t sanitize = 0x84;
inline constexpr std::uint8_t sanitize_log = 0x81;
/// SANACT values (Sanitize CDW10 bits 2:0).
inline constexpr std::uint32_t action_block_erase = 2;
inline constexpr std::uint32_t action_crypto_erase = 4;
/// SANICAP bits (Identify Controller bytes 328-331).
inline constexpr std::uint32_t cap_crypto_erase = 1U << 0U;
inline constexpr std::uint32_t cap_block_erase = 1U << 1U;
/// SSTAT bits 2:0.
inline constexpr unsigned status_never = 0;
inline constexpr unsigned status_completed = 1;
inline constexpr unsigned status_in_progress = 2;
inline constexpr unsigned status_failed = 3;
inline constexpr unsigned status_completed_no_deallocate = 4;
}  // namespace nvme

/// `SANICAP` from an Identify Controller page, or nothing when the page is
/// short.
[[nodiscard]] inline auto sanitize_capabilities(const bytes& identify)
    -> std::optional<std::uint32_t> {
    if (identify.size() < 332) {
        return std::nullopt;
    }
    return std::uint32_t{identify[328]} | (std::uint32_t{identify[329]} << 8U) |
           (std::uint32_t{identify[330]} << 16U) | (std::uint32_t{identify[331]} << 24U);
}

/// The Sanitize Status log's `SSTAT` status (bits 2:0) and progress
/// (`SPROG`, 65536ths).
struct sanitize_status {
    unsigned status = nvme::status_never;
    std::uint16_t progress = 0;
};

[[nodiscard]] inline auto parse_sanitize_log(const bytes& log) -> std::optional<sanitize_status> {
    if (log.size() < 4) {
        return std::nullopt;
    }
    sanitize_status s;
    s.progress = static_cast<std::uint16_t>(log[0] | (log[1] << 8U));
    s.status = static_cast<unsigned>(log[2]) & 0x7U;
    return s;
}

using sleeper = std::function<void(std::chrono::seconds)>;

inline constexpr int nvme_polls = 24 * 60 * 6;  // a day at one poll every 10 s

/// Sanitizes the NVMe controller `admin` speaks to: crypto erase if the
/// controller offers it, else block erase, then the status log until the
/// sanitize ends. `serial` names the drive in the result.
[[nodiscard]] inline auto wipe_nvme(const nvme_admin& admin, const std::string& serial,
                                    const sleeper& sleep, int polls = nvme_polls) -> wiped_drive {
    wiped_drive w{.serial = serial,
                  .key_destroyed = false,
                  .method = sanitize_method::none,
                  .sanitized = false,
                  .detail = {}};
    nvme_command id{.opcode = nvme::identify, .cdw10 = 1, .data = bytes(4096)};
    admin(id);
    const auto caps = id.status == 0 ? sanitize_capabilities(id.data) : std::nullopt;
    if (!caps) {
        w.detail = "Identify Controller failed (status " + std::to_string(id.status) + ")";
        return w;
    }
    std::uint32_t action = 0;
    if ((*caps & nvme::cap_crypto_erase) != 0) {
        action = nvme::action_crypto_erase;
        w.method = sanitize_method::crypto_erase;
    } else if ((*caps & nvme::cap_block_erase) != 0) {
        action = nvme::action_block_erase;
        w.method = sanitize_method::block_erase;
    } else {
        w.detail = "the controller offers neither crypto nor block erase sanitize";
        return w;
    }
    nvme_command start{.opcode = nvme::sanitize, .cdw10 = action};
    admin(start);
    if (start.status != 0) {
        w.method = sanitize_method::none;
        w.detail = "Sanitize refused (status " + std::to_string(start.status) + ")";
        return w;
    }
    for (int i = 0; i < polls; ++i) {
        // NUMD (0-based dwords) in CDW10 bits 27:16: 512 bytes.
        nvme_command log{.opcode = nvme::get_log_page,
                         .nsid = 0xFFFFFFFFU,
                         .cdw10 = nvme::sanitize_log | (127U << 16U),
                         .data = bytes(512)};
        admin(log);
        const auto s = log.status == 0 ? parse_sanitize_log(log.data) : std::nullopt;
        if (!s) {
            w.detail = "the Sanitize Status log cannot be read (status " +
                       std::to_string(log.status) + ")";
            return w;
        }
        if (s->status == nvme::status_completed ||
            s->status == nvme::status_completed_no_deallocate) {
            w.sanitized = true;
            w.key_destroyed = w.method == sanitize_method::crypto_erase;
            w.detail = "sanitize completed";
            return w;
        }
        if (s->status == nvme::status_failed) {
            w.detail = "the sanitize failed";
            return w;
        }
        if (s->status != nvme::status_in_progress && i > 0) {
            w.detail = "the sanitize status log shows no sanitize";
            return w;
        }
        sleep(std::chrono::seconds(10));
    }
    w.detail = "the sanitize did not finish in a day";
    return w;
}

// ---- ATA -------------------------------------------------------------------------

/// One ATA command through ATA PASS-THROUGH(16). `data` is 512 bytes for
/// IDENTIFY (read) and the security commands (written), empty otherwise.
/// `ok` is false when the command failed; `detail` says how.
struct ata_request {
    std::uint8_t command = 0;
    std::uint16_t features = 0;
    std::uint16_t count = 0;
    enum class direction : std::uint8_t {
        none,
        in,
        out
    } dir = direction::none;
    bytes data;
    std::uint32_t timeout_s = 30;
    /// LBA 23:0 as sent (SMART takes its signature in LBA mid and high).
    std::uint32_t lba = 0;
    /// Ask for the registers back (`CK_COND`): `lba_out` then holds LBA
    /// 23:0 as the drive left them, from the ATA status return sense
    /// descriptor.
    bool check_condition = false;
    std::uint32_t lba_out = 0;
    bool ok = false;
    std::string detail;
};

using ata_command = std::function<void(ata_request&)>;

namespace ata {
inline constexpr std::uint8_t identify = 0xEC;
inline constexpr std::uint8_t security_set_password = 0xF1;
inline constexpr std::uint8_t security_erase_prepare = 0xF3;
inline constexpr std::uint8_t security_erase_unit = 0xF4;
inline constexpr std::uint8_t smart = 0xB0;
inline constexpr std::uint16_t smart_return_status = 0xDA;
/// SMART's signature in LBA 23:8, and what RETURN STATUS leaves there
/// when a threshold is exceeded.
inline constexpr std::uint32_t smart_signature = 0xC24F00;
inline constexpr std::uint32_t smart_threshold_exceeded = 0x2CF400;
/// IDENTIFY word 128 (security status) bits.
inline constexpr std::uint16_t sec_supported = 1U << 0U;
inline constexpr std::uint16_t sec_enabled = 1U << 1U;
inline constexpr std::uint16_t sec_locked = 1U << 2U;
inline constexpr std::uint16_t sec_frozen = 1U << 3U;
inline constexpr std::uint16_t sec_enhanced = 1U << 5U;
}  // namespace ata

[[nodiscard]] inline auto identify_word(const bytes& page, std::size_t word) -> std::uint16_t {
    if (page.size() < (word * 2) + 2) {
        return 0;
    }
    return static_cast<std::uint16_t>(page[word * 2] | (page[(word * 2) + 1] << 8U));
}

/// The erase time IDENTIFY gives (words 89 normal, 90 enhanced; 2-minute
/// units, 0 for not given, the extended format when bit 15 is set), as
/// a timeout with room to spare: twice it, at least an hour.
[[nodiscard]] inline auto erase_timeout_s(const bytes& page, bool enhanced) -> std::uint32_t {
    const auto w = identify_word(page, enhanced ? 90 : 89);
    const std::uint32_t units = (w & 0x8000U) != 0 ? (w & 0x7FFFU) : (w & 0xFFU);
    if (units == 0) {
        return 12U * 3600U;
    }
    return std::max<std::uint32_t>(3600U, units * 2U * 60U * 2U);
}

/// The 512-byte block SECURITY SET PASSWORD and ERASE UNIT take: word 0
/// the control word, words 1-16 the user password.
[[nodiscard]] inline auto security_block(std::uint16_t control, byte_view password) -> bytes {
    bytes b(512, 0);
    b[0] = static_cast<std::uint8_t>(control & 0xFFU);
    b[1] = static_cast<std::uint8_t>(control >> 8U);
    for (std::size_t i = 0; i < password.size() && i < 32; ++i) {
        b[2 + i] = password[i];
    }
    return b;
}

/// ATA Secure Erase of the drive `ata` speaks to, enhanced where offered,
/// with `password` (32 random bytes) set for the erase alone.
[[nodiscard]] inline auto wipe_ata(const ata_command& ata, const std::string& serial,
                                   byte_view password) -> wiped_drive {
    wiped_drive w{.serial = serial,
                  .key_destroyed = false,
                  .method = sanitize_method::none,
                  .sanitized = false,
                  .detail = {}};
    ata_request id{.command = ata::identify, .dir = ata_request::direction::in, .data = bytes(512)};
    ata(id);
    if (!id.ok) {
        w.detail = "IDENTIFY DEVICE failed: " + id.detail;
        return w;
    }
    const auto sec = identify_word(id.data, 128);
    if ((sec & ata::sec_supported) == 0) {
        w.detail = "the drive has no ATA security feature set";
        return w;
    }
    if ((sec & ata::sec_frozen) != 0) {
        w.detail = "the drive's security is frozen (by the firmware at boot)";
        return w;
    }
    if ((sec & ata::sec_locked) != 0 || (sec & ata::sec_enabled) != 0) {
        w.detail = "the drive already has a security password set";
        return w;
    }
    const bool enhanced = (sec & ata::sec_enhanced) != 0;
    w.method = sanitize_method::ata_secure_erase;
    ata_request set{.command = ata::security_set_password,
                    .dir = ata_request::direction::out,
                    .data = security_block(0, password)};
    ata(set);
    if (!set.ok) {
        w.method = sanitize_method::none;
        w.detail = "SECURITY SET PASSWORD failed: " + set.detail;
        return w;
    }
    ata_request prepare{.command = ata::security_erase_prepare};
    ata(prepare);
    ata_request erase{.command = ata::security_erase_unit,
                      .dir = ata_request::direction::out,
                      .data = security_block(enhanced ? 2 : 0, password),
                      .timeout_s = erase_timeout_s(id.data, enhanced)};
    if (prepare.ok) {
        ata(erase);
    }
    if (!prepare.ok || !erase.ok) {
        w.detail = std::string(!prepare.ok ? "SECURITY ERASE PREPARE" : "SECURITY ERASE UNIT") +
                   " failed: " + (!prepare.ok ? prepare.detail : erase.detail) +
                   "; the drive may keep the erase password";
        return w;
    }
    ata_request after{
        .command = ata::identify, .dir = ata_request::direction::in, .data = bytes(512)};
    ata(after);
    const auto left = identify_word(after.data, 128);
    if (!after.ok || (left & (ata::sec_enabled | ata::sec_locked)) != 0) {
        w.detail = "the erase ran but the drive still reports security on";
        return w;
    }
    w.sanitized = true;
    w.detail = enhanced ? "enhanced secure erase completed" : "secure erase completed";
    return w;
}

// ---- the TPM ---------------------------------------------------------------------

namespace cc {
inline constexpr std::uint32_t clear = 0x00000126;
}  // namespace cc

inline constexpr std::uint32_t rh_lockout = 0x4000000A;

/// `TPM2_Clear(TPM_RH_LOCKOUT)` under the empty lockout password a
/// machine left as shipped has: the storage (owner) hierarchy gets a new
/// seed, so every key made under it, the AK and TLS keys of task 7a
/// among them, and everything sealed to it, is gone, and the owner,
/// endorsement and lockout passwords are reset. The endorsement seed is
/// kept, as TPM2_Clear always keeps it: the EK the operator registered
/// still names the machine if it is ever enrolled again.
[[nodiscard]] inline auto clear_command() -> bytes {
    host_tpm::detail::command c(host_tpm::st_sessions, cc::clear);
    c.body().u32(rh_lockout);
    c.password_session();
    return std::move(c).take();
}

[[nodiscard]] inline auto clear_tpm(const host_tpm::transport& tpm) -> tpm2::decoded<bytes> {
    return host_tpm::run(tpm, clear_command(), "TPM2_Clear");
}

// ---- the wipe --------------------------------------------------------------------

/// What reaches a drive's commands: the NVMe controller or the SCSI
/// generic device of `b`, or nothing for a drive neither reaches.
struct drive_access {
    std::function<std::optional<nvme_admin>(const inventory::block_drive&)> nvme;
    std::function<std::optional<ata_command>(const inventory::block_drive&)> ata;
};

/// A drive's serial for the report: its own, or its device name when it
/// has none (a virtio disk without one), so the report names it anyway.
[[nodiscard]] inline auto report_serial(const inventory::block_drive& b) -> std::string {
    if (!b.drive.serial.empty()) {
        return b.drive.serial.substr(0, wipe_limits::serial);
    }
    return "device-" + b.name;
}

/// Every drive of `drives` wiped as it allows.
[[nodiscard]] inline auto wipe_drives(const std::vector<inventory::block_drive>& drives,
                                      const drive_access& access, const sleeper& sleep)
    -> std::vector<wiped_drive> {
    std::vector<wiped_drive> out;
    for (const auto& b : drives) {
        const auto serial = report_serial(b);
        if (std::ranges::any_of(out, [&](const wiped_drive& w) { return w.serial == serial; })) {
            continue;  // a second namespace of a controller already sanitized
        }
        if (!b.nvme_controller.empty()) {
            if (auto admin = access.nvme(b)) {
                out.push_back(wipe_nvme(*admin, serial, sleep));
                continue;
            }
        } else if (auto cmd = access.ata(b)) {
            auto password = host_tpm::random_bytes(32);
            if (password.ok()) {
                out.push_back(wipe_ata(*cmd, serial, *password));
                continue;
            }
        }
        out.push_back({.serial = serial,
                       .key_destroyed = false,
                       .method = sanitize_method::none,
                       .sanitized = false,
                       .detail = "no sanitize command reaches " + b.name});
    }
    return out;
}

/// The wipe step a wipe boot's provisioning file names: its token and the
/// step's sequence number.
struct wipe_order {
    std::uint64_t host_id = 0;
    std::uint64_t seq = 0;
    bytes token;
    std::string boot_url;
};

[[nodiscard]] inline auto wipe_order_of(const image_init::host_provisioning& p)
    -> tpm2::decoded<wipe_order> {
    if (p.wipe_token.empty() || p.wipe_step == 0) {
        return tpm2::failed("the provisioning file names no wipe (wipe_token, wipe_step)");
    }
    auto token = wipe_detail::unhex(p.wipe_token, wipe_limits::token);
    if (!token) {
        return tpm2::failed("wipe_token is not 64 hex digits");
    }
    return wipe_order{.host_id = p.host_id,
                      .seq = p.wipe_step,
                      .token = std::move(*token),
                      .boot_url = p.boot_url};
}

/// POSTs the report to `/v1/wipe`, again after 2, 4, 8 ... seconds when
/// there was no answer or a 5xx; a 4xx (a spent token, a step no longer
/// current) is final.
[[nodiscard]] inline auto post_wipe(const wipe_order& o, const wipe_report& report,
                                    const image_init::sender& send, const sleeper& sleep,
                                    int attempts = image_init::discovery_attempts)
    -> image_init::posted {
    image_https::request req;
    req.body =
        encode_wipe_json({.host_id = o.host_id, .seq = o.seq, .token = o.token, .report = report});
    image_init::posted out;
    for (int i = 0; i < attempts; ++i) {
        if (i > 0) {
            sleep(std::chrono::seconds(2LL << (i - 1)));
        }
        out.attempts = i + 1;
        auto r = send(o.boot_url + "/v1/wipe", req);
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
            return out;
        }
    }
    return out;
}

// ---- the devices -----------------------------------------------------------------

/// A file descriptor closed with its owner.
class owned_fd {
public:
    explicit owned_fd(int fd) noexcept : _fd(fd) {}
    ~owned_fd() {
        if (_fd >= 0) {
            ::close(_fd);
        }
    }
    owned_fd(const owned_fd&) = delete;
    auto operator=(const owned_fd&) -> owned_fd& = delete;
    owned_fd(owned_fd&& o) noexcept : _fd(std::exchange(o._fd, -1)) {}
    auto operator=(owned_fd&&) -> owned_fd& = delete;
    [[nodiscard]] auto get() const noexcept -> int { return _fd; }

private:
    int _fd = -1;
};

/// NVMe admin commands to `/dev/<controller>` through
/// `NVME_IOCTL_ADMIN_CMD`.
[[nodiscard]] inline auto nvme_device(const std::string& path) -> std::optional<nvme_admin> {
    const int fd = ::open(path.c_str(), O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        return std::nullopt;
    }
    auto owned = std::make_shared<owned_fd>(fd);
    return [owned](nvme_command& c) {
        nvme_passthru_cmd cmd{};
        cmd.opcode = c.opcode;
        cmd.nsid = c.nsid;
        cmd.cdw10 = c.cdw10;
        cmd.cdw11 = c.cdw11;
        cmd.addr = reinterpret_cast<std::uintptr_t>(c.data.data());
        cmd.data_len = static_cast<std::uint32_t>(c.data.size());
        cmd.timeout_ms = c.timeout_ms;
        const int r = ::ioctl(owned->get(), NVME_IOCTL_ADMIN_CMD, &cmd);
        c.status = r < 0 ? -errno : r;
    };
}

/// The ATA PASS-THROUGH(16) CDB for `r`: PIO in, PIO out or non-data,
/// the sector count as the transfer length, `ck_cond` clear.
[[nodiscard]] inline auto ata_pass_through_cdb(const ata_request& r)
    -> std::array<std::uint8_t, 16> {
    std::array<std::uint8_t, 16> cdb{};
    cdb[0] = 0x85;
    using d = ata_request::direction;
    const std::uint8_t protocol = r.dir == d::in ? 4 : r.dir == d::out ? 5 : 3;
    cdb[1] = static_cast<std::uint8_t>(protocol << 1U);
    // T_DIR (bit 3) for reads, BYT_BLOK (bit 2), T_LENGTH 2 (the count);
    // CK_COND (bit 5) to have the registers returned.
    cdb[2] = r.dir == d::none ? 0x00 : r.dir == d::in ? 0x0E : 0x06;
    if (r.check_condition) {
        cdb[2] = static_cast<std::uint8_t>(cdb[2] | 0x20U);
    }
    cdb[3] = static_cast<std::uint8_t>(r.features >> 8U);
    cdb[4] = static_cast<std::uint8_t>(r.features & 0xFFU);
    const std::uint16_t count = r.dir == d::none ? r.count : 1;
    cdb[5] = static_cast<std::uint8_t>(count >> 8U);
    cdb[6] = static_cast<std::uint8_t>(count & 0xFFU);
    cdb[8] = static_cast<std::uint8_t>(r.lba & 0xFFU);
    cdb[10] = static_cast<std::uint8_t>((r.lba >> 8U) & 0xFFU);
    cdb[12] = static_cast<std::uint8_t>((r.lba >> 16U) & 0xFFU);
    cdb[13] = 0x40;  // device: LBA mode
    cdb[14] = r.command;
    return cdb;
}

/// LBA 23:0 and the status register from descriptor-format sense data
/// (response code 0x72) holding an ATA status return descriptor; nothing
/// when it holds none.
[[nodiscard]] inline auto ata_returned_lba(std::span<const std::uint8_t> sense)
    -> std::optional<std::pair<std::uint32_t, std::uint8_t>> {
    if (sense.size() < 8 || (sense[0] & 0x7FU) != 0x72) {
        return std::nullopt;
    }
    const std::size_t end = std::min<std::size_t>(sense.size(), 8U + sense[7]);
    for (std::size_t i = 8; i + 2 <= end; i += 2U + sense[i + 1]) {
        if (sense[i] == 0x09 && sense[i + 1] >= 0x0C && i + 14 <= end) {
            const std::uint32_t lba = std::uint32_t{sense[i + 7]} |
                                      (std::uint32_t{sense[i + 9]} << 8U) |
                                      (std::uint32_t{sense[i + 11]} << 16U);
            return std::pair{lba, sense[i + 13]};
        }
    }
    return std::nullopt;
}

/// ATA commands to `/dev/<sd>` through `SG_IO`.
[[nodiscard]] inline auto ata_device(const std::string& path) -> std::optional<ata_command> {
    const int fd = ::open(path.c_str(), O_RDWR | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        return std::nullopt;
    }
    auto owned = std::make_shared<owned_fd>(fd);
    return [owned](ata_request& r) {
        auto cdb = ata_pass_through_cdb(r);
        std::array<std::uint8_t, 32> sense{};
        sg_io_hdr_t io{};
        io.interface_id = 'S';
        using d = ata_request::direction;
        io.dxfer_direction = r.dir == d::in    ? SG_DXFER_FROM_DEV
                             : r.dir == d::out ? SG_DXFER_TO_DEV
                                               : SG_DXFER_NONE;
        io.cmd_len = cdb.size();
        io.cmdp = cdb.data();
        io.mx_sb_len = sense.size();
        io.sbp = sense.data();
        io.dxfer_len = static_cast<unsigned>(r.data.size());
        io.dxferp = r.data.empty() ? nullptr : r.data.data();
        io.timeout = r.timeout_s * 1000U;
        if (::ioctl(owned->get(), SG_IO, &io) < 0) {
            r.ok = false;
            r.detail = std::string("SG_IO: ") + std::strerror(errno);
            return;
        }
        // With CK_COND the registers come back as CHECK CONDITION with an
        // ATA status return descriptor (0x09); its status byte says
        // whether the command itself failed (ERR, bit 0).
        if (r.check_condition && io.host_status == 0) {
            if (const auto lba = ata_returned_lba(sense)) {
                r.lba_out = lba->first;
                r.ok = (lba->second & 0x01U) == 0;
                r.detail = r.ok ? "" : "the drive reported an error";
                return;
            }
        }
        // An ATA error comes back as CHECK CONDITION with sense data; a
        // device that is not ATA behind the SCSI layer says so the same way.
        if (io.status != 0 || io.host_status != 0 || (io.driver_status & 0x0FU) != 0) {
            r.ok = false;
            r.detail = "SCSI status " + std::to_string(io.status) + ", host " +
                       std::to_string(io.host_status) + ", driver " +
                       std::to_string(io.driver_status);
            return;
        }
        r.ok = true;
    };
}

/// The real devices under `/dev`.
[[nodiscard]] inline auto device_access(const std::string& dev = "/dev") -> drive_access {
    return {.nvme =
                [dev](const inventory::block_drive& b) {
                    return nvme_device(dev + "/" + b.nvme_controller);
                },
            .ata = [dev](const inventory::block_drive& b) -> std::optional<ata_command> {
                if (!b.name.starts_with("sd")) {
                    return std::nullopt;
                }
                return ata_device(dev + "/" + b.name);
            }};
}

}  // namespace kythira::metal::image_wipe
