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
#include <kythira/metal/enrollment_json.hpp>
#include <kythira/metal/hardware_inventory.hpp>
#include <kythira/metal/host_attestation.hpp>
#include <kythira/metal/host_tpm.hpp>
#include <kythira/metal/image_https.hpp>
#include <kythira/metal/tpm2_crypto.hpp>
#include <kythira/metal/tpm_key_provider.hpp>

#include <algorithm>
#include <charconv>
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

// ---- role images: enrollment (task 7a) -------------------------------------------

/// What a role image's provisioning file says (boot_layer.hpp
/// `provisioning_file`). `service_vm_lines` keeps the `service-vm` lines
/// as served, for hull.
struct host_provisioning {
    std::uint64_t host_id = 0;
    std::string role;
    std::string kind;
    std::uint64_t image = 0;
    std::uint64_t boot = 0;
    std::string boot_node;
    std::string boot_url;
    std::string wipe_token;
    /// The wipe step a wipe boot's report finishes (task 12c); 0 when the
    /// file names none.
    std::uint64_t wipe_step = 0;
    std::vector<std::string> service_vm_lines;
};

/// Which provisioning file `text` is, by its first line.
enum class provisioning_kind : std::uint8_t {
    discovery,
    host,
    unknown
};

[[nodiscard]] inline auto provisioning_kind_of(std::string_view text) -> provisioning_kind {
    const auto first = text.substr(0, text.find('\n'));
    if (first == discovery_provisioning_header) {
        return provisioning_kind::discovery;
    }
    if (first == provisioning_header) {
        return provisioning_kind::host;
    }
    return provisioning_kind::unknown;
}

/// Strict, as the discovery file's parser: the header first, each key
/// once, `host_id`, `role`, `kind`, `image`, `boot`, `boot_node` and
/// `boot_url` required, `wipe_token` and `wipe_step` optional,
/// `service-vm` lines kept.
[[nodiscard]] inline auto parse_host_provisioning(std::string_view text)
    -> tpm2::decoded<host_provisioning> {
    if (!text.ends_with('\n')) {
        return tpm2::failed("the provisioning file does not end with a newline");
    }
    if (provisioning_kind_of(text) != provisioning_kind::host) {
        return tpm2::failed("not a role image's provisioning file (header \"" +
                            std::string(provisioning_header) + "\")");
    }
    host_provisioning out;
    std::vector<std::string> seen;
    std::size_t line_no = 1;
    for (std::size_t at = text.find('\n') + 1; at < text.size(); ++line_no) {
        const auto eol = text.find('\n', at);
        const auto line = text.substr(at, eol - at);
        at = eol + 1;
        if (line == "service-vm-mixed" || line.starts_with("service-vm ")) {
            out.service_vm_lines.emplace_back(line);
            continue;
        }
        const auto space = line.find(' ');
        if (space == std::string_view::npos || space + 1 == line.size()) {
            return tpm2::failed("line " + std::to_string(line_no + 1) + " has no value");
        }
        const auto key = std::string(line.substr(0, space));
        const auto value = line.substr(space + 1);
        if (std::ranges::find(seen, key) != seen.end()) {
            return tpm2::failed("\"" + key + "\" given twice");
        }
        seen.push_back(key);
        auto number = [&](std::uint64_t& slot) -> bool {
            const auto [end, ec] = std::from_chars(value.data(), value.data() + value.size(), slot);
            return ec == std::errc{} && end == value.data() + value.size();
        };
        if (key == "host_id" || key == "image" || key == "boot" || key == "wipe_step") {
            auto& slot = key == "host_id" ? out.host_id
                         : key == "image" ? out.image
                         : key == "boot"  ? out.boot
                                          : out.wipe_step;
            if (!number(slot)) {
                return tpm2::failed("\"" + key + "\" is not a number");
            }
        } else if (key == "role") {
            out.role = value;
        } else if (key == "kind") {
            out.kind = value;
        } else if (key == "boot_node") {
            out.boot_node = value;
        } else if (key == "boot_url") {
            out.boot_url = value;
        } else if (key == "wipe_token") {
            out.wipe_token = value;
        } else {
            return tpm2::failed("unknown key \"" + key + "\"");
        }
    }
    for (const auto* k : {"host_id", "role", "kind", "image", "boot", "boot_node", "boot_url"}) {
        if (std::ranges::find(seen, k) == seen.end()) {
            return tpm2::failed(std::string("the file lacks ") + k);
        }
    }
    if (out.host_id == 0) {
        return tpm2::failed("host_id 0 names no host");
    }
    if (auto u = image_https::parse_url(out.boot_url); !u) {
        return tpm2::failed(u.error());
    }
    return out;
}

/// A certificate the data layer issued, and what makes its key again.
struct enrolled {
    std::string certificate_pem;
    std::string chain_pem;
    std::string not_after;
    tpm2::bytes ak_unique;
    tpm2::bytes tls_unique;
    int attempts = 0;
};

inline constexpr int enrollment_attempts = 6;

/// Enrolls host `p.host_id` through its boot node: makes the keys, POSTs
/// `/v1/enroll/begin` with the EK and AK, answers the challenge in the TPM
/// and POSTs `/v1/enroll/finish`. With `service` (task 7c-2) it enrolls
/// that service VM of the host instead: the same calls naming the
/// service, a CSR for `kythira-metal-host-<id>-service-<service>`, and
/// keys of its own made in the host's TPM through hull's proxy. An attempt that got no answer or a
/// 5xx, or a finish whose session the data layer no longer holds (409), begins again after 2, 4, 8
/// ... seconds, with the same keys; any other refusal is final (a quote of an unexpected boot will
/// not change by retrying).
[[nodiscard]] inline auto enroll_host(const host_tpm::transport& tpm, const host_provisioning& p,
                                      const sender& send, const sleeper& sleep,
                                      int attempts = enrollment_attempts,
                                      std::string_view service = {}) -> tpm2::decoded<enrolled> {
    using result = tpm2::decoded<enrolled>;
    auto keys = host_tpm::load_enrollment_keys(tpm);
    if (!keys.ok()) {
        return result::fail(keys.error());
    }
    // The keys come back from their unique values wherever they are used
    // next; nothing keeps these handles.
    struct unload_at_exit {
        const host_tpm::transport& tpm;
        const host_tpm::enrollment_keys& keys;
        unload_at_exit(const host_tpm::transport& t, const host_tpm::enrollment_keys& k)
            : tpm(t), keys(k) {}
        unload_at_exit(const unload_at_exit&) = delete;
        auto operator=(const unload_at_exit&) -> unload_at_exit& = delete;
        unload_at_exit(unload_at_exit&&) = delete;
        auto operator=(unload_at_exit&&) -> unload_at_exit& = delete;
        ~unload_at_exit() { host_tpm::unload(tpm, keys); }
    } const unload{tpm, *keys};
    image_https::request begin;
    begin.body = encode_begin_request({.host_id = p.host_id,
                                       .ek_public = tpm2b_public(keys->ek.public_area),
                                       .ak_public = tpm2b_public(keys->ak.public_area),
                                       .service = std::string(service)});
    std::string last;
    for (int i = 0; i < attempts; ++i) {
        if (i > 0) {
            sleep(std::chrono::seconds(2LL << (i - 1)));
        }
        auto again = [&](const tpm2::decoded<image_https::response>& r) {
            if (!r) {
                last = r.error();
                return true;
            }
            last = "HTTP " + std::to_string(r->status) + " " + r->body;
            return r->status >= 500 || r->status == 409;
        };
        auto b = send(p.boot_url + "/v1/enroll/begin", begin);
        if (!b || b->status != 200) {
            if (again(b)) {
                continue;
            }
            return result::fail("enrollment refused at begin: " + last);
        }
        auto challenge = decode_challenge(b->body);
        if (!challenge.ok()) {
            return result::fail("the challenge: " + challenge.error());
        }
        const auto common_name =
            service.empty() ? host_common_name(p.host_id) : service_common_name(p.host_id, service);
        auto e = host_tpm::evidence(tpm, *keys, *challenge, common_name);
        if (!e.ok()) {
            return result::fail(e.error());
        }
        image_https::request finish;
        finish.body = encode_finish_request(p.host_id, *e, service);
        auto f = send(p.boot_url + "/v1/enroll/finish", finish);
        if (!f || f->status != 200) {
            if (again(f)) {
                continue;
            }
            return result::fail("enrollment refused at finish: " + last);
        }
        auto o = metal::detail::parse_object(f->body);
        if (!o.ok()) {
            return result::fail("the certificate reply: " + o.error());
        }
        enrolled out;
        for (auto [key, slot] :
             {std::pair{"certificate", &out.certificate_pem}, std::pair{"chain", &out.chain_pem},
              std::pair{"not_after", &out.not_after}}) {
            const auto* v = o->if_contains(key);
            if (v == nullptr || !v->is_string()) {
                return result::fail(std::string("the certificate reply lacks ") + key);
            }
            *slot = std::string(v->as_string());
        }
        out.ak_unique = keys->ak_unique;
        out.tls_unique = keys->tls_unique;
        out.attempts = i + 1;
        return out;
    }
    return result::fail("enrollment not answered after " + std::to_string(attempts) +
                        " attempts: " + last);
}

// ---- what the service starts with (task 7b-2a) ----------------------------------------

/// A file the init leaves under its state directory (a tmpfs): its name
/// there, its text and its mode.
struct state_file {
    std::string name;
    std::string text;
    std::uint32_t mode = 0644;
};

/// Where the image keeps the TPM key provider and which TPM it talks to.
struct key_provider_setting {
    std::string module = std::string(tpm_key::module_path);
    std::string tpm = std::string(tpm_key::default_tpm);
};

/// The state directory of an enrolled host: the certificate, its chain,
/// the two keys' unique values, the provisioning file, and what the node
/// binary loads its TLS identity from: `node.pem` (the certificate, then
/// the chain, as a node's `KYTHIRA_NODE_TLS_CERT` is read), `tls.key` (the
/// TPM key file) and `openssl.cnf` (the provider, pointed at the TPM).
[[nodiscard]] inline auto state_files(const enrolled& e, std::string_view provisioning,
                                      const key_provider_setting& provider = {})
    -> std::vector<state_file> {
    const auto hex = [](const tpm2::bytes& b) { return discovery_detail::hex(b) + "\n"; };
    auto chain = e.chain_pem;
    auto node = e.certificate_pem;
    if (!node.empty() && !node.ends_with('\n')) {
        node += '\n';
    }
    node += chain;
    return {
        {"certificate.pem", e.certificate_pem, 0644},
        {"chain.pem", chain, 0644},
        {"not-after", e.not_after + "\n", 0644},
        {"ak.unique", hex(e.ak_unique), 0600},
        {"tls.unique", hex(e.tls_unique), 0600},
        {"provisioning", std::string(provisioning), 0644},
        {"node.pem", node, 0644},
        {"tls.key", tpm_key::key_file(e.tls_unique), 0600},
        {"openssl.cnf", tpm_key::openssl_config(provider.module, provider.tpm), 0644},
    };
}

/// The environment the init adds for the service it starts: where the
/// state is, which host this is, and the node's TLS identity, its key in
/// the TPM through the provider `OPENSSL_CONF` loads. Peers are trusted by
/// the chain the data layer returned, which ends at the host CA every
/// host of the region chains to.
[[nodiscard]] inline auto service_environment(std::string_view state_dir, std::uint64_t host_id)
    -> std::vector<std::pair<std::string, std::string>> {
    const std::string dir(state_dir);
    return {
        {"KYTHIRA_METAL_HOST_STATE", dir},
        {"KYTHIRA_METAL_HOST_ID", std::to_string(host_id)},
        {"OPENSSL_CONF", dir + "/openssl.cnf"},
        {"KYTHIRA_NODE_TLS_CERT", dir + "/node.pem"},
        {"KYTHIRA_NODE_TLS_KEY", dir + "/tls.key"},
        {"KYTHIRA_NODE_TLS_CA", dir + "/chain.pem"},
    };
}

// ---- the service VM image (task 7c-2) ----------------------------------------------------

/// The file that makes an image a service VM image: the service's name
/// and a newline, built into the measured root. hull boots the image as a
/// PVH kernel under Cloud Hypervisor; the image never boots a machine.
inline constexpr std::string_view service_vm_marker = "/etc/kythira/service-vm";

/// Where a service VM finds its host's provisioning file: hull passes the
/// file the host measured into PCR 15 as the VM's initrd, a cpio holding
/// only this path, which the kernel unpacks over the built-in root.
inline constexpr std::string_view service_vm_provisioning = "/kythira/host-provisioning";

/// The service a marker names: one whose VM enrolls here (S3), or khold,
/// whose VM gets its certificate through helm instead and runs
/// antikythera's `ak-khold` over its node (image_khold_vm.hpp, khold
/// task 32).
[[nodiscard]] inline auto parse_service_vm_marker(std::string_view text)
    -> tpm2::decoded<std::string> {
    using result = tpm2::decoded<std::string>;
    if (!text.ends_with('\n') || text.find('\n') + 1 != text.size()) {
        return result::fail("the service VM marker is not one line");
    }
    text.remove_suffix(1);
    if (!enrolls_here(text) && text != "khold") {
        return result::fail("the service VM marker names \"" + std::string(text) +
                            "\", not a service VM this image runs (s3_storage or khold)");
    }
    return std::string(text);
}

/// The host's `service-vm` line for `service`, as the provisioning file
/// carries it; an error when the host's layout runs no such VM, so a VM
/// hull started from a stale file does not enroll.
[[nodiscard]] inline auto service_vm_line(const host_provisioning& p, std::string_view service)
    -> tpm2::decoded<std::string> {
    using result = tpm2::decoded<std::string>;
    const auto prefix = "service-vm " + std::string(service) + " ";
    for (const auto& line : p.service_vm_lines) {
        if (line.starts_with(prefix)) {
            return line;
        }
    }
    return result::fail("host " + std::to_string(p.host_id) + "'s provisioning file runs no " +
                        std::string(service) + " service VM");
}

// ---- the host's frame, as hull hands it to a service VM (hull task 12) -------------------

/// antikythera's provisioning frame (`proto/provisioning.hpp`, "AKPV"): what
/// helm gives hull for one boot of an antikythera host, measured into PCR
/// 15 by hull-init before it reads a byte. hull passes these exact bytes to
/// a service VM as `/kythira/host-provisioning` (AK hull task 12), so the
/// host's PCR 15, which the VM's quote through hull's TPM proxy covers, is
/// the measurement of the file the VM read. Little-endian:
///
///     0x00 magic u32 "AKPV"   0x04 version u16 (1, 2 or 3)
///     0x06 mailbox u8 (0, 1)  0x07 reserved u8 (0)
///     0x08 server_id u64      0x10 boot_epoch u64     0x18 sequence_floor u64
///     version 2: 0x20 cell_id u32, 0x24 reserved u32 (0)
///     version 3: 0x20 cell_id u32, 0x24 layout_length u16 (1-2048),
///                0x26 flags u8 (bit 0: cell_id set), 0x27 reserved u8,
///                0x28 layout: the host's `service-vm` lines, printable
///                ASCII, each ending in '\n', as metal renders them
///
/// Decoded as strictly as antikythera does: exact length for the version,
/// reserved bytes and unknown flags zero, a non-zero server and epoch.
struct akpv_frame {
    std::uint16_t version = 0;
    std::uint8_t mailbox = 0;
    std::uint64_t server_id = 0;
    std::uint64_t boot_epoch = 0;
    std::uint64_t sequence_floor = 0;
    std::optional<std::uint32_t> cell_id;
    std::string layout;

    friend auto operator==(const akpv_frame&, const akpv_frame&) -> bool = default;
};

inline constexpr std::uint32_t akpv_magic = 0x5650'4B41;  // "AKPV" as little-endian bytes
inline constexpr std::size_t akpv_v1_size = 0x20;
inline constexpr std::size_t akpv_head_size = 0x28;
inline constexpr std::size_t akpv_max_layout = 2048;

/// Whether `bytes` starts with the frame's magic (else it is metal's text
/// file, which the QEMU check still hands a VM it plays hull for).
[[nodiscard]] inline auto is_akpv_frame(std::string_view bytes) -> bool {
    return bytes.size() >= 4 && bytes.substr(0, 4) == "AKPV";
}

namespace detail {

inline auto le(std::string_view b, std::size_t at, std::size_t n) -> std::uint64_t {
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
    if (detail::le(b, 0, 4) != akpv_magic) {
        return result::fail("the host's frame has no AKPV magic");
    }
    akpv_frame f;
    f.version = static_cast<std::uint16_t>(detail::le(b, 4, 2));
    f.mailbox = static_cast<std::uint8_t>(detail::le(b, 6, 1));
    f.server_id = detail::le(b, 8, 8);
    f.boot_epoch = detail::le(b, 0x10, 8);
    f.sequence_floor = detail::le(b, 0x18, 8);
    std::size_t size = akpv_v1_size;
    if (f.version == 2 || f.version == 3) {
        size = akpv_head_size;
        if (b.size() < size) {
            return result::fail("the host's frame is truncated");
        }
    } else if (f.version != 1) {
        return result::fail("the host's frame is version " + std::to_string(f.version) +
                            " (1, 2 or 3 are known)");
    }
    bool zero = detail::le(b, 7, 1) == 0;
    if (f.version == 2) {
        f.cell_id = static_cast<std::uint32_t>(detail::le(b, 0x20, 4));
        zero = zero && detail::le(b, 0x24, 4) == 0;
    } else if (f.version == 3) {
        const auto cell = static_cast<std::uint32_t>(detail::le(b, 0x20, 4));
        const auto length = detail::le(b, 0x24, 2);
        const auto flags = detail::le(b, 0x26, 1);
        zero = zero && detail::le(b, 0x27, 1) == 0 && (flags & ~std::uint64_t{1}) == 0;
        if ((flags & 1U) != 0) {
            f.cell_id = cell;
        } else {
            zero = zero && cell == 0;
        }
        if (length == 0 || length > akpv_max_layout) {
            return result::fail("the host's frame has a layout of " + std::to_string(length) +
                                " bytes (1 to 2048)");
        }
        size += length;
        if (b.size() < size) {
            return result::fail("the host's frame is truncated");
        }
        f.layout = std::string(b.substr(akpv_head_size, length));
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

/// The kernel command-line word that names the boot node a service VM
/// enrolls through. hull starts the VM with an empty command line, so this
/// is the image's own built-in one (images/uki/build.sh --boot-url),
/// covered by its signature and by the host's PCR 13.
inline constexpr std::string_view boot_url_word = "kythira.boot_url=";
/// Where a service VM's heartbeat goes when not to hull's vsock port: the
/// QEMU check, which has no vsock, builds its image with a TCP one.
inline constexpr std::string_view heartbeat_word = "kythira.heartbeat=";

/// The value of the last `word` (`name=`) in `cmdline` (/proc/cmdline);
/// empty when absent.
[[nodiscard]] inline auto cmdline_value(std::string_view cmdline, std::string_view word)
    -> std::string {
    std::string out;
    std::size_t at = 0;
    while (at < cmdline.size()) {
        const auto end = cmdline.find_first_of(" \n\t", at);
        const auto token = cmdline.substr(at, end == std::string_view::npos ? end : end - at);
        if (token.starts_with(word)) {
            out = std::string(token.substr(word.size()));
        }
        if (end == std::string_view::npos) {
            break;
        }
        at = end + 1;
    }
    return out;
}

/// `kythira.boot_url=` from `cmdline`; empty when absent.
[[nodiscard]] inline auto boot_url_from_cmdline(std::string_view cmdline) -> std::string {
    return cmdline_value(cmdline, boot_url_word);
}

/// What a service VM needs from its host's frame, in the shape the rest of
/// the init takes: the host is the frame's server (metal's host id is
/// antikythera's server id), its boot the frame's epoch, its `service-vm`
/// lines the frame's layout, and its boot node the one at `boot_url`. A
/// frame with no layout runs no service VMs.
///
/// A khold service VM enrolls through helm, not a boot node, so it passes
/// `needs_boot_url` false and an empty URL.
[[nodiscard]] inline auto service_vm_host_from_frame(const akpv_frame& f, std::string_view boot_url,
                                                     bool needs_boot_url = true)
    -> tpm2::decoded<host_provisioning> {
    using result = tpm2::decoded<host_provisioning>;
    if (f.layout.empty()) {
        return result::fail("the host's frame (version " + std::to_string(f.version) +
                            ") carries no service VM layout");
    }
    if (boot_url.empty()) {
        if (needs_boot_url) {
            return result::fail("no boot node to enroll through: the image's command line has no " +
                                std::string(boot_url_word));
        }
    } else if (auto u = image_https::parse_url(boot_url); !u) {
        return result::fail(u.error());
    }
    host_provisioning p;
    p.host_id = f.server_id;
    p.role = "vm_host";
    p.kind = "antikythera";
    p.boot = f.boot_epoch;
    p.boot_node = "the image's boot node";
    p.boot_url = std::string(boot_url);
    for (std::size_t at = 0; at < f.layout.size();) {
        const auto eol = f.layout.find('\n', at);
        const auto line = f.layout.substr(at, eol - at);
        if (line == "service-vm-mixed" || line.starts_with("service-vm ")) {
            p.service_vm_lines.emplace_back(line);
        }
        at = eol + 1;
    }
    return p;
}

}  // namespace kythira::metal::image_init
