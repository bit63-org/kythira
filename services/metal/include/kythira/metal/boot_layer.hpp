// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file boot_layer.hpp
/// @brief The boot layer's core: what a boot node serves each host, built
///        from the registry, and its HTTP surface without a transport
///        (.kiro/specs/metal-host-lifecycle/ task 5, Requirements 4.1-4.6,
///        14.5, 15.2, 15.4 and 16.2).
///
/// The boot layer keeps no state of its own (Requirement 15.2). What it
/// answers comes from a `boot_snapshot`: the hosts the data layer assigned
/// to this boot node, each with the action its state calls for, the image
/// it boots and its provisioning file, plus the MACs other boot nodes
/// answer. `build_boot_snapshot` makes one from the registry; the node pulls
/// a fresh one through its `boot_uplink` (in this process for a co-located
/// node, `local_uplink`; over mutually authenticated TLS to the data layer
/// for a boot-only node, Requirement 4.5) and keeps the last one it got.
/// While the uplink is down it keeps serving boot scripts from that copy
/// and refuses anything that would change state (Requirement 14.5).
///
/// What a host boots (Requirement 4.3), by state:
///
/// | State | Action |
/// |---|---|
/// | `registered`, `discovered`; a MAC no host claims | discovery image |
/// | `booting` through `drained` | its role image, with its provisioning file |
/// | `wiping` | the wipe image, with its provisioning file |
/// | `retired`, `failed`, `lost` | `exit` to local firmware |
///
/// A MAC another boot node answers gets nothing at all (Requirement 15.4):
/// no proxyDHCP offer (`dnsmasq_config` ignores it) and 404 here. A boot
/// node set with `serve_discovery = false` answers only its own hosts, for
/// a LAN with more than one boot node, where one serves discovery.
///
/// The provisioning file (Requirement 4.6, design "Per-host settings in a
/// measured provisioning file") is a function of the registry alone (the
/// host, the event that began its boot, its image and its boot node's
/// address), so the data layer computes the PCR 15 a host must quote at
/// enrollment and renewal (`provisioning_pcr_for`) from the same records
/// the boot node rendered it from. It is plain text, one `key value` per
/// line:
///
/// ```
/// kythira-metal-provisioning 1
/// host_id 7
/// role khold
/// kind linux
/// image 3
/// boot 12
/// boot_node bn-1
/// boot_url https://boot.lan:8471
/// ```
///
/// A host in `wiping` also gets `wipe_token <64 hex digits>`, the one-use
/// token its wipe image reports with in place of the certificate revoked
/// on the way in (task 12, Requirement 11.4).
///
/// `boot` is the event that moved the host into `booting` (or `wiping`),
/// which it keeps through enrollment and service, so every reprovision
/// gets a fresh measurement and a reboot in service the same one. An
/// antikythera host's helm builds hull's own provisioning frame
/// (antikythera `proto/provisioning.hpp`); this file is what a Kythira
/// host image reads.
///
/// iPXE scripts fetch the provisioning file as the systemd credential
/// `provisioning.cred` beside the UKI (`kythira.efi.extra.d/`, served from
/// a directory of iPXE's file system by images/ipxe/patches/), then chain
/// the UKI as `kythira.efi`. systemd-stub packs the credential into the
/// initramfs at `/.extra/credentials/provisioning.cred` and measures it
/// into PCR 12; the image's init extends PCR 15 with its SHA-256 before
/// reading it (task 6b-2). Not an iPXE initrd: systemd-stub refuses to
/// start when the boot loader already installed one beside its own. Image
/// bytes are served only for digests this boot node has a reason
/// to serve (a host's image, the discovery and wipe images, the iPXE
/// binary), from an `image_store` that checks them against their digest
/// (task 5b caches them from Kythira S3, Requirement 4.4).

#include <kythira/metal/discovery.hpp>
#include <kythira/metal/enrollment.hpp>
#include <kythira/metal/enrollment_json.hpp>
#include <kythira/metal/host_checks_wire.hpp>
#include <kythira/metal/metal_api.hpp>
#include <kythira/metal/registry.hpp>
#include <kythira/metal/registry_codec.hpp>
#include <kythira/metal/wipe_wire.hpp>

#include <openssl/evp.h>

#include <charconv>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <ranges>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::metal {

// ---- actions -------------------------------------------------------------------

enum class boot_action : std::uint8_t {
    discovery = 1,
    role_image,
    wipe,
    exit,
};

[[nodiscard]] constexpr auto to_string(boot_action a) noexcept -> std::string_view {
    switch (a) {
        case boot_action::discovery:
            return "discovery";
        case boot_action::role_image:
            return "role_image";
        case boot_action::wipe:
            return "wipe";
        case boot_action::exit:
            return "exit";
    }
    return "unknown";
}

/// Requirement 4.3.
[[nodiscard]] constexpr auto boot_action_for(host_state s) noexcept -> boot_action {
    using enum host_state;
    switch (s) {
        case registered:
        case discovered:
            return boot_action::discovery;
        case booting:
        case enrolling:
        case checking:
        case ready:
        case in_service:
        case cordoned:
        case draining:
        case drained:
            return boot_action::role_image;
        case wiping:
            return boot_action::wipe;
        case retired:
        case failed:
        case lost:
            return boot_action::exit;
    }
    return boot_action::exit;
}

// ---- addresses -----------------------------------------------------------------

/// Why `address` (a boot node's `host[:port]`, as registered) cannot go
/// into a URL, a provisioning file or an iPXE script, or nothing. Only
/// letters, digits, `.`, `-`, `_`, `:`, `[` and `]`: nothing that ends a
/// line, starts an iPXE expansion or splits a dnsmasq option.
[[nodiscard]] inline auto boot_address_fault(std::string_view address)
    -> std::optional<std::string> {
    if (address.empty() || address.size() > 255) {
        return "a boot node address is 1 to 255 characters";
    }
    for (const char c : address) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_' || c == ':' ||
                        c == '[' || c == ']';
        if (!ok) {
            return "the boot node address holds a character other than letters, digits and "
                   ".-_:[]";
        }
    }
    return std::nullopt;
}

[[nodiscard]] inline auto boot_url(std::string_view address) -> std::string {
    return "https://" + std::string(address);
}

// ---- provisioning files --------------------------------------------------------

// provisioning_header and discovery_provisioning_header: discovery_report.hpp.

/// The event that began the boot `h` is in: its last move into `booting`
/// (a role image) or into `wiping` (the wipe image). A host keeps that
/// file through `enrolling` and on into service, so the PCR 15 it quotes at
/// enrollment and at every renewal is the one its boot measured.
[[nodiscard]] inline auto boot_entry(const host_record& h) -> std::uint64_t {
    const auto into =
        boot_action_for(h.state) == boot_action::wipe ? host_state::wiping : host_state::booting;
    for (const auto& e : std::views::reverse(h.events)) {
        if (e.kind == event_kind::transition && e.to == into) {
            return e.seq;
        }
    }
    return 0;
}

/// The provisioning file for `h` booting through `boot_node` (see the file
/// comment). The caller has checked the boot node's address.
[[nodiscard]] inline auto provisioning_file(const host_record& h, const boot_node_record& boot_node)
    -> std::string {
    std::string out(provisioning_header);
    out += "\nhost_id " + std::to_string(h.host_id);
    out += "\nrole " + std::string(to_string(h.role));
    out += "\nkind " + std::string(to_string(h.kind));
    out += "\nimage " + std::to_string(h.image_id);
    out += "\nboot " + std::to_string(boot_entry(h));
    out += "\nboot_node " + boot_node.id;
    out += "\nboot_url " + boot_url(boot_node.address);
    if (h.state == host_state::wiping && !h.wipe_token.empty()) {
        out += "\nwipe_token " + api_detail::hex(h.wipe_token);
        // The step the wipe image's report finishes (task 12c): the boot
        // that runs it follows the step's power-on, so it is current.
        if (h.step.kind == step_kind::wipe && h.step.state_entered == h.state_entered) {
            out += "\nwipe_step " + std::to_string(h.step.seq);
        }
    }
    out += "\n";
    // A storage vm_host's service VMs, for hull (task 18): measured with
    // the rest of the file into PCR 15.
    out += render_service_vm_lines(h.layout);
    return out;
}

/// What the discovery image reads: where to report.
[[nodiscard]] inline auto discovery_provisioning_file(std::string_view mac,
                                                      const boot_node_record& boot_node)
    -> std::string {
    std::string out(discovery_provisioning_header);
    out += "\nmac " + std::string(mac);
    out += "\nboot_node " + boot_node.id;
    out += "\nboot_url " + boot_url(boot_node.address);
    out += "\n";
    return out;
}

/// The PCR 15 host `host_id` must quote in its current state entry
/// (enrollment.hpp `pcr_policy::provisioning`); nothing when it has no
/// provisioning file now (no such host, no usable boot node, or a state
/// that boots none).
[[nodiscard]] inline auto provisioning_pcr_for(const registry_state_machine<>& sm,
                                               std::uint64_t host_id) -> std::optional<bytes> {
    const auto* h = sm.host(host_id);
    if (h == nullptr) {
        return std::nullopt;
    }
    const auto action = boot_action_for(h->state);
    if (action != boot_action::role_image && action != boot_action::wipe) {
        return std::nullopt;
    }
    const auto* b = sm.boot_node(h->boot_node);
    if (b == nullptr || boot_address_fault(b->address)) {
        return std::nullopt;
    }
    const auto file = provisioning_file(*h, *b);
    return provisioning_pcr_value(
        bytes(reinterpret_cast<const std::uint8_t*>(file.data()),
              reinterpret_cast<const std::uint8_t*>(file.data()) + file.size()));
}

// ---- snapshots -----------------------------------------------------------------

/// An image a boot node serves: where it lives in S3 and what its bytes
/// hash to.
struct boot_image_ref {
    std::uint64_t image_id = 0;
    std::string name;
    std::string s3_bucket;
    std::string s3_key;
    bytes digest;

    friend auto operator==(const boot_image_ref&, const boot_image_ref&) -> bool = default;
};

struct boot_host {
    std::uint64_t host_id = 0;
    std::vector<std::string> macs;
    host_state state = host_state::registered;
    boot_action action = boot_action::discovery;
    /// For `role_image`: its image (none when the host has none yet, and
    /// it then gets `exit`).
    std::optional<boot_image_ref> image;
    /// For `role_image` and `wipe`.
    std::string provisioning;

    friend auto operator==(const boot_host&, const boot_host&) -> bool = default;
};

struct boot_snapshot {
    boot_node_record boot_node;
    /// The registry entry it was built at, and the registry's clock.
    std::uint64_t applied = 0;
    std::int64_t registry_ms = 0;
    std::vector<boot_host> hosts;
    /// MACs other boot nodes answer (their hosts', and unclaimed machines
    /// they reported).
    std::vector<std::string> foreign_macs;

    friend auto operator==(const boot_snapshot&, const boot_snapshot&) -> bool = default;
};

/// What `boot_node_id` serves now; or why it cannot serve anything (no
/// such boot node, or an address that cannot go into a URL).
[[nodiscard]] inline auto build_boot_snapshot(const registry_state_machine<>& sm,
                                              const std::string& boot_node_id)
    -> tpm2::decoded<boot_snapshot> {
    using result = tpm2::decoded<boot_snapshot>;
    const auto* b = sm.boot_node(boot_node_id);
    if (b == nullptr) {
        return result::fail("boot node " + boot_node_id + " is not registered");
    }
    if (auto e = boot_address_fault(b->address)) {
        return result::fail(*e);
    }
    boot_snapshot s;
    s.boot_node = *b;
    s.applied = sm.last_applied();
    s.registry_ms = sm.clock_ms();
    // A retired host is a tombstone whose MACs a new registration may
    // claim; it keeps getting `exit` only from MACs nobody claims again.
    std::set<std::string> claimed;
    for (const auto& [id, h] : sm.hosts()) {
        if (h.state != host_state::retired) {
            claimed.insert(h.identity.macs.begin(), h.identity.macs.end());
        }
    }
    for (const auto& [id, h] : sm.hosts()) {
        if (h.state == host_state::retired) {
            if (h.boot_node != boot_node_id) {
                continue;
            }
            boot_host bh{.host_id = id, .state = h.state, .action = boot_action::exit};
            for (const auto& m : h.identity.macs) {
                if (!claimed.contains(m)) {
                    bh.macs.push_back(m);
                }
            }
            if (!bh.macs.empty()) {
                s.hosts.push_back(std::move(bh));
            }
            continue;
        }
        if (h.boot_node != boot_node_id) {
            s.foreign_macs.insert(s.foreign_macs.end(), h.identity.macs.begin(),
                                  h.identity.macs.end());
            continue;
        }
        boot_host bh{.host_id = id, .macs = h.identity.macs, .state = h.state};
        bh.action = boot_action_for(h.state);
        if (bh.action == boot_action::role_image) {
            if (const auto* i = sm.image(h.image_id)) {
                bh.image = boot_image_ref{.image_id = i->image_id,
                                          .name = i->name,
                                          .s3_bucket = i->s3_bucket,
                                          .s3_key = i->s3_key,
                                          .digest = i->digest};
            } else {
                bh.action = boot_action::exit;
            }
        }
        if (bh.action == boot_action::role_image || bh.action == boot_action::wipe) {
            bh.provisioning = provisioning_file(h, *b);
        }
        s.hosts.push_back(std::move(bh));
    }
    for (const auto& [mac, u] : sm.unclaimed()) {
        if (u.boot_node != boot_node_id) {
            s.foreign_macs.push_back(mac);
        }
    }
    return s;
}

/// Bounds on a decoded snapshot (it is read back from the last-copy cache).
namespace boot_snapshot_limits {
inline constexpr std::size_t hosts = 65536;
inline constexpr std::size_t foreign_macs = 1U << 20U;
inline constexpr std::size_t provisioning = 4096;
inline constexpr std::size_t s3 = 1024;
}  // namespace boot_snapshot_limits

inline constexpr std::uint32_t boot_snapshot_magic = 0x4B4D4253;  // "KMBS"
inline constexpr std::uint8_t boot_snapshot_version = 1;

[[nodiscard]] inline auto encode_boot_snapshot(const boot_snapshot& s) -> std::vector<std::byte> {
    registry_codec::writer w;
    w.u32(boot_snapshot_magic).u8(boot_snapshot_version);
    w.str(s.boot_node.id)
        .octets(s.boot_node.certificate_fingerprint)
        .str(s.boot_node.address)
        .u64(s.boot_node.version)
        .i64(s.boot_node.registered_ms)
        .i64(s.boot_node.last_seen_ms);
    w.u64(s.applied).i64(s.registry_ms);
    w.u32(static_cast<std::uint32_t>(s.hosts.size()));
    for (const auto& h : s.hosts) {
        w.u64(h.host_id).u32(static_cast<std::uint32_t>(h.macs.size()));
        for (const auto& m : h.macs) {
            w.str(m);
        }
        w.u8(static_cast<std::uint8_t>(h.state)).u8(static_cast<std::uint8_t>(h.action));
        w.boolean(h.image.has_value());
        if (h.image) {
            w.u64(h.image->image_id)
                .str(h.image->name)
                .str(h.image->s3_bucket)
                .str(h.image->s3_key)
                .octets(h.image->digest);
        }
        w.str(h.provisioning);
    }
    w.u32(static_cast<std::uint32_t>(s.foreign_macs.size()));
    for (const auto& m : s.foreign_macs) {
        w.str(m);
    }
    return w.take();
}

/// Strict: every MAC canonical, every digest a SHA-256, every address and
/// count within bounds, no trailing bytes.
[[nodiscard]] inline auto decode_boot_snapshot(std::span<const std::byte> in)
    -> tpm2::decoded<boot_snapshot> {
    using result = tpm2::decoded<boot_snapshot>;
    namespace lim = boot_snapshot_limits;
    try {
        registry_codec::reader r(in);
        if (r.u32() != boot_snapshot_magic) {
            return result::fail("not a boot snapshot");
        }
        if (r.u8() != boot_snapshot_version) {
            return result::fail("unknown boot snapshot version");
        }
        boot_snapshot s;
        s.boot_node.id = r.str(registry_limits::name);
        s.boot_node.certificate_fingerprint = r.octets(registry_limits::hash);
        s.boot_node.address = r.str(registry_limits::text);
        s.boot_node.version = r.u64();
        s.boot_node.registered_ms = r.i64();
        s.boot_node.last_seen_ms = r.i64();
        if (auto e = boot_address_fault(s.boot_node.address)) {
            return result::fail(*e);
        }
        s.applied = r.u64();
        s.registry_ms = r.i64();
        auto mac = [&] {
            auto m = r.str(17);
            if (canonical_mac(m) != m) {
                throw registry_codec_error("a MAC is not canonical");
            }
            return m;
        };
        const auto n = r.count(16, lim::hosts);
        s.hosts.reserve(n);
        for (std::uint32_t i = 0; i < n; ++i) {
            boot_host h;
            h.host_id = r.u64();
            const auto m = r.count(4, registry_limits::macs);
            for (std::uint32_t j = 0; j < m; ++j) {
                h.macs.push_back(mac());
            }
            h.state = r.enumeration<host_state>(first_host_state, last_host_state);
            h.action = r.enumeration<boot_action>(1, static_cast<std::uint8_t>(boot_action::exit));
            if (r.boolean()) {
                boot_image_ref img;
                img.image_id = r.u64();
                img.name = r.str(registry_limits::name);
                img.s3_bucket = r.str(lim::s3);
                img.s3_key = r.str(lim::s3);
                img.digest = r.octets(registry_limits::hash);
                if (img.digest.size() != 32) {
                    return result::fail("an image digest is not a SHA-256");
                }
                h.image = std::move(img);
            }
            h.provisioning = r.str(lim::provisioning);
            if (h.action == boot_action::role_image && !h.image) {
                return result::fail("a host boots a role image but names none");
            }
            s.hosts.push_back(std::move(h));
        }
        const auto f = r.count(4, lim::foreign_macs);
        s.foreign_macs.reserve(f);
        for (std::uint32_t i = 0; i < f; ++i) {
            s.foreign_macs.push_back(mac());
        }
        r.expect_end("boot snapshot");
        return s;
    } catch (const registry_codec_error& e) {
        return result::fail(e.what());
    }
}

// ---- iPXE scripts --------------------------------------------------------------

/// The images a boot node serves besides its hosts' own.
struct boot_config {
    /// Booted by unknown, `registered` and `discovered` machines (task 6).
    std::optional<boot_image_ref> discovery_image;
    /// Booted by `wiping` hosts (task 12).
    std::optional<boot_image_ref> wipe_image;
    /// The iPXE binary for UEFI HTTP Boot clients (TFTP serves it from
    /// dnsmasq's root for PXE clients).
    std::optional<std::filesystem::path> ipxe_binary;
    /// Whether machines no host claims get the discovery image here.
    bool serve_discovery = true;
};

/// A boot node's own image (`discovery` or `wipe`) as its setting names
/// it: the image's SHA-256 as 64 hex digits, the name of `<digest>.efi`
/// in the image directory, optionally followed by a space and the
/// `<bucket>/<key>` an S3-backed image store fetches it from.
[[nodiscard]] inline auto parse_boot_image_setting(std::string_view name, std::string_view text)
    -> tpm2::decoded<boot_image_ref> {
    using result = tpm2::decoded<boot_image_ref>;
    const auto space = text.find(' ');
    const auto hex = text.substr(0, space);
    auto digest = hex.size() == 64 ? api_detail::unhex(hex) : std::nullopt;
    if (!digest) {
        return result::fail("the image's SHA-256 is not 64 hex digits");
    }
    boot_image_ref ref{.image_id = 0,
                       .name = std::string(name),
                       .s3_bucket = {},
                       .s3_key = {},
                       .digest = std::move(*digest)};
    if (space != std::string_view::npos) {
        const auto where = text.substr(space + 1);
        const auto slash = where.find('/');
        if (slash == 0 || slash == std::string_view::npos || slash + 1 == where.size() ||
            where.find(' ') != std::string_view::npos) {
            return result::fail("the image's S3 location is not <bucket>/<key>");
        }
        ref.s3_bucket = std::string(where.substr(0, slash));
        ref.s3_key = std::string(where.substr(slash + 1));
    }
    return ref;
}

[[nodiscard]] inline auto image_path(const bytes& digest) -> std::string {
    return "/v1/images/" + api_detail::hex(digest) + ".efi";
}

/// The name iPXE gives every image it chains, and the credential beside
/// it that systemd-stub reads (`<image>.extra.d/*.cred`): the init finds
/// the provisioning file at `/.extra/credentials/provisioning.cred`.
inline constexpr std::string_view chained_image_name = "kythira.efi";
inline constexpr std::string_view provisioning_credential = "provisioning.cred";

namespace boot_detail {

[[nodiscard]] inline auto chain_script(const std::string& base, std::string_view comment,
                                       std::string_view mac, const bytes& digest) -> std::string {
    std::string s = "#!ipxe\n# kythira-metal: " + std::string(comment) + "\n";
    s += "imgfetch --name " + std::string(chained_image_name) + ".extra.d/" +
         std::string(provisioning_credential) + " " + base +
         "/v1/provisioning?mac=" + std::string(mac) + " || goto failed\n";
    s += "chain --name " + std::string(chained_image_name) + " " + base + image_path(digest) +
         " || goto failed\n";
    s += ":failed\necho kythira-metal: the boot failed; exiting to firmware\nexit\n";
    return s;
}

[[nodiscard]] inline auto exit_script(std::string_view comment) -> std::string {
    return "#!ipxe\n# kythira-metal: " + std::string(comment) + "\nexit\n";
}

}  // namespace boot_detail

/// The iPXE script for `mac` (canonical); nothing when this boot node must
/// not answer it.
[[nodiscard]] inline auto boot_script(const boot_snapshot& s, const boot_config& cfg,
                                      const std::string& mac) -> std::optional<std::string> {
    const auto base = boot_url(s.boot_node.address);
    const auto who = "boot node " + s.boot_node.id;
    for (const auto& h : s.hosts) {
        for (const auto& m : h.macs) {
            if (m != mac) {
                continue;
            }
            const auto host = who + ", host " + std::to_string(h.host_id) + " (" +
                              std::string(to_string(h.state)) + ")";
            switch (h.action) {
                case boot_action::discovery:
                    if (!cfg.discovery_image) {
                        return boot_detail::exit_script(host + ": no discovery image is set");
                    }
                    return boot_detail::chain_script(base, host + ": discovery", mac,
                                                     cfg.discovery_image->digest);
                case boot_action::role_image:
                    return boot_detail::chain_script(base, host + ": image " + h.image->name, mac,
                                                     h.image->digest);
                case boot_action::wipe:
                    if (!cfg.wipe_image) {
                        return boot_detail::exit_script(host + ": no wipe image is set");
                    }
                    return boot_detail::chain_script(base, host + ": wipe", mac,
                                                     cfg.wipe_image->digest);
                case boot_action::exit:
                    return boot_detail::exit_script(host + ": nothing to boot");
            }
        }
    }
    for (const auto& m : s.foreign_macs) {
        if (m == mac) {
            return std::nullopt;
        }
    }
    if (!cfg.serve_discovery) {
        return std::nullopt;
    }
    if (!cfg.discovery_image) {
        return boot_detail::exit_script(who + ": no discovery image is set");
    }
    return boot_detail::chain_script(base, who + ": discovery", mac, cfg.discovery_image->digest);
}

/// The provisioning file `mac` fetches; nothing when it has none here.
[[nodiscard]] inline auto provisioning_for(const boot_snapshot& s, const boot_config& cfg,
                                           const std::string& mac) -> std::optional<std::string> {
    for (const auto& h : s.hosts) {
        for (const auto& m : h.macs) {
            if (m != mac) {
                continue;
            }
            if (h.action == boot_action::discovery) {
                return discovery_provisioning_file(mac, s.boot_node);
            }
            if (h.provisioning.empty()) {
                return std::nullopt;
            }
            return h.provisioning;
        }
    }
    for (const auto& m : s.foreign_macs) {
        if (m == mac) {
            return std::nullopt;
        }
    }
    if (!cfg.serve_discovery) {
        return std::nullopt;
    }
    return discovery_provisioning_file(mac, s.boot_node);
}

/// What host `host_id` should be booting, for its last-known-good copy
/// (az-cold-start task 4, image_boot_cache.hpp): `{"action": ...}`, and for
/// a role image also the image's digest and the provisioning file it is
/// served with now (no wipe token: a wiping host's action is `wipe`).
/// Nothing when this node does not boot that host.
[[nodiscard]] inline auto lkg_answer(const boot_snapshot& s, std::uint64_t host_id)
    -> std::optional<std::string> {
    for (const auto& h : s.hosts) {
        if (h.host_id != host_id) {
            continue;
        }
        boost::json::object o;
        o["host_id"] = h.host_id;
        if (h.action == boot_action::role_image && h.image && !h.provisioning.empty()) {
            o["action"] = "role_image";
            o["image"] = api_detail::hex(h.image->digest);
            const auto sha = tpm2::digest(
                tpm2::alg::sha256,
                tpm2::byte_view(reinterpret_cast<const std::uint8_t*>(h.provisioning.data()),
                                h.provisioning.size()));
            o["provisioning_sha256"] = api_detail::hex(sha);
            o["provisioning"] = h.provisioning;
        } else {
            o["action"] = h.action == boot_action::role_image ? std::string_view("exit")
                                                              : to_string(h.action);
        }
        return boost::json::serialize(o) + "\n";
    }
    return std::nullopt;
}

// ---- dnsmasq ---------------------------------------------------------------------

/// The supervised dnsmasq's settings (design "proxyDHCP, not DHCP").
struct dnsmasq_settings {
    /// The LAN interface; empty for every interface.
    std::string interface;
    /// The LAN's IPv4 network address, for `dhcp-range=<it>,proxy`.
    std::string proxy_subnet;
    /// The directory TFTP serves; it holds only the iPXE binary.
    std::string tftp_root;
    std::string ipxe_file = "snponly.efi";
};

namespace boot_detail {

[[nodiscard]] inline auto token_ok(std::string_view s, std::string_view extra) -> bool {
    if (s.empty() || s.size() > 255) {
        return false;
    }
    for (const char c : s) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9') || extra.find(c) != std::string_view::npos;
        if (!ok) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] inline auto ipv4_ok(std::string_view s) -> bool {
    int parts = 0;
    std::size_t i = 0;
    while (i <= s.size()) {
        const auto dot = s.find('.', i);
        const auto part = s.substr(i, dot == std::string_view::npos ? s.size() - i : dot - i);
        if (part.empty() || part.size() > 3 || (part.size() > 1 && part[0] == '0')) {
            return false;
        }
        int v = 0;
        for (const char c : part) {
            if (c < '0' || c > '9') {
                return false;
            }
            v = v * 10 + (c - '0');
        }
        if (v > 255) {
            return false;
        }
        ++parts;
        if (dot == std::string_view::npos) {
            break;
        }
        i = dot + 1;
    }
    return parts == 4;
}

}  // namespace boot_detail

/// Why `d` cannot be written into a dnsmasq configuration, or nothing.
[[nodiscard]] inline auto dnsmasq_settings_fault(const dnsmasq_settings& d)
    -> std::optional<std::string> {
    if (!d.interface.empty() &&
        (d.interface.size() > 15 || !boot_detail::token_ok(d.interface, ".-_"))) {
        return "the interface name is not a Linux interface name";
    }
    if (!boot_detail::ipv4_ok(d.proxy_subnet)) {
        return "the proxy subnet is not an IPv4 address";
    }
    if (d.tftp_root.empty() || d.tftp_root[0] != '/' ||
        !boot_detail::token_ok(d.tftp_root, "/.-_")) {
        return "the TFTP root is not an absolute path of letters, digits and /.-_";
    }
    if (!boot_detail::token_ok(d.ipxe_file, ".-_")) {
        return "the iPXE file name holds a character other than letters, digits and .-_";
    }
    return std::nullopt;
}

/// The configuration the boot layer writes for its dnsmasq child: proxyDHCP
/// only (no address is ever offered, Requirement 4.1), TFTP serving only the
/// iPXE binary (4.2), no DNS; the hosts assigned here tagged `mine`, other
/// boot nodes' MACs ignored (15.4), and with `serve_discovery` off every
/// other MAC ignored too. iPXE itself (user class `iPXE`) gets no offer: its
/// embedded script fetches `/v1/boot` over HTTPS. UEFI HTTP Boot clients get
/// the iPXE binary's HTTPS URL. The caller has checked `d`.
[[nodiscard]] inline auto dnsmasq_config(const boot_snapshot& s, const boot_config& cfg,
                                         const dnsmasq_settings& d) -> std::string {
    const auto base = boot_url(s.boot_node.address);
    std::string out = "# Written by the kythira-metal boot layer for boot node " + s.boot_node.id +
                      "\n# at registry entry " + std::to_string(s.applied) +
                      "; rewritten on every change, do not edit.\n";
    out += "port=0\n";
    if (!d.interface.empty()) {
        out += "interface=" + d.interface + "\nbind-dynamic\n";
    }
    out += "dhcp-range=" + d.proxy_subnet + ",proxy\n";
    out += "enable-tftp\ntftp-root=" + d.tftp_root + "\ntftp-no-fail\n";
    out += "dhcp-userclass=set:ipxe,iPXE\n";
    out += "dhcp-vendorclass=set:httpboot,HTTPClient\n";
    std::set<std::string> mine;
    for (const auto& h : s.hosts) {
        mine.insert(h.macs.begin(), h.macs.end());
    }
    for (const auto& m : mine) {
        out += "dhcp-host=" + m + ",set:mine\n";
    }
    std::set<std::string> foreign(s.foreign_macs.begin(), s.foreign_macs.end());
    for (const auto& m : foreign) {
        if (!mine.contains(m)) {
            out += "dhcp-host=" + m + ",ignore\n";
        }
    }
    if (!cfg.serve_discovery) {
        out += "dhcp-ignore=tag:!mine\n";
    }
    out += "dhcp-ignore=tag:ipxe\n";
    out += "pxe-prompt=\"kythira-metal\",0\n";
    out += "pxe-service=tag:!httpboot,X86-64_EFI,\"kythira-metal iPXE\"," + d.ipxe_file + "\n";
    out += "dhcp-option-force=tag:httpboot,60,HTTPClient\n";
    out += "dhcp-boot=tag:httpboot," + base + "/v1/ipxe/" + d.ipxe_file + "\n";
    return out;
}

// ---- the uplink and the image store ----------------------------------------------

/// One renewal step (`begin` or `finish`, task 8b-3) from host `host_id`
/// under its certificate of serial `serial_hex`, at `now_ms`: the status
/// and JSON answer, or nothing when the registry was unreachable.
/// `make_renewal_handler` (enrollment_service.hpp) builds the data
/// layer's; the simulated hosts renew through it (task 14a-2).
using host_renewal_handler = std::function<std::optional<std::pair<unsigned, std::string>>(
    std::string_view step, std::string_view body, std::uint64_t host_id,
    std::string_view serial_hex, std::int64_t now_ms)>;

/// One enrollment step (`begin` or `finish`, task 8b) for a host the boot
/// node `boot_node` relays for (none beside the data layer), at `now_ms`:
/// the status and JSON answer, or nothing when the registry was
/// unreachable. `make_enrollment_handler` (enrollment_service.hpp) builds
/// the data layer's.
using enrollment_handler = std::function<std::optional<std::pair<unsigned, std::string>>(
    std::string_view step, std::string_view body, const std::optional<std::string>& boot_node,
    std::int64_t now_ms)>;

/// How a boot node reaches the data layer (Requirement 4.5).
class boot_uplink {
public:
    boot_uplink() = default;
    boot_uplink(const boot_uplink&) = delete;
    auto operator=(const boot_uplink&) -> boot_uplink& = delete;
    boot_uplink(boot_uplink&&) = delete;
    auto operator=(boot_uplink&&) -> boot_uplink& = delete;
    virtual ~boot_uplink() = default;

    /// What this boot node serves now; or why not (unreachable, or the
    /// boot node is not registered).
    [[nodiscard]] virtual auto snapshot() -> tpm2::decoded<boot_snapshot> = 0;
    /// Relays a discovery report; nothing when the data layer did not take
    /// it (unreachable, or it did not commit in time).
    [[nodiscard]] virtual auto discovery(const discovery_report& report)
        -> std::optional<discovery_answer> = 0;
    /// Relays a host's signed self-check report (host_checks_wire.hpp)
    /// unchanged: the data layer's status and answer, or nothing when it
    /// was unreachable.
    [[nodiscard]] virtual auto checks(std::string_view body)
        -> std::optional<std::pair<unsigned, std::string>> {
        (void)body;
        return std::nullopt;
    }
    /// Relays a wipe image's report (wipe_wire.hpp) unchanged, the same
    /// way (task 12b).
    [[nodiscard]] virtual auto wipe(std::string_view body)
        -> std::optional<std::pair<unsigned, std::string>> {
        (void)body;
        return std::nullopt;
    }
    /// Relays a host's enrollment step (`begin` or `finish`, task 8b)
    /// unchanged, the same way.
    [[nodiscard]] virtual auto enroll(std::string_view step, std::string_view body)
        -> std::optional<std::pair<unsigned, std::string>> {
        (void)step;
        (void)body;
        return std::nullopt;
    }
};

/// The uplink of a boot layer beside the data layer: the registry itself.
class local_uplink final : public boot_uplink {
public:
    using clock = std::function<std::int64_t()>;

    local_uplink(registry_access& registry, std::string boot_node_id, clock now_ms)
        : _registry(registry), _id(std::move(boot_node_id)), _now(std::move(now_ms)) {}

    [[nodiscard]] auto snapshot() -> tpm2::decoded<boot_snapshot> override {
        std::optional<tpm2::decoded<boot_snapshot>> out;
        if (!_registry.read([&](const registry_state_machine<>& sm) {
                out.emplace(build_boot_snapshot(sm, _id));
            })) {
            return tpm2::decoded<boot_snapshot>::fail("the registry is unreachable");
        }
        return std::move(*out);
    }
    [[nodiscard]] auto discovery(const discovery_report& report)
        -> std::optional<discovery_answer> override {
        return accept_discovery(_registry, _id, report, _now());
    }
    /// Takes self-check reports, verified with `v` (which must outlive
    /// this); without one they are refused.
    auto take_checks(const checks_verifier* v) -> void { _checks = v; }
    [[nodiscard]] auto checks(std::string_view body)
        -> std::optional<std::pair<unsigned, std::string>> override {
        if (_checks == nullptr) {
            return std::pair{501U, encode_checks_answer({.status = 501,
                                                         .detail = "this data layer has no "
                                                                   "CA for host certificates"})};
        }
        const auto a = accept_checks(_registry, *_checks, body, _id, _now());
        if (a.status == 503) {
            return std::nullopt;
        }
        return std::pair{a.status, encode_checks_answer(a)};
    }
    [[nodiscard]] auto wipe(std::string_view body)
        -> std::optional<std::pair<unsigned, std::string>> override {
        const auto a = accept_wipe(_registry, body, _id, _now());
        if (a.status == 503) {
            return std::nullopt;
        }
        return std::pair{a.status, encode_checks_answer(a)};
    }
    /// Serves enrollment with `h`; without one (no CA configured) it is
    /// refused.
    auto take_enrollment(enrollment_handler h) -> void { _enroll = std::move(h); }
    [[nodiscard]] auto enroll(std::string_view step, std::string_view body)
        -> std::optional<std::pair<unsigned, std::string>> override {
        if (!_enroll) {
            return std::pair{501U, encode_error_reply("not_allowed",
                                                      "this data layer has no CA to issue host "
                                                      "certificates with")};
        }
        return _enroll(step, body, _id, _now());
    }

private:
    registry_access& _registry;
    std::string _id;
    clock _now;
    const checks_verifier* _checks = nullptr;
    enrollment_handler _enroll;
};

/// Where image bytes come from: a file whose SHA-256 is `digest`, or
/// nothing when this store does not hold it (yet).
class image_store {
public:
    image_store() = default;
    image_store(const image_store&) = delete;
    auto operator=(const image_store&) -> image_store& = delete;
    image_store(image_store&&) = delete;
    auto operator=(image_store&&) -> image_store& = delete;
    virtual ~image_store() = default;

    [[nodiscard]] virtual auto find(const boot_image_ref& image)
        -> std::optional<std::filesystem::path> = 0;
};

/// Images already on disk as `<dir>/<digest hex>.efi`, each checked
/// against its digest the first time it is served and again whenever its
/// size or modification time changes.
class directory_image_store final : public image_store {
public:
    explicit directory_image_store(std::filesystem::path dir) : _dir(std::move(dir)) {}

    [[nodiscard]] auto find(const boot_image_ref& image)
        -> std::optional<std::filesystem::path> override {
        if (image.digest.size() != 32) {
            return std::nullopt;
        }
        auto path = _dir / (api_detail::hex(image.digest) + ".efi");
        std::error_code ec;
        const auto size = std::filesystem::file_size(path, ec);
        if (ec) {
            return std::nullopt;
        }
        const auto mtime = std::filesystem::last_write_time(path, ec);
        if (ec) {
            return std::nullopt;
        }
        const std::scoped_lock lock(_mutex);
        auto& seen = _checked[path.string()];
        if (seen.size == size && seen.mtime == mtime && seen.ok) {
            return path;
        }
        seen = {.size = size, .mtime = mtime, .ok = sha256_file(path) == image.digest};
        return seen.ok ? std::optional(path) : std::nullopt;
    }

private:
    struct check {
        std::uintmax_t size = 0;
        std::filesystem::file_time_type mtime;
        bool ok = false;
    };

    static auto sha256_file(const std::filesystem::path& path) -> bytes {
        std::unique_ptr<FILE, int (*)(FILE*)> f(std::fopen(path.c_str(), "rb"), &std::fclose);
        if (!f) {
            return {};
        }
        std::unique_ptr<EVP_MD_CTX, void (*)(EVP_MD_CTX*)> ctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
        if (!ctx || EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) != 1) {
            return {};
        }
        std::vector<unsigned char> buf(1U << 16U);
        for (;;) {
            const auto n = std::fread(buf.data(), 1, buf.size(), f.get());
            if (n > 0 && EVP_DigestUpdate(ctx.get(), buf.data(), n) != 1) {
                return {};
            }
            if (n < buf.size()) {
                break;
            }
        }
        if (std::ferror(f.get()) != 0) {
            return {};
        }
        bytes out(32);
        unsigned int len = 0;
        if (EVP_DigestFinal_ex(ctx.get(), out.data(), &len) != 1 || len != 32) {
            return {};
        }
        return out;
    }

    std::filesystem::path _dir;
    std::mutex _mutex;
    std::map<std::string, check> _checked;
};

// ---- the HTTP surface --------------------------------------------------------------

struct boot_request {
    std::string method;
    /// Path and query, as on the request line.
    std::string target;
    std::string body;
};

struct boot_response {
    unsigned status = 200;
    std::string content_type = "text/plain";
    std::string body;
    /// When set, the body is this file's content (an image).
    std::optional<std::filesystem::path> file;
};

/// The longest request target and discovery body the boot surface reads.
inline constexpr std::size_t max_boot_target = 512;

namespace boot_detail {

[[nodiscard]] inline auto percent_decode(std::string_view s) -> std::optional<std::string> {
    std::string out;
    out.reserve(s.size());
    for (std::size_t i = 0; i < s.size(); ++i) {
        if (s[i] != '%') {
            out.push_back(s[i] == '+' ? ' ' : s[i]);
            continue;
        }
        if (i + 2 >= s.size()) {
            return std::nullopt;
        }
        auto b = api_detail::unhex(s.substr(i + 1, 2));
        if (!b) {
            return std::nullopt;
        }
        out.push_back(static_cast<char>((*b)[0]));
        i += 2;
    }
    return out;
}

/// The `mac` query parameter of `query`, canonical; nothing when it is
/// missing, repeated or not a MAC address.
[[nodiscard]] inline auto mac_param(std::string_view query) -> std::optional<std::string> {
    std::optional<std::string> out;
    std::size_t i = 0;
    while (i <= query.size()) {
        const auto amp = query.find('&', i);
        const auto pair =
            query.substr(i, amp == std::string_view::npos ? query.size() - i : amp - i);
        if (pair.starts_with("mac=")) {
            if (out) {
                return std::nullopt;
            }
            auto v = percent_decode(pair.substr(4));
            if (!v) {
                return std::nullopt;
            }
            auto m = canonical_mac(*v);
            if (!m) {
                return std::nullopt;
            }
            out = std::move(*m);
        }
        if (amp == std::string_view::npos) {
            break;
        }
        i = amp + 1;
    }
    return out;
}

/// The `host` parameter of `query`: once, a decimal id above 0.
[[nodiscard]] inline auto host_param(std::string_view query) -> std::optional<std::uint64_t> {
    std::optional<std::uint64_t> out;
    std::size_t i = 0;
    while (i <= query.size()) {
        const auto amp = query.find('&', i);
        const auto pair =
            query.substr(i, amp == std::string_view::npos ? query.size() - i : amp - i);
        if (pair.starts_with("host=")) {
            const auto v = pair.substr(5);
            std::uint64_t id = 0;
            const auto [p, ec] = std::from_chars(v.data(), v.data() + v.size(), id);
            if (out || ec != std::errc() || p != v.data() + v.size() || id == 0) {
                return std::nullopt;
            }
            out = id;
        }
        if (amp == std::string_view::npos) {
            break;
        }
        i = amp + 1;
    }
    return out;
}

[[nodiscard]] inline auto error(unsigned status, std::string_view message) -> boot_response {
    return {.status = status, .body = std::string(message) + "\n"};
}

}  // namespace boot_detail

/// The boot surface without a transport: every route a host or the
/// discovery image calls (task 5b serves it over HTTPS on the LAN).
///
/// - `GET /v1/boot?mac=<mac>`: the iPXE script (`boot_script`).
/// - `GET /v1/provisioning?mac=<mac>`: the provisioning file.
/// - `GET /v1/lkg?host=<id>`: what that host should be booting, which a
///   host booted from its last-known-good copy compares with the copy
///   (`lkg_answer`).
/// - `GET /v1/images/<sha256>.efi`: an image this node has a reason to
///   serve, from the image store.
/// - `GET /v1/ipxe/<file>`: the iPXE binary, for UEFI HTTP Boot.
/// - `POST /v1/discovery`: a discovery report, relayed to the data layer;
///   503 while the uplink is down, so nothing changes until it is back.
/// - `POST /v1/checks`: a host's signed self-check report
///   (host_checks_wire.hpp), relayed unchanged; the data layer's answer,
///   or 503 while the uplink is down.
/// - `POST /v1/enroll/begin`, `POST /v1/enroll/finish`: a host's TPM
///   enrollment (enrollment_json.hpp, task 8b), relayed the same way.
///
/// Before the first snapshot every route answers 503. A MAC this node must
/// not answer gets 404, as does anything else unknown. Thread-safe:
/// `refresh` may run beside `handle`.
class boot_server {
public:
    boot_server(boot_config cfg, boot_uplink& uplink, image_store& images)
        : _cfg(std::move(cfg)), _uplink(uplink), _images(images) {}

    /// Pulls a fresh snapshot. False when the uplink gave none; the last
    /// one keeps serving (Requirement 14.5).
    auto refresh() -> bool {
        auto s = _uplink.snapshot();
        const std::scoped_lock lock(_mutex);
        if (!s) {
            _connected = false;
            _last_error = s.error();
            return false;
        }
        _connected = true;
        _last_error.clear();
        _snapshot = std::make_shared<const boot_snapshot>(std::move(s).value());
        return true;
    }

    /// Serves `s` until the next successful refresh: the last-copy cache
    /// read back at start (Requirement 14.5).
    auto restore(boot_snapshot s) -> void {
        const std::scoped_lock lock(_mutex);
        _snapshot = std::make_shared<const boot_snapshot>(std::move(s));
    }

    [[nodiscard]] auto current() const -> std::shared_ptr<const boot_snapshot> {
        const std::scoped_lock lock(_mutex);
        return _snapshot;
    }
    [[nodiscard]] auto connected() const -> bool {
        const std::scoped_lock lock(_mutex);
        return _connected;
    }
    [[nodiscard]] auto last_error() const -> std::string {
        const std::scoped_lock lock(_mutex);
        return _last_error;
    }
    [[nodiscard]] auto config() const -> const boot_config& { return _cfg; }

    [[nodiscard]] auto handle(const boot_request& req) -> boot_response {
        namespace bd = boot_detail;
        if (req.target.size() > max_boot_target) {
            return bd::error(414, "the request target is too long");
        }
        const auto q = req.target.find('?');
        const std::string_view path = std::string_view(req.target).substr(0, q);
        const std::string_view query = q == std::string::npos
                                           ? std::string_view()
                                           : std::string_view(req.target).substr(q + 1);
        const auto snap = current();
        const bool get = req.method == "GET" || req.method == "HEAD";
        if (path == "/v1/discovery") {
            if (req.method != "POST") {
                return bd::error(405, "use POST");
            }
            return discovery(req.body);
        }
        if (path == "/v1/checks") {
            if (req.method != "POST") {
                return bd::error(405, "use POST");
            }
            if (req.body.size() > max_checks_body) {
                return bd::error(413, "the report is larger than 512 KiB");
            }
            auto r = _uplink.checks(req.body);
            if (!r) {
                return bd::error(503, "the data layer is unreachable; send the report again");
            }
            return {.status = r->first,
                    .content_type = "application/json",
                    .body = std::move(r->second)};
        }
        if (path == "/v1/enroll/begin" || path == "/v1/enroll/finish" ||
            path == "/v1/enroll/window") {
            // A host's enrollment (task 8b), relayed unchanged: the data
            // layer answers it from the registry.
            if (req.method != "POST") {
                return bd::error(405, "use POST");
            }
            if (req.body.size() > max_enrollment_body) {
                return bd::error(413, "the request is larger than 64 KiB");
            }
            auto r = _uplink.enroll(path.substr(path.rfind('/') + 1), req.body);
            if (!r) {
                return bd::error(503, "the data layer is unreachable; send the request again");
            }
            return {.status = r->first,
                    .content_type = "application/json",
                    .body = std::move(r->second)};
        }
        if (path == "/v1/wipe") {
            // The wipe image's report (task 12b): its token, not a
            // certificate, says whose it is.
            if (req.method != "POST") {
                return bd::error(405, "use POST");
            }
            if (req.body.size() > max_wipe_body) {
                return bd::error(413, "the report is larger than 256 KiB");
            }
            auto r = _uplink.wipe(req.body);
            if (!r) {
                return bd::error(503, "the data layer is unreachable; send the report again");
            }
            return {.status = r->first,
                    .content_type = "application/json",
                    .body = std::move(r->second)};
        }
        if (path == "/v1/boot" || path == "/v1/provisioning") {
            if (!get) {
                return bd::error(405, "use GET");
            }
            if (!snap) {
                return bd::error(503, "this boot node has not reached the data layer yet");
            }
            const auto mac = bd::mac_param(query);
            if (!mac) {
                return bd::error(400, "mac must be given once, as a MAC address");
            }
            const auto out = path == "/v1/boot" ? boot_script(*snap, _cfg, *mac)
                                                : provisioning_for(*snap, _cfg, *mac);
            if (!out) {
                return bd::error(404, "this boot node does not answer " + *mac);
            }
            return {.body = *out};
        }
        if (path == "/v1/lkg") {
            if (!get) {
                return bd::error(405, "use GET");
            }
            if (!snap) {
                return bd::error(503, "this boot node has not reached the data layer yet");
            }
            const auto id = bd::host_param(query);
            if (!id) {
                return bd::error(400, "host must be given once, as a host id");
            }
            auto out = lkg_answer(*snap, *id);
            if (!out) {
                return bd::error(404, "this boot node does not boot host " + std::to_string(*id));
            }
            return {.content_type = "application/json", .body = std::move(*out)};
        }
        if (path.starts_with("/v1/images/")) {
            if (!get) {
                return bd::error(405, "use GET");
            }
            if (!snap) {
                return bd::error(503, "this boot node has not reached the data layer yet");
            }
            const auto name = path.substr(11);
            if (name.size() != 68 || !name.ends_with(".efi")) {
                return bd::error(404, "no such image");
            }
            auto digest = api_detail::unhex(name.substr(0, 64));
            if (!digest) {
                return bd::error(404, "no such image");
            }
            const auto ref = served_image(*snap, *digest);
            if (!ref) {
                return bd::error(404, "this boot node serves no image with that digest");
            }
            auto file = _images.find(*ref);
            if (!file) {
                return bd::error(503, "the image is not in this boot node's cache yet");
            }
            return {.content_type = "application/efi", .file = std::move(file)};
        }
        if (path.starts_with("/v1/ipxe/")) {
            if (!get) {
                return bd::error(405, "use GET");
            }
            if (!_cfg.ipxe_binary || path.substr(9) != _cfg.ipxe_binary->filename().string()) {
                return bd::error(404, "no such file");
            }
            return {.content_type = "application/efi", .file = _cfg.ipxe_binary};
        }
        return bd::error(404, "no such route");
    }

private:
    [[nodiscard]] auto served_image(const boot_snapshot& s, const bytes& digest) const
        -> std::optional<boot_image_ref> {
        for (const auto& h : s.hosts) {
            if (h.action == boot_action::role_image && h.image && h.image->digest == digest) {
                return h.image;
            }
        }
        for (const auto* i : {&_cfg.discovery_image, &_cfg.wipe_image}) {
            if (*i && (*i)->digest == digest) {
                return *i;
            }
        }
        return std::nullopt;
    }

    [[nodiscard]] auto discovery(const std::string& body) -> boot_response {
        namespace bd = boot_detail;
        auto report = decode_discovery_report(body);
        if (!report) {
            return bd::error(400, report.error());
        }
        if (!connected()) {
            return bd::error(503, "the data layer is unreachable; report again later");
        }
        auto answer = _uplink.discovery(*report);
        if (!answer) {
            return bd::error(503, "the data layer did not take the report; report again later");
        }
        boost::json::object o;
        o["outcome"] = to_string(answer->outcome);
        if (answer->host_id != 0) {
            o["host_id"] = answer->host_id;
        }
        if (!answer->detail.empty()) {
            o["message"] = answer->detail;
        }
        const unsigned status = answer->outcome == discovery_outcome::refused ? 409 : 200;
        return {.status = status,
                .content_type = "application/json",
                .body = boost::json::serialize(o)};
    }

    boot_config _cfg;
    boot_uplink& _uplink;
    image_store& _images;
    mutable std::mutex _mutex;
    std::shared_ptr<const boot_snapshot> _snapshot;
    bool _connected = false;
    std::string _last_error;
};

}  // namespace kythira::metal
