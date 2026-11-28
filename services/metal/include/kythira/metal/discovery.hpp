// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file discovery.hpp
/// @brief The discovery report a netbooted machine sends, and what the data
///        layer does with it (.kiro/specs/metal-host-lifecycle/ task 5,
///        Requirements 3.1-3.4, 15.4 and 16.2).
///
/// The discovery image (task 6) POSTs one JSON object to its boot node's
/// `/v1/discovery`, then powers the machine off:
///
/// ```
/// {"mac": "02:00:00:00:0a:01",            the interface it booted from
///  "macs": ["02:00:00:00:0a:01", ...],    every interface, the booting one included
///  "serial": "SIM-1",                     SMBIOS system serial ("" if none)
///  "ek_hash": "<64 hex>",                 SHA-256 of the EK's TPMT_PUBLIC; "" with no TPM
///  "cpu": {"model": "...", "cores": 16},
///  "memory_bytes": 68719476736,
///  "drives": [{"serial": "...", "model": "...", "bytes": 4000787030016,
///              "boot": false, "rotational": false}],
///  "nics": [{"mac": "...", "speed_mbps": 25000}]}
/// ```
///
/// The body comes from any machine on the LAN, so the decoder is strict:
/// unknown, missing or mistyped fields, non-canonical MACs, a booting MAC
/// missing from `macs`, a malformed EK hash, text that is not printable
/// ASCII and anything past the bounds below are refused, with the first
/// fault named.
///
/// `accept_discovery` is the data layer's half (design "Enrollment", first
/// arrow). A report from a MAC no host claims becomes an unclaimed record
/// (`report_unclaimed_command`), which the operator registers from; a
/// report from a `registered` host assigned to the reporting boot node
/// moves it to `discovered` (Requirement 3.3). A report from a host another
/// boot node drives changes nothing (Requirement 15.4), and so does one
/// whose serial or EK hash differs from the registration: a machine that
/// borrows a registered host's MAC is not that host.

#include <kythira/metal/enrollment_json.hpp>
#include <kythira/metal/metal_api.hpp>
#include <kythira/metal/registry.hpp>

#include <cstdint>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::metal {

/// Bounds on a discovery report.
namespace discovery_limits {
inline constexpr std::size_t text = 128;
inline constexpr std::size_t macs = registry_limits::macs;
inline constexpr std::size_t drives = 64;
inline constexpr std::size_t nics = registry_limits::macs;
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

/// Requirement 3.4: `storage` when at least one data drive is outside the
/// boot path, `diskless` otherwise. The operator confirms it at
/// registration.
[[nodiscard]] inline auto derived_class(const discovery_report& r) -> host_class {
    for (const auto& d : r.drives) {
        if (!d.boot && d.bytes > 0) {
            return host_class::storage;
        }
    }
    return host_class::diskless;
}

namespace discovery_detail {

/// Printable ASCII, at most `discovery_limits::text` bytes.
[[nodiscard]] inline auto printable(std::string_view s) -> bool {
    if (s.size() > discovery_limits::text) {
        return false;
    }
    for (const char c : s) {
        if (c < 0x20 || c > 0x7E) {
            return false;
        }
    }
    return true;
}

/// Reads `key` as a MAC address in canonical form, faulting otherwise.
inline auto mac_field(detail::fields& f, std::string_view key) -> std::string {
    auto s = f.string(key);
    if (!s.empty() && canonical_mac(s) != s) {
        f.fault(key, "is not a canonical MAC address (lower-case, colon-separated)");
        return {};
    }
    return s;
}

inline auto text_field(detail::fields& f, std::string_view key) -> std::string {
    auto s = f.string(key);
    if (!printable(s)) {
        f.fault(key, "is not printable ASCII of at most 128 bytes");
        return {};
    }
    return s;
}

}  // namespace discovery_detail

[[nodiscard]] inline auto decode_discovery_report(std::string_view body)
    -> tpm2::decoded<discovery_report> {
    using result = tpm2::decoded<discovery_report>;
    namespace dd = discovery_detail;
    auto o = detail::parse_object(body);
    if (!o) {
        return result::fail(o.error());
    }
    detail::fields f(*o, "");
    discovery_report r;
    r.mac = dd::mac_field(f, "mac");
    if (const auto* macs = f.array("macs")) {
        if (macs->size() > discovery_limits::macs) {
            f.fault("macs", "lists more than 16 interfaces");
        }
        std::set<std::string> seen;
        for (const auto& m : *macs) {
            if (!m.is_string() || canonical_mac(m.as_string()) != m.as_string()) {
                f.fault("macs", "holds a value that is not a canonical MAC address");
                break;
            }
            if (!seen.emplace(m.as_string()).second) {
                f.fault("macs", "lists an interface twice");
                break;
            }
            r.macs.emplace_back(m.as_string());
        }
    }
    r.serial = dd::text_field(f, "serial");
    const auto ek = f.string("ek_hash");
    if (!ek.empty()) {
        auto b = api_detail::unhex(ek);
        if (!b || b->size() != 32) {
            f.fault("ek_hash", "is not a SHA-256 in hex");
        } else {
            r.ek_hash = std::move(*b);
        }
    }
    if (const auto* cpu = f.object("cpu")) {
        detail::fields cf(*cpu, "cpu.");
        r.cpu_model = dd::text_field(cf, "model");
        r.cpu_cores = cf.u64("cores");
        if (auto e = cf.finish(); !e.empty()) {
            return result::fail(e);
        }
    }
    r.memory_bytes = f.u64("memory_bytes");
    if (const auto* drives = f.array("drives")) {
        if (drives->size() > discovery_limits::drives) {
            return result::fail("drives lists more than 64 drives");
        }
        for (std::size_t i = 0; i < drives->size(); ++i) {
            const auto& v = (*drives)[i];
            const auto where = "drives[" + std::to_string(i) + "].";
            if (!v.is_object()) {
                return result::fail(where.substr(0, where.size() - 1) + " is not an object");
            }
            detail::fields df(v.as_object(), where);
            discovered_drive d;
            d.serial = dd::text_field(df, "serial");
            d.model = dd::text_field(df, "model");
            d.bytes = df.u64("bytes");
            d.boot = df.boolean("boot");
            d.rotational = df.boolean("rotational");
            if (auto e = df.finish(); !e.empty()) {
                return result::fail(e);
            }
            r.drives.push_back(std::move(d));
        }
    }
    if (const auto* nics = f.array("nics")) {
        if (nics->size() > discovery_limits::nics) {
            return result::fail("nics lists more than 16 interfaces");
        }
        for (std::size_t i = 0; i < nics->size(); ++i) {
            const auto& v = (*nics)[i];
            const auto where = "nics[" + std::to_string(i) + "].";
            if (!v.is_object()) {
                return result::fail(where.substr(0, where.size() - 1) + " is not an object");
            }
            detail::fields nf(v.as_object(), where);
            discovered_nic n;
            n.mac = dd::mac_field(nf, "mac");
            n.speed_mbps = nf.u64("speed_mbps");
            if (auto e = nf.finish(); !e.empty()) {
                return result::fail(e);
            }
            r.nics.push_back(std::move(n));
        }
    }
    if (auto e = f.finish(); !e.empty()) {
        return result::fail(e);
    }
    if (r.mac.empty()) {
        return result::fail("mac is empty");
    }
    bool listed = false;
    for (const auto& m : r.macs) {
        listed = listed || m == r.mac;
    }
    if (!listed) {
        return result::fail("macs does not list the booting interface");
    }
    return r;
}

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
    o["ek_hash"] = api_detail::hex(r.ek_hash);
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

// ---- the data layer's half ---------------------------------------------------

enum class discovery_outcome : std::uint8_t {
    /// No host claims the MAC: recorded (or refreshed) as unclaimed.
    unclaimed = 1,
    /// A `registered` host: now `discovered`.
    discovered,
    /// A host past `registered` (or already moved by a duplicate report):
    /// nothing changes.
    known,
    /// A host another boot node drives (or none yet): nothing changes.
    not_assigned,
    /// The serial or EK hash differs from the registration: nothing
    /// changes.
    mismatch,
    /// The registry refused it (the unclaimed table is full, a field broke
    /// a rule): nothing changed.
    refused,
};

[[nodiscard]] constexpr auto to_string(discovery_outcome o) noexcept -> std::string_view {
    switch (o) {
        case discovery_outcome::unclaimed:
            return "unclaimed";
        case discovery_outcome::discovered:
            return "discovered";
        case discovery_outcome::known:
            return "known";
        case discovery_outcome::not_assigned:
            return "not_assigned";
        case discovery_outcome::mismatch:
            return "mismatch";
        case discovery_outcome::refused:
            return "refused";
    }
    return "unknown";
}

struct discovery_answer {
    discovery_outcome outcome = discovery_outcome::refused;
    /// The claiming host, for every outcome but `unclaimed` and `refused`.
    std::uint64_t host_id = 0;
    std::string detail;
};

/// Applies `report`, relayed by `boot_node`, to the registry. Nothing when
/// the registry could not be read or the proposal did not commit in time:
/// the boot node answers the machine that it may try again, and a retry is
/// safe (both commands are idempotent).
[[nodiscard]] inline auto accept_discovery(registry_access& registry, const std::string& boot_node,
                                           const discovery_report& report, std::int64_t now_ms)
    -> std::optional<discovery_answer> {
    const std::string actor = "boot-node/" + boot_node;
    // The proposal names the version it read, so an update between the
    // read and the proposal (a new serial, say) is checked again.
    for (int attempt = 0; attempt < 3; ++attempt) {
        std::optional<host_record> owner;
        if (!registry.read([&](const registry_state_machine<>& sm) {
                if (auto id = sm.host_by_mac(report.mac)) {
                    owner = *sm.host(*id);
                }
            })) {
            return std::nullopt;
        }
        if (!owner) {
            auto r = registry.propose({.now_ms = now_ms,
                                       .actor = actor,
                                       .op = report_unclaimed_command{.mac = report.mac,
                                                                      .macs = report.macs,
                                                                      .serial = report.serial,
                                                                      .ek_hash = report.ek_hash,
                                                                      .boot_node = boot_node}});
            if (!r) {
                return std::nullopt;
            }
            if (r->existing) {
                continue;  // registered between the read and the proposal
            }
            if (!r->ok()) {
                return discovery_answer{.outcome = discovery_outcome::refused, .detail = r->detail};
            }
            return discovery_answer{.outcome = discovery_outcome::unclaimed};
        }
        const auto& h = *owner;
        if (h.boot_node != boot_node) {
            return discovery_answer{.outcome = discovery_outcome::not_assigned,
                                    .host_id = h.host_id,
                                    .detail = h.boot_node.empty() ? "no boot node is assigned"
                                                                  : "assigned to " + h.boot_node};
        }
        if (!h.identity.serial.empty() && h.identity.serial != report.serial) {
            return discovery_answer{
                .outcome = discovery_outcome::mismatch,
                .host_id = h.host_id,
                .detail = "serial " + report.serial + " is not the registered one"};
        }
        if (h.identity.ek_hash != report.ek_hash && !h.identity.ek_hash.empty()) {
            return discovery_answer{.outcome = discovery_outcome::mismatch,
                                    .host_id = h.host_id,
                                    .detail = "the EK hash is not the registered one"};
        }
        if (h.state != host_state::registered) {
            return discovery_answer{.outcome = discovery_outcome::known, .host_id = h.host_id};
        }
        auto r = registry.propose({.now_ms = now_ms,
                                   .actor = actor,
                                   .op = transition_command{.host_id = h.host_id,
                                                            .from = host_state::registered,
                                                            .to = host_state::discovered,
                                                            .expected_version = h.version,
                                                            .reason = "discovery report"}});
        if (!r) {
            return std::nullopt;
        }
        if (r->ok()) {
            return discovery_answer{.outcome = discovery_outcome::discovered, .host_id = h.host_id};
        }
        if (r->status == registry_status::version_mismatch) {
            continue;  // the record changed since the read: check it again
        }
        if (r->status == registry_status::wrong_state) {
            // A duplicate report moved it first.
            return discovery_answer{.outcome = discovery_outcome::known, .host_id = h.host_id};
        }
        return discovery_answer{
            .outcome = discovery_outcome::refused, .host_id = h.host_id, .detail = r->detail};
    }
    return std::nullopt;
}

}  // namespace kythira::metal
