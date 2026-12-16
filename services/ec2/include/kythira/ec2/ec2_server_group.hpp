// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_server_group.hpp
/// @brief The server group: what the controller knows about each antikythera
///        server, as a replicated state machine
///        (`.kiro/specs/ec2-compatible-api/` task 5, design "Partitioning",
///        Requirements 5.1-5.4, 5.6 and 5.7).
///
/// ### What a server record holds
///
/// - **Registration**: the operator (or metal, once a host is enrolled)
///   registers a server with its failure-domain path `(cell, spine, rack)`
///   (design "Placement spreads each account down the failure-domain
///   path", used by task 7) and the IP addresses its storage roles listen
///   on, which the storage CA puts in a hold role's certificate. Reports
///   from a server nobody registered are refused, so the link closes.
/// - **Reports** (Requirement 5.3): the newest inventory and every report
///   since, as the bytes helm sent, deduplicated by `(boot_id,
///   report_seq)`. A report helm sent twice (helm replays what it has not
///   seen acknowledged after every reconnect) changes nothing. The fleet
///   acknowledges a report only once `submit_reports` has committed it, so
///   a fleet node crash never loses a report helm has forgotten. At most
///   `k_max_reports` are kept; older ones are dropped and counted.
/// - **Reconciliation** (Requirement 5.4): each new inventory is compared
///   with what the controller expects the server to hold (the VMs, local
///   volumes and networks with their mapping versions that workflows record
///   with `set_expected`). The differences are kept as findings for the
///   workers to repair or raise as faults; nothing is assumed.
/// - **Link and silence** (Requirement 5.6): link up and down and the last
///   time a server was heard from, all stamped with the leader's clock in
///   the command, so every replica decides alike. Silence changes nothing
///   on the server and is not loss: a silent server's instances stay
///   `running` with status checks `insufficient-data`. Loss is the
///   operator's decision (`declare_lost`), or, when a cluster opts in with
///   `_auto_lost_after_ms`, a worker's after that much silence; it stays
///   until the operator reinstates the server.
/// - **Enrollment** (Requirement 5.7): each helm's secure-element transport
///   key from its `enrollment` report, the storage roles' pending
///   `cert_request`s, and the certificates the storage CA issued
///   (`record_certificate`), which the fleet sends back as
///   `role_certificate` records.
/// - **Command sequence floor** (Requirement 5.5): the `last_command_seq`
///   the newest inventory reported; task 6's sequence numbers resume from
///   the larger of it and the committed number.
///
/// Built only under `KYTHIRA_EC2_FLEET`: reports are decoded with
/// antikythera's codecs.

#include <kythira/ec2/ec2_codec.hpp>

#include "proto/report.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <utility>
#include <variant>
#include <vector>

namespace kythira::ec2 {

/// Where a server sits (design "Placement spreads each account down the
/// failure-domain path"). Zero means the level was not reported.
struct failure_domain {
    std::uint32_t _cell = 0;
    std::uint32_t _spine = 0;
    std::uint32_t _rack = 0;
    friend auto operator==(const failure_domain&, const failure_domain&) -> bool = default;
};

/// The controller's own view of a server (not what it reported).
enum class server_status : std::uint8_t {
    registered,  ///< never connected yet
    up,          ///< connected (silence is judged at read time)
    lost,        ///< declared lost; stays until reinstated
};

/// What workflows record a server should hold (Requirement 5.4).
struct expected_state {
    std::set<std::uint64_t> _vms{};
    std::set<std::uint64_t> _local_volumes{};
    std::map<std::uint32_t, std::uint64_t> _networks;  ///< vni -> map_version
    friend auto operator==(const expected_state&, const expected_state&) -> bool = default;
};

/// One difference between an inventory and the expected state.
enum class finding_kind : std::uint8_t {
    vm_missing,          ///< expected, not reported: repair or fault
    vm_unexpected,       ///< reported, not expected: fault (never adopted)
    volume_missing,      ///< a local volume expected, not reported
    volume_unexpected,   ///< a local volume reported, not expected
    network_missing,     ///< a VNI expected on the server, not reported
    network_unexpected,  ///< a VNI reported, not expected
    map_behind,          ///< reported mapping version older than committed: resend
};
inline constexpr std::uint8_t k_max_finding_kind =
    static_cast<std::uint8_t>(finding_kind::map_behind);

struct finding {
    finding_kind _kind = finding_kind::vm_missing;
    std::uint64_t _id = 0;        ///< VM, volume or VNI
    std::uint64_t _reported = 0;  ///< map_behind: the reported version
    std::uint64_t _expected = 0;  ///< map_behind: the committed version
    friend auto operator==(const finding&, const finding&) -> bool = default;
};

/// Compares an inventory with what the controller expects (Requirement
/// 5.4). Ordered by kind, then ID, so every replica computes the same list.
[[nodiscard]] inline auto reconcile(const expected_state& want, const ak::proto::Inventory& inv)
    -> std::vector<finding> {
    std::vector<finding> out;
    std::set<std::uint64_t> vms;
    for (const auto& vm : inv.vms) {
        vms.insert(vm.vm_id);
    }
    std::set<std::uint64_t> volumes;
    for (const auto& v : inv.volumes) {
        volumes.insert(v.volume_id);
    }
    std::map<std::uint32_t, std::uint64_t> networks;
    for (const auto& n : inv.networks) {
        networks[n.vni] = n.map_version;
    }
    const auto diff = [&out](const auto& a, const auto& b, finding_kind k) {
        for (const auto id : a) {
            if (!b.contains(id)) {
                out.push_back({._kind = k, ._id = id});
            }
        }
    };
    diff(want._vms, vms, finding_kind::vm_missing);
    diff(vms, want._vms, finding_kind::vm_unexpected);
    diff(want._local_volumes, volumes, finding_kind::volume_missing);
    diff(volumes, want._local_volumes, finding_kind::volume_unexpected);
    for (const auto& [vni, version] : want._networks) {
        const auto it = networks.find(vni);
        if (it == networks.end()) {
            out.push_back({._kind = finding_kind::network_missing, ._id = vni});
        }
    }
    for (const auto& [vni, version] : networks) {
        if (!want._networks.contains(vni)) {
            out.push_back({._kind = finding_kind::network_unexpected, ._id = vni});
        }
    }
    for (const auto& [vni, version] : want._networks) {
        const auto it = networks.find(vni);
        if (it != networks.end() && it->second < version) {
            out.push_back({._kind = finding_kind::map_behind,
                           ._id = vni,
                           ._reported = it->second,
                           ._expected = version});
        }
    }
    std::stable_sort(out.begin(), out.end(), [](const finding& a, const finding& b) {
        return std::pair{a._kind, a._id} < std::pair{b._kind, b._id};
    });
    return out;
}

/// A storage role's pending certificate request.
struct cert_request_record {
    ak::proto::StorageRole _role = ak::proto::StorageRole::hold;
    std::vector<std::byte> _csr;  ///< DER PKCS#10
    std::uint64_t _boot_id = 0;
    std::uint64_t _report_seq = 0;
    friend auto operator==(const cert_request_record&, const cert_request_record&)
        -> bool = default;
};

/// A helm's secure-element transport key (enrollment report).
struct transport_key_record {
    std::uint16_t _kem = 0;
    std::array<std::byte, ak::proto::transport_key_size> _key{};
    friend auto operator==(const transport_key_record&, const transport_key_record&)
        -> bool = default;
};

inline constexpr std::size_t k_max_reports = 1024;

struct server_record {
    std::uint64_t _server_id = 0;
    failure_domain _domain{};
    std::vector<std::string> _storage_addresses{};
    server_status _status = server_status::registered;
    // link
    bool _connected = false;
    std::uint64_t _boot_id = 0;
    std::uint64_t _last_report_seq = 0;  ///< within _boot_id
    std::int64_t _last_seen_ms = 0;
    std::int64_t _lost_at_ms = 0;
    // reports
    std::vector<std::byte> _inventory;  ///< the newest inventory report, as sent
    std::uint64_t _inventory_boot_id = 0;
    std::uint64_t _reported_command_seq = 0;
    std::deque<std::vector<std::byte>> _reports;  ///< every report since the inventory
    std::uint64_t _reports_dropped = 0;
    std::uint64_t _malformed_reports = 0;
    // reconciliation
    expected_state _expected{};
    std::vector<finding> _findings{};
    // enrollment
    std::optional<transport_key_record> _transport_key{};
    std::map<std::uint8_t, cert_request_record> _pending_certs{};
    std::map<std::uint8_t, std::vector<std::byte>> _certificates;  ///< slot -> DER chain

    friend auto operator==(const server_record&, const server_record&) -> bool = default;
};

// ---- commands ----------------------------------------------------------

struct register_server_command {
    std::uint64_t _server_id = 0;
    failure_domain _domain{};
    std::vector<std::string> _storage_addresses{};
};
struct link_up_command {
    std::uint64_t _server_id = 0;
    std::uint64_t _boot_id = 0;
    std::int64_t _now_ms = 0;
};
struct link_down_command {
    std::uint64_t _server_id = 0;
    std::uint64_t _boot_id = 0;  ///< the connection's; a stale down is ignored
    std::int64_t _now_ms = 0;
};
struct submit_reports_command {
    std::uint64_t _server_id = 0;
    std::uint64_t _boot_id = 0;
    std::int64_t _now_ms = 0;
    std::vector<std::vector<std::byte>> _reports;  ///< report payloads, in arrival order
};
struct declare_lost_command {
    std::uint64_t _server_id = 0;
    std::int64_t _now_ms = 0;
};
struct reinstate_command {
    std::uint64_t _server_id = 0;
};
struct record_certificate_command {
    std::uint64_t _server_id = 0;
    std::uint8_t _slot = 0;
    std::uint64_t _report_seq = 0;  ///< of the request it answers
    std::vector<std::byte> _chain;  ///< DER, leaf first; empty: the request was refused
};
struct set_expected_command {
    std::uint64_t _server_id = 0;
    expected_state _expected{};
};

using server_command = std::variant<register_server_command, link_up_command, link_down_command,
                                    submit_reports_command, declare_lost_command, reinstate_command,
                                    record_certificate_command, set_expected_command>;

enum class server_group_status : std::uint8_t {
    ok,
    invalid,         ///< the command does not decode
    unknown_server,  ///< nobody registered this server
    wrong_server,    ///< a report names another server
    lost,            ///< the server was declared lost; reinstate it first
    stale,           ///< an answer to a request that is no longer pending
};
inline constexpr std::uint8_t k_max_server_group_status =
    static_cast<std::uint8_t>(server_group_status::stale);

struct server_group_result {
    server_group_status _status = server_group_status::ok;
    /// submit_reports: every report up to this sequence (in the command's
    /// boot) is committed, so the fleet may acknowledge it.
    std::uint64_t _acked_seq = 0;
    std::uint32_t _accepted = 0;    ///< reports newly recorded
    std::uint32_t _duplicates = 0;  ///< reports already recorded
    std::uint32_t _findings = 0;    ///< after an inventory: differences found
    friend auto operator==(const server_group_result&, const server_group_result&)
        -> bool = default;
};

inline constexpr std::uint8_t k_server_command_version = 1;
inline constexpr std::uint8_t k_server_snapshot_version = 1;

namespace detail {

inline auto write_domain(codec::writer& w, const failure_domain& d) -> void {
    w.u32(d._cell).u32(d._spine).u32(d._rack);
}
inline auto read_domain(codec::reader& r) -> failure_domain {
    failure_domain d;
    d._cell = r.u32();
    d._spine = r.u32();
    d._rack = r.u32();
    return d;
}
inline auto write_strings(codec::writer& w, const std::vector<std::string>& v) -> void {
    w.u32(static_cast<std::uint32_t>(v.size()));
    for (const auto& s : v) {
        w.str(s);
    }
}
inline auto read_strings(codec::reader& r) -> std::vector<std::string> {
    std::vector<std::string> v(r.count(4));
    for (auto& s : v) {
        s = r.str();
    }
    return v;
}
inline auto write_expected(codec::writer& w, const expected_state& e) -> void {
    w.u32(static_cast<std::uint32_t>(e._vms.size()));
    for (const auto v : e._vms) {
        w.u64(v);
    }
    w.u32(static_cast<std::uint32_t>(e._local_volumes.size()));
    for (const auto v : e._local_volumes) {
        w.u64(v);
    }
    w.u32(static_cast<std::uint32_t>(e._networks.size()));
    for (const auto& [vni, version] : e._networks) {
        w.u32(vni).u64(version);
    }
}
inline auto read_expected(codec::reader& r) -> expected_state {
    expected_state e;
    for (auto n = r.count(8); n > 0; --n) {
        e._vms.insert(r.u64());
    }
    for (auto n = r.count(8); n > 0; --n) {
        e._local_volumes.insert(r.u64());
    }
    for (auto n = r.count(12); n > 0; --n) {
        const auto vni = r.u32();
        e._networks[vni] = r.u64();
    }
    return e;
}
inline auto read_bytes(codec::reader& r) -> std::vector<std::byte> {
    return r.bytes();
}

}  // namespace detail

[[nodiscard]] inline auto encode_command(const server_command& c) -> std::vector<std::byte> {
    codec::writer w;
    w.u8(k_server_command_version).u8(static_cast<std::uint8_t>(c.index()));
    std::visit(
        [&w](const auto& v) {
            using T = std::decay_t<decltype(v)>;
            if constexpr (std::is_same_v<T, register_server_command>) {
                w.u64(v._server_id);
                detail::write_domain(w, v._domain);
                detail::write_strings(w, v._storage_addresses);
            } else if constexpr (std::is_same_v<T, link_up_command>) {
                w.u64(v._server_id).u64(v._boot_id).i64(v._now_ms);
            } else if constexpr (std::is_same_v<T, link_down_command>) {
                w.u64(v._server_id).u64(v._boot_id).i64(v._now_ms);
            } else if constexpr (std::is_same_v<T, submit_reports_command>) {
                w.u64(v._server_id).u64(v._boot_id).i64(v._now_ms);
                w.u32(static_cast<std::uint32_t>(v._reports.size()));
                for (const auto& r : v._reports) {
                    w.bytes(r);
                }
            } else if constexpr (std::is_same_v<T, declare_lost_command>) {
                w.u64(v._server_id).i64(v._now_ms);
            } else if constexpr (std::is_same_v<T, reinstate_command>) {
                w.u64(v._server_id);
            } else if constexpr (std::is_same_v<T, record_certificate_command>) {
                w.u64(v._server_id).u8(v._slot).u64(v._report_seq).bytes(v._chain);
            } else if constexpr (std::is_same_v<T, set_expected_command>) {
                w.u64(v._server_id);
                detail::write_expected(w, v._expected);
            }
        },
        c);
    return w.take();
}

[[nodiscard]] inline auto decode_server_command(std::span<const std::byte> bytes)
    -> server_command {
    codec::reader r(bytes);
    if (r.u8() != k_server_command_version) {
        throw ec2_codec_error("ec2 codec: unknown server command version");
    }
    const auto kind = r.u8();
    server_command out;
    switch (kind) {
        case 0: {
            register_server_command c;
            c._server_id = r.u64();
            c._domain = detail::read_domain(r);
            c._storage_addresses = detail::read_strings(r);
            out = std::move(c);
            break;
        }
        case 1: {
            link_up_command c;
            c._server_id = r.u64();
            c._boot_id = r.u64();
            c._now_ms = r.i64();
            out = c;
            break;
        }
        case 2: {
            link_down_command c;
            c._server_id = r.u64();
            c._boot_id = r.u64();
            c._now_ms = r.i64();
            out = c;
            break;
        }
        case 3: {
            submit_reports_command c;
            c._server_id = r.u64();
            c._boot_id = r.u64();
            c._now_ms = r.i64();
            for (auto n = r.count(4); n > 0; --n) {
                c._reports.push_back(r.bytes());
            }
            out = std::move(c);
            break;
        }
        case 4: {
            declare_lost_command c;
            c._server_id = r.u64();
            c._now_ms = r.i64();
            out = c;
            break;
        }
        case 5: {
            reinstate_command c;
            c._server_id = r.u64();
            out = c;
            break;
        }
        case 6: {
            record_certificate_command c;
            c._server_id = r.u64();
            c._slot = r.u8();
            c._report_seq = r.u64();
            c._chain = r.bytes();
            out = std::move(c);
            break;
        }
        case 7: {
            set_expected_command c;
            c._server_id = r.u64();
            c._expected = detail::read_expected(r);
            out = std::move(c);
            break;
        }
        default:
            throw ec2_codec_error("ec2 codec: unknown server command");
    }
    r.expect_end("server command");
    return out;
}

[[nodiscard]] inline auto encode_result(const server_group_result& r) -> std::vector<std::byte> {
    codec::writer w;
    w.u8(static_cast<std::uint8_t>(r._status))
        .u64(r._acked_seq)
        .u32(r._accepted)
        .u32(r._duplicates)
        .u32(r._findings);
    return w.take();
}

[[nodiscard]] inline auto decode_server_result(std::span<const std::byte> bytes)
    -> server_group_result {
    codec::reader r(bytes);
    server_group_result out;
    out._status = r.enumeration<server_group_status>(k_max_server_group_status);
    out._acked_seq = r.u64();
    out._accepted = r.u32();
    out._duplicates = r.u32();
    out._findings = r.u32();
    r.expect_end("server group result");
    return out;
}

/// The server group's state machine (kythira::state_machine shape: apply,
/// get_state, restore_from_snapshot).
class server_group_state_machine {
public:
    // ---- kythira::state_machine -------------------------------------------

    auto apply(const std::vector<std::byte>& command, std::uint64_t index)
        -> std::vector<std::byte> {
        _last_applied = index;
        server_command c;
        try {
            c = decode_server_command(command);
        } catch (const ec2_codec_error&) {
            return encode_result({._status = server_group_status::invalid});
        }
        return encode_result(std::visit([this](auto& v) { return apply_one(v); }, c));
    }

    [[nodiscard]] auto get_state() const -> std::vector<std::byte> {
        codec::writer w;
        w.u8(k_server_snapshot_version).u32(static_cast<std::uint32_t>(_servers.size()));
        for (const auto& [id, s] : _servers) {
            w.u64(id);
            detail::write_domain(w, s._domain);
            detail::write_strings(w, s._storage_addresses);
            w.u8(static_cast<std::uint8_t>(s._status)).boolean(s._connected);
            w.u64(s._boot_id).u64(s._last_report_seq).i64(s._last_seen_ms).i64(s._lost_at_ms);
            w.bytes(s._inventory).u64(s._inventory_boot_id).u64(s._reported_command_seq);
            w.u32(static_cast<std::uint32_t>(s._reports.size()));
            for (const auto& r : s._reports) {
                w.bytes(r);
            }
            w.u64(s._reports_dropped).u64(s._malformed_reports);
            detail::write_expected(w, s._expected);
            w.u32(static_cast<std::uint32_t>(s._findings.size()));
            for (const auto& f : s._findings) {
                w.u8(static_cast<std::uint8_t>(f._kind))
                    .u64(f._id)
                    .u64(f._reported)
                    .u64(f._expected);
            }
            w.boolean(s._transport_key.has_value());
            if (s._transport_key) {
                w.u16(s._transport_key->_kem).raw(s._transport_key->_key);
            }
            w.u32(static_cast<std::uint32_t>(s._pending_certs.size()));
            for (const auto& [slot, req] : s._pending_certs) {
                w.u8(slot).u8(static_cast<std::uint8_t>(req._role)).bytes(req._csr);
                w.u64(req._boot_id).u64(req._report_seq);
            }
            w.u32(static_cast<std::uint32_t>(s._certificates.size()));
            for (const auto& [slot, chain] : s._certificates) {
                w.u8(slot).bytes(chain);
            }
        }
        return w.take();
    }

    auto restore_from_snapshot(const std::vector<std::byte>& data, std::uint64_t index) -> void {
        codec::reader r(data);
        if (r.u8() != k_server_snapshot_version) {
            throw ec2_codec_error("ec2 codec: unknown server group snapshot version");
        }
        std::map<std::uint64_t, server_record> servers;
        for (auto n = r.count(8); n > 0; --n) {
            server_record s;
            s._server_id = r.u64();
            s._domain = detail::read_domain(r);
            s._storage_addresses = detail::read_strings(r);
            s._status =
                r.enumeration<server_status>(static_cast<std::uint8_t>(server_status::lost));
            s._connected = r.boolean();
            s._boot_id = r.u64();
            s._last_report_seq = r.u64();
            s._last_seen_ms = r.i64();
            s._lost_at_ms = r.i64();
            s._inventory = r.bytes();
            s._inventory_boot_id = r.u64();
            s._reported_command_seq = r.u64();
            for (auto m = r.count(4); m > 0; --m) {
                s._reports.push_back(r.bytes());
            }
            s._reports_dropped = r.u64();
            s._malformed_reports = r.u64();
            s._expected = detail::read_expected(r);
            for (auto m = r.count(25); m > 0; --m) {
                finding f;
                f._kind = r.enumeration<finding_kind>(k_max_finding_kind);
                f._id = r.u64();
                f._reported = r.u64();
                f._expected = r.u64();
                s._findings.push_back(f);
            }
            if (r.boolean()) {
                transport_key_record k;
                k._kem = r.u16();
                const auto key = r.take(k._key.size());
                std::ranges::copy(key, k._key.begin());
                s._transport_key = k;
            }
            for (auto m = r.count(22); m > 0; --m) {
                const auto slot = r.u8();
                cert_request_record req;
                req._role = static_cast<ak::proto::StorageRole>(r.u8());
                req._csr = r.bytes();
                req._boot_id = r.u64();
                req._report_seq = r.u64();
                s._pending_certs[slot] = std::move(req);
            }
            for (auto m = r.count(5); m > 0; --m) {
                const auto slot = r.u8();
                s._certificates[slot] = r.bytes();
            }
            const auto id = s._server_id;
            servers.emplace(id, std::move(s));
        }
        r.expect_end("server group snapshot");
        _servers = std::move(servers);
        _last_applied = index;
    }

    [[nodiscard]] auto last_applied_index() const noexcept -> std::uint64_t {
        return _last_applied;
    }

    // ---- reads ---------------------------------------------------------------

    [[nodiscard]] auto server(std::uint64_t id) const -> const server_record* {
        const auto it = _servers.find(id);
        return it == _servers.end() ? nullptr : &it->second;
    }
    [[nodiscard]] auto servers() const -> const std::map<std::uint64_t, server_record>& {
        return _servers;
    }

    /// Whether a server is heard from now: connected and not silent for
    /// longer than `silence_ms` (Requirement 5.6). A server that is not is
    /// still `up` in its record; only its status checks change.
    [[nodiscard]] auto reachable(std::uint64_t id, std::int64_t now_ms,
                                 std::int64_t silence_ms) const -> bool {
        const auto* s = server(id);
        return s != nullptr && s->_status == server_status::up && s->_connected &&
               now_ms - s->_last_seen_ms <= silence_ms;
    }

    /// The decoded newest inventory, if any.
    [[nodiscard]] auto inventory(std::uint64_t id) const -> std::optional<ak::proto::Inventory> {
        const auto* s = server(id);
        if (s == nullptr || s->_inventory.empty()) {
            return std::nullopt;
        }
        auto rep = ak::proto::decode_report(s->_inventory);
        if (!rep) {
            return std::nullopt;
        }
        return std::get<ak::proto::Inventory>(rep->body);
    }

private:
    auto apply_one(const register_server_command& c) -> server_group_result {
        if (c._server_id == 0) {
            return {._status = server_group_status::invalid};
        }
        auto& s = _servers[c._server_id];
        s._server_id = c._server_id;
        s._domain = c._domain;
        s._storage_addresses = c._storage_addresses;
        return {};
    }

    auto apply_one(const link_up_command& c) -> server_group_result {
        auto* s = find(c._server_id);
        if (s == nullptr) {
            return {._status = server_group_status::unknown_server};
        }
        if (s->_status == server_status::lost) {
            return {._status = server_group_status::lost};
        }
        s->_status = server_status::up;
        s->_connected = true;
        s->_last_seen_ms = std::max(s->_last_seen_ms, c._now_ms);
        if (c._boot_id != s->_boot_id) {
            // A new helm boot: its report sequence restarts.
            s->_boot_id = c._boot_id;
            s->_last_report_seq = 0;
        }
        return {._acked_seq = s->_last_report_seq};
    }

    auto apply_one(const link_down_command& c) -> server_group_result {
        auto* s = find(c._server_id);
        if (s == nullptr) {
            return {._status = server_group_status::unknown_server};
        }
        // A down from an older connection must not mark a newer one down.
        if (c._boot_id == s->_boot_id) {
            s->_connected = false;
        }
        return {};
    }

    auto apply_one(const submit_reports_command& c) -> server_group_result {
        auto* s = find(c._server_id);
        if (s == nullptr) {
            return {._status = server_group_status::unknown_server};
        }
        if (s->_status == server_status::lost) {
            return {._status = server_group_status::lost};
        }
        if (c._boot_id != s->_boot_id) {
            s->_boot_id = c._boot_id;
            s->_last_report_seq = 0;
        }
        s->_last_seen_ms = std::max(s->_last_seen_ms, c._now_ms);
        server_group_result out;
        for (const auto& bytes : c._reports) {
            auto rep = ak::proto::decode_report(bytes);
            if (!rep) {
                // The fleet decoded it before submitting, so only a codec
                // disagreement gets here; count it and keep going.
                ++s->_malformed_reports;
                continue;
            }
            if (rep->server_id != c._server_id) {
                return {._status = server_group_status::wrong_server,
                        ._acked_seq = s->_last_report_seq};
            }
            if (rep->report_seq <= s->_last_report_seq) {
                ++out._duplicates;
                continue;
            }
            if (rep->report_seq != s->_last_report_seq + 1) {
                // A gap: an earlier report never committed (a proposal that
                // timed out, a batch lost with its connection). Acks are
                // cumulative, so accepting this one would let helm forget
                // the missing ones. Stop here; the fleet closes the link and
                // helm replays everything unacknowledged in order.
                break;
            }
            s->_last_report_seq = rep->report_seq;
            ++out._accepted;
            record(*s, *rep, bytes, out);
        }
        out._acked_seq = s->_last_report_seq;
        return out;
    }

    auto record(server_record& s, const ak::proto::Report& rep, const std::vector<std::byte>& bytes,
                server_group_result& out) -> void {
        namespace p = ak::proto;
        if (const auto* inv = std::get_if<p::Inventory>(&rep.body)) {
            s._inventory = bytes;
            s._inventory_boot_id = inv->boot_id;
            s._reported_command_seq = inv->last_command_seq;
            s._reports.clear();
            s._findings = reconcile(s._expected, *inv);
            out._findings = static_cast<std::uint32_t>(s._findings.size());
            return;
        }
        if (const auto* e = std::get_if<p::Enrollment>(&rep.body)) {
            s._transport_key = transport_key_record{._kem = e->kem, ._key = e->transport_key};
        } else if (const auto* cr = std::get_if<p::CertRequest>(&rep.body)) {
            s._pending_certs[cr->slot] = cert_request_record{._role = cr->role,
                                                             ._csr = cr->csr,
                                                             ._boot_id = s._boot_id,
                                                             ._report_seq = rep.report_seq};
        }
        s._reports.push_back(bytes);
        while (s._reports.size() > k_max_reports) {
            s._reports.pop_front();
            ++s._reports_dropped;
        }
    }

    auto apply_one(const declare_lost_command& c) -> server_group_result {
        auto* s = find(c._server_id);
        if (s == nullptr) {
            return {._status = server_group_status::unknown_server};
        }
        if (s->_status != server_status::lost) {
            s->_status = server_status::lost;
            s->_connected = false;
            s->_lost_at_ms = c._now_ms;
        }
        return {};
    }

    auto apply_one(const reinstate_command& c) -> server_group_result {
        auto* s = find(c._server_id);
        if (s == nullptr) {
            return {._status = server_group_status::unknown_server};
        }
        if (s->_status == server_status::lost) {
            s->_status = server_status::registered;
            s->_lost_at_ms = 0;
        }
        return {};
    }

    auto apply_one(const record_certificate_command& c) -> server_group_result {
        auto* s = find(c._server_id);
        if (s == nullptr) {
            return {._status = server_group_status::unknown_server};
        }
        const auto it = s->_pending_certs.find(c._slot);
        if (it == s->_pending_certs.end() || it->second._report_seq != c._report_seq) {
            // A newer request replaced the one this answers, or another
            // leader already answered it.
            return {._status = server_group_status::stale};
        }
        s->_pending_certs.erase(it);
        if (!c._chain.empty()) {
            s->_certificates[c._slot] = c._chain;
        }
        return {};
    }

    auto apply_one(const set_expected_command& c) -> server_group_result {
        auto* s = find(c._server_id);
        if (s == nullptr) {
            return {._status = server_group_status::unknown_server};
        }
        s->_expected = c._expected;
        // Judge the newest inventory against the new expectation, so a
        // finding never outlives the change that resolved it.
        if (!s->_inventory.empty()) {
            if (auto rep = ak::proto::decode_report(s->_inventory)) {
                s->_findings = reconcile(s->_expected, std::get<ak::proto::Inventory>(rep->body));
            }
        }
        return {._findings = static_cast<std::uint32_t>(s->_findings.size())};
    }

    auto find(std::uint64_t id) -> server_record* {
        const auto it = _servers.find(id);
        return it == _servers.end() ? nullptr : &it->second;
    }

    std::map<std::uint64_t, server_record> _servers{};
    std::uint64_t _last_applied = 0;
};

}  // namespace kythira::ec2
