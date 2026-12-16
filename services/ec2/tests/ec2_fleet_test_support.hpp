// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// Shared by the fleet and signer tests: an in-process server group whose
// "leader changes" rebuild the state machine from the last snapshot plus
// the log tail, with proposals that can be lost before or after they
// commit, and report and registration helpers.

#include <boost/test/unit_test.hpp>

#include <kythira/ec2/ec2_ed25519.hpp>
#include <kythira/ec2/ec2_fleet.hpp>
#include <kythira/ec2/ec2_server_group.hpp>

#include "ec2_signing_test_support.hpp"
#include "proto/report.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

namespace kythira::ec2::test::fleet {

namespace ec2 = kythira::ec2;
namespace p = ak::proto;

inline constexpr std::uint64_t s7 = 7;
inline constexpr std::uint64_t s8 = 8;
inline constexpr std::uint16_t key1 = 1;

/// A replicated log of server-group commands. "Leader changes" rebuild the
/// leader from the last snapshot plus the log tail; `lose_next` drops the
/// answer of the next proposals (before or after they commit), as a
/// proposal that timed out would.
struct group_cluster {
    std::vector<std::vector<std::byte>> log;
    std::vector<std::byte> snapshot;
    std::uint64_t snapshot_index = 0;
    ec2::server_group_state_machine leader;
    std::size_t lose_before_commit = 0;
    std::size_t lose_after_commit = 0;
    /// Every report a submit newly recorded, per (server, boot, seq).
    std::map<std::tuple<std::uint64_t, std::uint64_t, std::uint64_t>, int> recorded;

    auto propose(std::uint64_t /*server*/, std::vector<std::byte> cmd)
        -> std::optional<std::vector<std::byte>> {
        if (lose_before_commit > 0) {
            --lose_before_commit;
            return std::nullopt;
        }
        const auto before = snapshot_of_reports();
        log.push_back(cmd);
        auto r = leader.apply(log.back(), log.size());
        note_recorded(cmd, before);
        if (lose_after_commit > 0) {
            --lose_after_commit;
            return std::nullopt;
        }
        return r;
    }

    auto run(const ec2::server_command& c) -> ec2::server_group_result {
        auto r = propose(0, ec2::encode_command(c));
        BOOST_REQUIRE(r.has_value());
        return ec2::decode_server_result(*r);
    }

    void take_snapshot() {
        snapshot = leader.get_state();
        snapshot_index = log.size();
    }

    void change_leader() {
        ec2::server_group_state_machine fresh;
        if (!snapshot.empty()) {
            fresh.restore_from_snapshot(snapshot, snapshot_index);
        }
        for (auto i = snapshot_index; i < log.size(); ++i) {
            (void)fresh.apply(log[i], i + 1);
        }
        BOOST_REQUIRE(fresh.get_state() == leader.get_state());
        leader = std::move(fresh);
    }

    auto backend(ec2::outbound_source extra = {}) -> std::unique_ptr<ec2::server_group_backend> {
        return std::make_unique<ec2::server_group_backend>(
            [this](std::uint64_t s, std::vector<std::byte> c) { return propose(s, std::move(c)); },
            [this](std::uint64_t s) -> std::optional<ec2::server_record> {
                const auto* r = leader.server(s);
                if (r == nullptr) {
                    return std::nullopt;
                }
                return *r;
            },
            std::move(extra));
    }

private:
    // Per server: (boot, last seq) before a command, to see what it added.
    auto snapshot_of_reports() const
        -> std::map<std::uint64_t, std::pair<std::uint64_t, std::uint64_t>> {
        std::map<std::uint64_t, std::pair<std::uint64_t, std::uint64_t>> m;
        for (const auto& [id, s] : leader.servers()) {
            m[id] = {s._boot_id, s._last_report_seq};
        }
        return m;
    }

    void note_recorded(
        const std::vector<std::byte>& cmd,
        const std::map<std::uint64_t, std::pair<std::uint64_t, std::uint64_t>>& before) {
        const auto c = ec2::decode_server_command(cmd);
        const auto* sub = std::get_if<ec2::submit_reports_command>(&c);
        if (sub == nullptr) {
            return;
        }
        std::uint64_t last = 0;
        if (const auto it = before.find(sub->_server_id);
            it != before.end() && it->second.first == sub->_boot_id) {
            last = it->second.second;
        }
        for (const auto& bytes : sub->_reports) {
            const auto rep = p::decode_report(bytes);
            BOOST_REQUIRE(rep.has_value());
            if (rep->report_seq <= last) {
                continue;
            }
            if (rep->report_seq != last + 1) {
                break;  // the data layer stops at a gap
            }
            ++recorded[{sub->_server_id, sub->_boot_id, rep->report_seq}];
            last = rep->report_seq;
        }
    }
};

inline auto report_bytes(std::uint64_t server, std::uint64_t seq, p::ReportBody body)
    -> std::vector<std::byte> {
    auto b = p::encode_report({.server_id = server, .report_seq = seq, .body = std::move(body)});
    BOOST_REQUIRE(b.has_value());
    return *b;
}

inline auto vm_exited(std::uint64_t vm) -> p::ReportBody {
    return p::VmExitedReport{
        .vm_id = vm, .exit_status = 0, .reason = p::ExitReason::guest_shutdown};
}

inline auto inventory(std::uint64_t boot, std::vector<std::uint64_t> vms,
                      std::map<std::uint32_t, std::uint64_t> networks = {}) -> p::ReportBody {
    p::Inventory inv;
    inv.boot_id = boot;
    inv.cores_total = 64;
    inv.cores_free = 60;
    for (const auto v : vms) {
        inv.vms.push_back({.vm_id = v, .vcpus = 2, .memory_mib = 1024});
    }
    for (const auto& [vni, version] : networks) {
        inv.networks.push_back({.vni = vni, .map_version = version});
    }
    return inv;
}

inline auto register_cmd(std::uint64_t server, std::vector<std::string> addrs = {})
    -> ec2::register_server_command {
    return {._server_id = server, ._domain = {1, 2, 3}, ._storage_addresses = std::move(addrs)};
}

inline auto controller_keys() -> std::map<std::uint16_t, ec2::ed25519_public> {
    return {{key1, ec2::test::fixed<32>(ec2::test::rfc_test1_public)}};
}

}  // namespace kythira::ec2::test::fleet
