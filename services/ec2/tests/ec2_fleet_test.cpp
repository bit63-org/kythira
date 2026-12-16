// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The fleet layer, the server group and the simulated backend
// (`.kiro/specs/ec2-compatible-api/` task 5; Requirements 5.1-5.4, 5.6,
// 5.7, 6.4, 17.1 and 17.2):
//
// - the server group's state machine: registration, report deduplication
//   by (boot_id, report_seq), the newest inventory replacing what came
//   before, reconciliation findings, silence versus loss, enrollment
//   records, and snapshots;
// - the link session: the hello rule, strict records, acknowledgements
//   only after commit;
// - simulated helms over the real link codecs: signed envelopes run on the
//   hull model with every hull refusal, and a seeded property test that
//   drops reports, cuts and heals links, reboots helms, loses proposals
//   (some after they committed) and changes leaders, then checks that
//   every report is committed exactly once and no acknowledgement ever ran
//   ahead of a commit;
// - storage-role enrollment through the storage CA.

#define BOOST_TEST_MODULE ec2_fleet_test
#include <boost/test/unit_test.hpp>

#include <kythira/ec2/ec2_enrollment.hpp>
#include <kythira/ec2/ec2_fleet.hpp>
#include <kythira/ec2/ec2_server_group.hpp>
#include <kythira/ec2/ec2_sim_fleet.hpp>

#include <raft/certificate_authority.hpp>
#include <raft/certificate_provider.hpp>

#include "ec2_signing_test_support.hpp"
#include "helm/mailbox.hpp"
#include "proto/envelope.hpp"
#include "proto/server_identity.hpp"

#include <openssl/bio.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <random>
#include <set>
#include <string>
#include <vector>

namespace ec2 = kythira::ec2;
namespace p = ak::proto;
namespace mb = ak::helm::mailbox;

namespace {

constexpr std::uint64_t s7 = 7;
constexpr std::uint64_t s8 = 8;
constexpr std::uint16_t key1 = 1;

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

auto report_bytes(std::uint64_t server, std::uint64_t seq, p::ReportBody body)
    -> std::vector<std::byte> {
    auto b = p::encode_report({.server_id = server, .report_seq = seq, .body = std::move(body)});
    BOOST_REQUIRE(b.has_value());
    return *b;
}

auto vm_exited(std::uint64_t vm) -> p::ReportBody {
    return p::VmExitedReport{
        .vm_id = vm, .exit_status = 0, .reason = p::ExitReason::guest_shutdown};
}

auto inventory(std::uint64_t boot, std::vector<std::uint64_t> vms,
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

auto register_cmd(std::uint64_t server, std::vector<std::string> addrs = {})
    -> ec2::register_server_command {
    return {._server_id = server, ._domain = {1, 2, 3}, ._storage_addresses = std::move(addrs)};
}

auto controller_keys() -> std::map<std::uint16_t, ec2::ed25519_public> {
    return {{key1, ec2::test::fixed<32>(ec2::test::rfc_test1_public)}};
}

/// A signed envelope for `server`, as task 6's outbox will hold it.
auto envelope(std::uint64_t server, std::uint64_t seq, const mb::Body& body,
              std::string_view secret = ec2::test::rfc_test1_secret, std::uint16_t key_id = key1)
    -> std::vector<std::byte> {
    const ec2::test::TestSigner signer{secret};
    const auto b = mb::encode_body(body);
    const mb::Header h{.type = std::visit(
                           [](const auto& v) -> mb::Type {
                               using T = std::decay_t<decltype(v)>;
                               if constexpr (std::is_same_v<T, mb::CreateVm>) {
                                   return mb::Type::create_vm;
                               } else if constexpr (std::is_same_v<T, mb::DestroyVm>) {
                                   return mb::Type::destroy_vm;
                               } else {
                                   return mb::Type::create_network;
                               }
                           },
                           body),
                       .seq = seq,
                       .body_len = static_cast<std::uint16_t>(b.size()),
                       .key_id = key_id,
                       .server_id = server};
    const auto slot = signer.signed_slot(h, b);
    auto env = p::encode_envelope({.server_id = server, .key_id = key_id, .slot = slot});
    BOOST_REQUIRE(env.has_value());
    return {env->begin(), env->end()};
}

/// The test's outbox: records it wants on each server's link.
struct test_outbox {
    std::map<std::uint64_t, std::vector<ec2::outbound_record>> records;
    auto add(std::uint64_t server, std::string key, std::vector<std::byte> env) -> void {
        records[server].push_back(
            {._key = std::move(key), ._type = p::RecordType::envelope, ._payload = std::move(env)});
    }
    auto source() -> ec2::outbound_source {
        return [this](std::uint64_t s) {
            const auto it = records.find(s);
            return it == records.end() ? std::vector<ec2::outbound_record>{} : it->second;
        };
    }
};

auto committed_kinds(const ec2::server_record& s) -> std::vector<p::ReportKind> {
    std::vector<p::ReportKind> out;
    for (const auto& b : s._reports) {
        out.push_back(p::report_kind(p::decode_report(b)->body));
    }
    return out;
}

}  // namespace

// ---- server group ---------------------------------------------------------

BOOST_AUTO_TEST_CASE(reports_deduplicate_by_boot_and_sequence) {
    group_cluster g;
    g.run(register_cmd(s7));
    BOOST_TEST((g.run(ec2::link_up_command{s7, 100, 10})._status == ec2::server_group_status::ok));
    auto r = g.run(ec2::submit_reports_command{
        s7, 100, 20, {report_bytes(s7, 1, vm_exited(1)), report_bytes(s7, 2, vm_exited(2))}});
    BOOST_TEST(r._accepted == 2U);
    BOOST_TEST(r._acked_seq == 2U);
    // helm replays 2 with 3 after a reconnect.
    r = g.run(ec2::submit_reports_command{
        s7, 100, 30, {report_bytes(s7, 2, vm_exited(2)), report_bytes(s7, 3, vm_exited(3))}});
    BOOST_TEST(r._accepted == 1U);
    BOOST_TEST(r._duplicates == 1U);
    BOOST_TEST(r._acked_seq == 3U);
    BOOST_TEST(g.leader.server(s7)->_reports.size() == 3U);
    BOOST_TEST(g.leader.server(s7)->_last_seen_ms == 30);

    // A new boot restarts the sequence: 1 is new again.
    BOOST_TEST(g.run(ec2::link_up_command{s7, 200, 40})._acked_seq == 0U);
    r = g.run(ec2::submit_reports_command{s7, 200, 50, {report_bytes(s7, 1, vm_exited(9))}});
    BOOST_TEST(r._accepted == 1U);
    BOOST_TEST(r._acked_seq == 1U);
}

BOOST_AUTO_TEST_CASE(unknown_wrong_and_lost_servers_are_refused) {
    group_cluster g;
    BOOST_TEST((g.run(ec2::link_up_command{s7, 1, 0})._status ==
                ec2::server_group_status::unknown_server));
    g.run(register_cmd(s7));
    BOOST_TEST((
        g.run(ec2::submit_reports_command{s7, 1, 0, {report_bytes(s8, 1, vm_exited(1))}})._status ==
        ec2::server_group_status::wrong_server));
    g.run(ec2::declare_lost_command{s7, 5});
    BOOST_TEST((g.leader.server(s7)->_status == ec2::server_status::lost));
    BOOST_TEST((g.run(ec2::link_up_command{s7, 1, 6})._status == ec2::server_group_status::lost));
    BOOST_TEST((
        g.run(ec2::submit_reports_command{s7, 1, 6, {report_bytes(s7, 1, vm_exited(1))}})._status ==
        ec2::server_group_status::lost));
    g.run(ec2::reinstate_command{s7});
    BOOST_TEST((g.run(ec2::link_up_command{s7, 1, 7})._status == ec2::server_group_status::ok));
}

BOOST_AUTO_TEST_CASE(inventory_replaces_reports_and_reconciles) {
    group_cluster g;
    g.run(register_cmd(s7));
    g.run(ec2::link_up_command{s7, 100, 0});
    ec2::expected_state want;
    want._vms = {1, 2};
    want._networks = {{10, 3}, {11, 1}};
    g.run(ec2::set_expected_command{s7, want});
    g.run(ec2::submit_reports_command{s7, 100, 1, {report_bytes(s7, 1, vm_exited(5))}});
    BOOST_TEST(g.leader.server(s7)->_reports.size() == 1U);
    const auto r = g.run(ec2::submit_reports_command{
        s7, 100, 2, {report_bytes(s7, 2, inventory(100, {2, 3}, {{10, 1}, {12, 4}}))}});
    const auto& s = *g.leader.server(s7);
    BOOST_TEST(s._reports.empty());
    BOOST_TEST(r._findings == 5U);
    const std::vector<ec2::finding> want_findings{
        {._kind = ec2::finding_kind::vm_missing, ._id = 1},
        {._kind = ec2::finding_kind::vm_unexpected, ._id = 3},
        {._kind = ec2::finding_kind::network_missing, ._id = 11},
        {._kind = ec2::finding_kind::network_unexpected, ._id = 12},
        {._kind = ec2::finding_kind::map_behind, ._id = 10, ._reported = 1, ._expected = 3},
    };
    BOOST_TEST((s._findings == want_findings));
    BOOST_TEST(g.leader.inventory(s7).has_value());

    // The expectation catching up clears what it explains.
    want._vms = {2, 3};
    want._networks = {{10, 1}, {12, 4}};
    BOOST_TEST(g.run(ec2::set_expected_command{s7, want})._findings == 0U);
}

BOOST_AUTO_TEST_CASE(silence_is_not_loss_and_stale_downs_are_ignored) {
    group_cluster g;
    g.run(register_cmd(s7));
    g.run(ec2::link_up_command{s7, 100, 1'000});
    BOOST_TEST(g.leader.reachable(s7, 5'000, 10'000));
    BOOST_TEST(!g.leader.reachable(s7, 12'000, 10'000));  // silent: status checks unknown
    BOOST_TEST((g.leader.server(s7)->_status == ec2::server_status::up));
    // The reconnect (new boot) comes before the old connection's down.
    g.run(ec2::link_up_command{s7, 200, 13'000});
    g.run(ec2::link_down_command{s7, 100, 13'001});
    BOOST_TEST(g.leader.server(s7)->_connected);
    g.run(ec2::link_down_command{s7, 200, 14'000});
    BOOST_TEST(!g.leader.server(s7)->_connected);
    BOOST_TEST((g.leader.server(s7)->_status == ec2::server_status::up));
}

BOOST_AUTO_TEST_CASE(snapshots_round_trip) {
    group_cluster g;
    g.run(register_cmd(s7, {"fd00::7"}));
    g.run(register_cmd(s8));
    g.run(ec2::link_up_command{s7, 100, 0});
    ec2::expected_state want;
    want._vms = {1};
    want._local_volumes = {9};
    want._networks = {{10, 3}};
    g.run(ec2::set_expected_command{s7, want});
    std::array<std::byte, 32> tk{};
    tk[0] = std::byte{0xAB};
    g.run(ec2::submit_reports_command{
        s7,
        100,
        1,
        {report_bytes(s7, 1, inventory(100, {2})),
         report_bytes(s7, 2, p::Enrollment{.kem = p::hpke_kem_x25519, .transport_key = tk}),
         report_bytes(s7, 3,
                      p::CertRequest{.slot = 2,
                                     .role = p::StorageRole::hold,
                                     .csr = {std::byte{0x30}, std::byte{0x00}}}),
         report_bytes(s7, 4, vm_exited(4))}});
    g.run(ec2::record_certificate_command{s7, 2, 3, {std::byte{0x30}}});
    g.take_snapshot();
    g.run(ec2::submit_reports_command{s7, 100, 2, {report_bytes(s7, 5, vm_exited(5))}});
    g.change_leader();  // snapshot + tail rebuilds byte-identical state
    ec2::server_group_state_machine copy;
    copy.restore_from_snapshot(g.leader.get_state(), 9);
    BOOST_TEST((copy.servers() == g.leader.servers()));
    const auto& s = *copy.server(s7);
    BOOST_TEST(s._transport_key.has_value());
    BOOST_TEST(s._certificates.size() == 1U);
    BOOST_TEST(s._pending_certs.empty());
    BOOST_TEST(s._findings.size() == 4U);  // vm 1 missing, vm 2 unexpected, volume, network
}

BOOST_AUTO_TEST_CASE(garbage_commands_are_invalid) {
    ec2::server_group_state_machine sm;
    const std::vector<std::byte> junk{std::byte{1}, std::byte{99}};
    BOOST_TEST((ec2::decode_server_result(sm.apply(junk, 1))._status ==
                ec2::server_group_status::invalid));
}

// ---- link session ----------------------------------------------------------

BOOST_AUTO_TEST_CASE(hello_must_name_the_certificate_server) {
    group_cluster g;
    g.run(register_cmd(s7));
    g.run(register_cmd(s8));
    auto backend = g.backend();
    ec2::sim_helm helm{s7, controller_keys()};
    helm.connect_as(s8, *backend, 0);  // a certificate for 8, a hello for 7
    BOOST_TEST(!helm.connected());
    BOOST_TEST(helm.close_reason().find("certificate names 8") != std::string::npos);
    BOOST_TEST(!g.leader.server(s7)->_connected);
    BOOST_TEST(!g.leader.server(s8)->_connected);
}

BOOST_AUTO_TEST_CASE(sessions_refuse_out_of_order_and_foreign_records) {
    group_cluster g;
    g.run(register_cmd(s7));
    auto backend = g.backend();
    const auto rec = [](p::RecordType t, const std::vector<std::byte>& payload) {
        return *p::encode_record(t, payload);
    };
    {
        ec2::link_session s{s7, *backend};
        const auto out =
            s.receive(rec(p::RecordType::report, report_bytes(s7, 1, vm_exited(1))), 0);
        BOOST_TEST(out._close);
        BOOST_TEST(out._reason == "a record before hello");
    }
    const auto hello = rec(p::RecordType::hello, *p::encode_hello({.server_id = s7, .boot_id = 5}));
    {
        ec2::link_session s{s7, *backend};
        BOOST_TEST(!s.receive(hello, 0)._close);
        const auto out = s.receive(rec(p::RecordType::map_update, {}), 0);
        BOOST_TEST(out._close);  // controller -> helm only
        s.closed(1);
    }
    {
        ec2::link_session s{s7, *backend};
        BOOST_TEST(!s.receive(hello, 0)._close);
        const auto out =
            s.receive(rec(p::RecordType::report, report_bytes(s8, 1, vm_exited(1))), 0);
        BOOST_TEST(out._close);
        s.closed(1);
    }
    {
        ec2::link_session s{s7, *backend};
        std::vector<std::byte> bad(8, std::byte{0xFF});  // a length past the maximum
        const auto out = s.receive(bad, 0);
        BOOST_TEST(out._close);
    }
    {
        // Unregistered: refused at hello.
        ec2::link_session s{s8, *backend};
        const auto out = s.receive(
            rec(p::RecordType::hello, *p::encode_hello({.server_id = s8, .boot_id = 5})), 0);
        BOOST_TEST(out._close);
    }
}

BOOST_AUTO_TEST_CASE(acks_follow_commits_only) {
    group_cluster g;
    g.run(register_cmd(s7));
    auto backend = g.backend();
    ec2::sim_helm helm{s7, controller_keys()};
    helm.connect(*backend, 0);
    BOOST_TEST(helm.connected());
    BOOST_TEST(helm.unacked() == 0U);  // the inventory was committed and acked
    helm.report(vm_exited(1));
    g.lose_before_commit = 1;  // the submit never commits
    helm.pump(1);
    BOOST_TEST(helm.unacked() == 1U);
    BOOST_TEST(g.leader.server(s7)->_reports.empty());
    // The stream cannot go on past a hole: the fleet closes the link.
    BOOST_TEST(!helm.connected());
    BOOST_TEST(helm.close_reason() == "reports not committed");
    helm.heal(*backend, 2);  // replays vm 1, then a fresh inventory
    BOOST_TEST(helm.unacked() == 0U);

    helm.report(vm_exited(2));
    g.lose_after_commit = 1;  // commits, but the answer is lost
    helm.pump(3);
    BOOST_TEST(helm.unacked() == 1U);
    BOOST_TEST(g.leader.server(s7)->_reports.size() == 1U);  // vm 2's
    BOOST_TEST(!helm.connected());
    // Reconnect: replay; the data layer drops what it has, the ack moves on.
    const auto seq = g.leader.server(s7)->_last_report_seq;
    helm.heal(*backend, 4);
    BOOST_TEST(helm.unacked() == 0U);
    BOOST_TEST(g.leader.server(s7)->_last_report_seq == seq + 1);  // just the new inventory
    // The inventory sent on reconnect replaced the reports before it.
    BOOST_TEST(g.leader.server(s7)->_reports.empty());
}

BOOST_AUTO_TEST_CASE(a_gap_closes_the_link_and_replay_fills_it) {
    group_cluster g;
    g.run(register_cmd(s7));
    auto backend = g.backend();
    ec2::sim_helm helm{s7, controller_keys()};
    helm.connect(*backend, 0);
    const auto base = g.leader.server(s7)->_last_report_seq;
    helm.report(vm_exited(1));
    helm.report(vm_exited(2));
    helm.drop_next_reports(1);  // vm 1's report is lost on the wire
    helm.pump(1);
    // vm 2's arrived after a hole: not recorded, not acked, link closed.
    BOOST_TEST(g.leader.server(s7)->_last_report_seq == base);
    BOOST_TEST(helm.unacked() == 2U);
    BOOST_TEST(helm.close_reason() == "report gap after " + std::to_string(base));
    helm.heal(*backend, 2);
    BOOST_TEST(helm.unacked() == 0U);
    BOOST_TEST(g.leader.server(s7)->_last_report_seq == base + 3);  // 1, 2, inventory
}

// ---- simulated backend: commands -------------------------------------------

BOOST_AUTO_TEST_CASE(signed_envelopes_run_on_the_hull_model) {
    group_cluster g;
    g.run(register_cmd(s7));
    test_outbox outbox;
    auto backend = g.backend(outbox.source());
    ec2::sim_helm helm{s7, controller_keys()};
    helm.connect(*backend, 0);

    outbox.add(s7, "1",
               envelope(s7, 1, mb::CreateVm{.vm_id = 0x1001, .vcpus = 4, .memory_mib = 4096}));
    helm.pump(1);
    helm.pump(2);  // the outcome report goes back
    BOOST_TEST(helm.hull()._vms.contains(0x1001));
    BOOST_REQUIRE(helm.outcomes().size() == 1U);
    BOOST_TEST((helm.outcomes()[0].status == p::CommandStatus::ok));
    BOOST_TEST(helm.outcomes()[0].in_reply_to == 1U);
    BOOST_TEST((committed_kinds(*g.leader.server(s7)) ==
                std::vector<p::ReportKind>{p::ReportKind::command_outcome}));

    // A resend on the same connection is not sent twice; on a new one it
    // is, and hull refuses it as stale.
    helm.pump(3);
    BOOST_TEST(helm.outcomes().size() == 1U);
    helm.partition(4);
    helm.heal(*backend, 5);
    helm.pump(6);
    BOOST_REQUIRE(helm.outcomes().size() == 2U);
    BOOST_TEST((helm.outcomes()[1].status == p::CommandStatus::stale_sequence));
    BOOST_TEST(helm.hull()._vms.size() == 1U);

    // Another server's command, an unknown key, and a forged signature.
    outbox.add(s7, "2", envelope(s8, 2, mb::DestroyVm{.vm_id = 0x1001}));
    outbox.add(s7, "3",
               envelope(s7, 3, mb::DestroyVm{.vm_id = 0x1001}, ec2::test::rfc_test2_secret, 2));
    auto forged = envelope(s7, 4, mb::DestroyVm{.vm_id = 0x1001});
    forged[forged.size() - 1] ^= std::byte{1};
    outbox.add(s7, "4", forged);
    // A command hull is told to fail.
    helm.fail_next(mb::Type::create_vm, p::CommandStatus::insufficient_resources);
    outbox.add(s7, "5",
               envelope(s7, 5, mb::CreateVm{.vm_id = 0x1002, .vcpus = 2, .memory_mib = 1024}));
    outbox.add(s7, "6", envelope(s7, 6, mb::DestroyVm{.vm_id = 0x1001}));
    helm.pump(7);
    helm.pump(8);
    std::vector<p::CommandStatus> got;
    for (std::size_t i = 2; i < helm.outcomes().size(); ++i) {
        got.push_back(helm.outcomes()[i].status);
    }
    // The envelope for server 8 is refused before hull would look at it;
    // the forged one names server 7 but fails the signature.
    const std::vector<p::CommandStatus> want{
        p::CommandStatus::wrong_server, p::CommandStatus::bad_signature,
        p::CommandStatus::bad_signature, p::CommandStatus::insufficient_resources,
        p::CommandStatus::ok};
    BOOST_TEST((got == want));
    BOOST_TEST(helm.hull()._vms.empty());
    BOOST_TEST(helm.hull()._last_command_seq == 6U);
}

// ---- simulated backend: faults (property) ----------------------------------

BOOST_AUTO_TEST_CASE(every_report_commits_exactly_once_under_faults) {
    const int seeds = 40;
    for (int seed = 1; seed <= seeds; ++seed) {
        std::mt19937_64 rng(static_cast<std::uint64_t>(seed));
        group_cluster g;
        const std::vector<std::uint64_t> ids{11, 12, 13};
        for (const auto id : ids) {
            g.run(register_cmd(id));
        }
        auto backend = g.backend();
        std::vector<std::unique_ptr<ec2::sim_helm>> helms;
        for (const auto id : ids) {
            helms.push_back(std::make_unique<ec2::sim_helm>(id, controller_keys(),
                                                            static_cast<std::uint64_t>(seed)));
            helms.back()->connect(*backend, 0);
        }
        // Per server: the helm boot and ack seen at the last step.
        std::map<std::uint64_t, std::pair<std::uint64_t, std::uint64_t>> last_ack;
        std::int64_t now = 0;
        for (int step = 0; step < 300; ++step) {
            now += 10;
            auto& h = *helms[rng() % helms.size()];
            switch (rng() % 12) {
                case 0:
                    h.drop_next_reports(1 + (rng() % 2));
                    break;
                case 1:
                    h.partition(now);
                    break;
                case 2:
                    h.heal(*backend, now);
                    break;
                case 3:
                    g.lose_before_commit = 1;
                    break;
                case 4:
                    g.lose_after_commit = 1;
                    break;
                case 5:
                    if (rng() % 4 == 0) {
                        g.take_snapshot();
                    }
                    g.change_leader();
                    break;
                case 6:
                    if (rng() % 8 == 0) {
                        // A helm reboot forgets unacked reports, so count
                        // only what the data layer saw from earlier boots.
                        h.reboot(now);
                        h.connect(*backend, now);
                    }
                    break;
                default:
                    h.report(vm_exited(rng() % 100));
                    break;
            }
            for (auto& x : helms) {
                x->pump(now);
                // An ack never runs ahead of a commit.
                const auto* rec = g.leader.server(x->server_id());
                if (rec != nullptr && rec->_boot_id == x->boot_id()) {
                    BOOST_TEST(x->acked() <= rec->_last_report_seq);
                }
                // Within one helm boot, acks only move forward.
                auto& [boot, ack] = last_ack[x->server_id()];
                if (boot == x->boot_id()) {
                    BOOST_TEST(x->acked() >= ack);
                }
                boot = x->boot_id();
                ack = x->acked();
            }
        }
        // Heal everything and let it drain.
        g.lose_before_commit = 0;
        g.lose_after_commit = 0;
        for (auto& h : helms) {
            h->drop_next_reports(0);
            h->heal(*backend, now + 1);
            h->pump(now + 2);
            BOOST_TEST(h->unacked() == 0U, "seed " << seed << " server " << h->server_id());
        }
        // Exactly once: every recorded (server, boot, seq) was recorded by
        // one submit only, and the current boot of each helm has no gaps.
        for (const auto& [key, n] : g.recorded) {
            BOOST_TEST(n == 1, "seed " << seed);
        }
        for (const auto& h : helms) {
            for (std::uint64_t seq = 1; seq <= h->acked(); ++seq) {
                BOOST_TEST(g.recorded.contains({h->server_id(), h->boot_id(), seq}),
                           "seed " << seed << " server " << h->server_id() << " seq " << seq);
            }
        }
    }
}

// ---- enrollment ------------------------------------------------------------

namespace {

auto csr_der(const std::string& cn) -> std::vector<std::byte> {
    raft::testing::leaf_certificate_options o;
    o.subject.common_name = cn;
    o.dns_names = {"ignored.example"};  // what a request asks for is ignored
    o.uri_names = {p::server_uri(999)};
    const auto m = raft::testing::generate_key_and_csr(o);
    std::unique_ptr<BIO, decltype(&BIO_free)> bio{
        BIO_new_mem_buf(m.csr_pem.data(), static_cast<int>(m.csr_pem.size())), &BIO_free};
    std::unique_ptr<X509_REQ, decltype(&X509_REQ_free)> req{
        PEM_read_bio_X509_REQ(bio.get(), nullptr, nullptr, nullptr), &X509_REQ_free};
    BOOST_REQUIRE(req != nullptr);
    unsigned char* der = nullptr;
    const int len = i2d_X509_REQ(req.get(), &der);
    BOOST_REQUIRE(len > 0);
    std::vector<std::byte> out(reinterpret_cast<std::byte*>(der),
                               reinterpret_cast<std::byte*>(der) + len);
    OPENSSL_free(der);
    return out;
}

struct leaf_names {
    std::vector<std::string> uris;
    std::vector<std::string> ips;
    std::vector<std::string> dns;
};

auto names_of_leaf(const std::vector<std::byte>& chain) -> leaf_names {
    const auto* q = reinterpret_cast<const unsigned char*>(chain.data());
    std::unique_ptr<X509, decltype(&X509_free)> cert{
        d2i_X509(nullptr, &q, static_cast<long>(chain.size())), &X509_free};
    BOOST_REQUIRE(cert != nullptr);
    leaf_names out;
    auto* names = static_cast<GENERAL_NAMES*>(
        X509_get_ext_d2i(cert.get(), NID_subject_alt_name, nullptr, nullptr));
    for (int i = 0; names != nullptr && i < sk_GENERAL_NAME_num(names); ++i) {
        const GENERAL_NAME* n = sk_GENERAL_NAME_value(names, i);
        if (n->type == GEN_URI) {
            const auto* s = n->d.uniformResourceIdentifier;
            out.uris.emplace_back(reinterpret_cast<const char*>(ASN1_STRING_get0_data(s)),
                                  static_cast<std::size_t>(ASN1_STRING_length(s)));
        } else if (n->type == GEN_IPADD) {
            out.ips.push_back(std::to_string(ASN1_STRING_length(n->d.iPAddress)));
        } else if (n->type == GEN_DNS) {
            out.dns.emplace_back("dns");
        }
    }
    GENERAL_NAMES_free(names);
    return out;
}

}  // namespace

BOOST_AUTO_TEST_CASE(storage_roles_enroll_through_the_storage_ca) {
    group_cluster g;
    g.run(register_cmd(s7, {"fd00::7", "10.1.0.7"}));
    auto backend = g.backend();
    ec2::sim_helm helm{s7, controller_keys()};
    helm.connect(*backend, 0);
    std::array<std::byte, 32> tk{};
    tk[31] = std::byte{0x42};
    helm.report(p::Enrollment{.kem = p::hpke_kem_x25519, .transport_key = tk});
    helm.report(p::CertRequest{.slot = 2, .role = p::StorageRole::hold, .csr = csr_der("hold")});
    helm.report(
        p::CertRequest{.slot = 3, .role = p::StorageRole::initiator, .csr = csr_der("blk")});
    helm.report(p::CertRequest{.slot = 4,
                               .role = p::StorageRole::khold,
                               .csr = {std::byte{0x30}, std::byte{0x00}}});  // garbage
    helm.pump(1);
    const auto* rec = g.leader.server(s7);
    BOOST_REQUIRE(rec->_transport_key.has_value());
    BOOST_TEST((rec->_transport_key->_key == tk));
    BOOST_TEST(rec->_pending_certs.size() == 3U);

    raft::testing::certificate_authority storage_ca;
    const auto propose = [&g](std::uint64_t s, std::vector<std::byte> c) {
        return g.propose(s, std::move(c));
    };
    BOOST_TEST(ec2::answer_cert_requests(storage_ca, *g.leader.server(s7), propose) == 3U);
    rec = g.leader.server(s7);
    BOOST_TEST(rec->_pending_certs.empty());
    BOOST_TEST(rec->_certificates.size() == 2U);  // the garbage request got nothing
    // Answering again (a new leader re-running the step) is stale.
    const auto again = ec2::record_certificate_command{s7, 2, 2, {std::byte{1}}};
    BOOST_TEST((g.run(again)._status == ec2::server_group_status::stale));

    helm.pump(2);
    std::map<std::uint8_t, std::vector<std::byte>> got;
    for (const auto& r : helm.received()) {
        if (r.type == p::RecordType::role_certificate) {
            const auto c = p::decode_role_certificate(r.payload);
            BOOST_REQUIRE(c.has_value());
            BOOST_TEST(c->server_id == s7);
            got[c->slot] = c->chain;
        }
    }
    BOOST_REQUIRE(got.size() == 2U);
    const auto hold = names_of_leaf(got[2]);
    BOOST_TEST((hold.uris == std::vector<std::string>{p::server_uri(s7)}));
    BOOST_TEST(hold.ips.size() == 2U);  // both registered addresses
    BOOST_TEST(hold.dns.empty());       // the request's own names are ignored
    const auto blk = names_of_leaf(got[3]);
    BOOST_TEST((blk.uris == std::vector<std::string>{p::server_uri(s7)}));
    BOOST_TEST(blk.ips.empty());
    // Sent once per connection.
    const auto before = helm.received().size();
    helm.pump(3);
    BOOST_TEST(helm.received().size() == before);
}
