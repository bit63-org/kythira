// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Signing and outboxes (`.kiro/specs/ec2-compatible-api/` task 6;
// Requirements 5.5 and 6.1-6.4):
//
// - the key table: add, sign with, retire, never reuse a key_id;
// - envelopes and frames verify under antikythera's rules, through KMS or
//   HSM signers that never hand this module a private key, and nothing a
//   backend returns is committed unless it verifies;
// - the outbox: sequence numbers committed before signing, never below
//   what hull reported, envelopes checked against the recorded command,
//   frames newest per key, outcomes closing commands;
// - a fleet node with no signing rights can relay but never produce a
//   command hull accepts;
// - rotation: retiring waits until every server accepted the new key;
// - a seeded property test: under lost proposals, leader changes and
//   reconnects, hull runs every recorded command once, in order, with no
//   sequence hole or reuse, and a re-signed command is the same bytes.

#define BOOST_TEST_MODULE ec2_signer_test
#include <boost/test/unit_test.hpp>

#include <kythira/ec2/ec2_fleet.hpp>
#include <kythira/ec2/ec2_server_group.hpp>
#include <kythira/ec2/ec2_signer.hpp>
#include <kythira/ec2/ec2_sim_fleet.hpp>

#include "ec2_fleet_test_support.hpp"
#include "ec2_signing_test_support.hpp"
#include "helm/mailbox.hpp"
#include "proto/envelope.hpp"
#include "proto/map_update.hpp"

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <random>
#include <string>
#include <vector>

namespace ec2 = kythira::ec2;
namespace p = ak::proto;
namespace mb = ak::helm::mailbox;
using namespace kythira::ec2::test::fleet;

namespace {

constexpr std::uint16_t key2 = 2;

auto key_of(std::uint16_t id, std::string_view public_hex, ec2::key_backend backend,
            std::string ref) -> ec2::signing_key {
    return {._key_id = id,
            ._public = ec2::test::fixed<32>(public_hex),
            ._backend = backend,
            ._ref = std::move(ref),
            ._state = ec2::key_state::signing};
}

/// A local signer holding the two RFC 8032 test keys as "k1" and "k2".
auto test_signer() -> std::unique_ptr<ec2::local_signer> {
    auto s = std::make_unique<ec2::local_signer>();
    BOOST_REQUIRE(s->add("k1", ec2::test::fixed<32>(ec2::test::rfc_test1_secret)));
    BOOST_REQUIRE(s->add("k2", ec2::test::fixed<32>(ec2::test::rfc_test2_secret)));
    return s;
}

auto local_key1() -> ec2::signing_key {
    return key_of(key1, ec2::test::rfc_test1_public, ec2::key_backend::local, "k1");
}
auto local_key2() -> ec2::signing_key {
    return key_of(key2, ec2::test::rfc_test2_public, ec2::key_backend::local, "k2");
}

auto create_vm(std::uint64_t vm) -> ec2::record_command_command {
    return {._server_id = s7,
            ._type = static_cast<std::uint16_t>(mb::Type::create_vm),
            ._body = mb::encode_body(mb::CreateVm{.vm_id = vm, .vcpus = 1, .memory_mib = 256}),
            ._origin = "test/" + std::to_string(vm)};
}

struct key_table {
    ec2::key_table_state_machine sm;
    std::uint64_t index = 0;
    auto run(const ec2::key_table_command& c) -> ec2::key_table_status {
        return ec2::key_table_state_machine::decode_result(
            sm.apply(ec2::encode_command(c), ++index));
    }
};

}  // namespace

// ---- key table ----------------------------------------------------------------

BOOST_AUTO_TEST_CASE(the_key_table_adds_signs_with_and_retires) {
    key_table t;
    const auto pub1 = ec2::test::fixed<32>(ec2::test::rfc_test1_public);
    const auto pub2 = ec2::test::fixed<32>(ec2::test::rfc_test2_public);
    using st = ec2::key_table_status;
    BOOST_TEST(
        (t.run(ec2::add_signing_key_command{0, pub1, ec2::key_backend::kms, "a"}) == st::invalid));
    BOOST_TEST(
        (t.run(ec2::add_signing_key_command{1, pub1, ec2::key_backend::kms, ""}) == st::invalid));
    BOOST_TEST(
        (t.run(ec2::add_signing_key_command{1, pub1, ec2::key_backend::kms, "arn:k1"}) == st::ok));
    BOOST_TEST(!t.sm.signing().has_value());  // added keys only verify
    BOOST_TEST(
        (t.run(ec2::add_signing_key_command{1, pub2, ec2::key_backend::kms, "x"}) == st::exists));
    BOOST_TEST((t.run(ec2::use_signing_key_command{9}) == st::unknown_key));
    BOOST_TEST((t.run(ec2::use_signing_key_command{1}) == st::ok));
    BOOST_TEST(t.sm.signing()->_key_id == 1U);
    BOOST_TEST((t.run(ec2::add_signing_key_command{2, pub2, ec2::key_backend::hsm, "label:k2"}) ==
                st::ok));
    BOOST_TEST(t.sm.verifying_keys().size() == 2U);
    BOOST_TEST((t.run(ec2::retire_signing_key_command{1, 0}) == st::in_use));
    BOOST_TEST((t.run(ec2::use_signing_key_command{2}) == st::ok));
    BOOST_TEST((t.sm.keys().at(1)._state == ec2::key_state::verify_only));
    BOOST_TEST((t.run(ec2::retire_signing_key_command{1, 3}) == st::ok));
    BOOST_TEST(t.sm.verifying_keys().size() == 1U);
    BOOST_TEST((t.run(ec2::use_signing_key_command{1}) == st::retired));
    // A retired key_id is never handed out again.
    BOOST_TEST(
        (t.run(ec2::add_signing_key_command{1, pub1, ec2::key_backend::kms, "new"}) == st::exists));
    // Snapshots round trip.
    ec2::key_table_state_machine copy;
    copy.restore_from_snapshot(t.sm.get_state(), t.index);
    BOOST_TEST((copy.keys() == t.sm.keys()));
    BOOST_TEST((ec2::key_table_state_machine::decode_result(
                    t.sm.apply({std::byte{1}, std::byte{7}}, ++t.index)) == st::invalid));
}

// ---- signers ------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(envelopes_match_antikythera_and_verify) {
    auto signer = test_signer();
    const auto body = mb::encode_body(mb::CreateVm{.vm_id = 0x1001, .vcpus = 2, .memory_mib = 512});
    const ec2::outbox_command c{._type = static_cast<std::uint16_t>(mb::Type::create_vm),
                                ._body = body};
    const auto env = ec2::sign_envelope(*signer, local_key1(), s7, 5, c);
    BOOST_REQUIRE(env.has_value());
    // Byte for byte what the vectors' signer makes for the same command.
    const ec2::test::TestSigner reference{ec2::test::rfc_test1_secret};
    const mb::Header h{.type = mb::Type::create_vm,
                       .seq = 5,
                       .body_len = static_cast<std::uint16_t>(body.size()),
                       .key_id = key1,
                       .server_id = s7};
    const auto slot = reference.signed_slot(h, body);
    const auto want = p::encode_envelope({.server_id = s7, .key_id = key1, .slot = slot});
    BOOST_TEST((std::vector<std::byte>(want->begin(), want->end()) == *env));
    ec2::test::Verifier v;
    v.add(key1, ec2::test::rfc_test1_public);
    const auto decoded = p::decode_envelope(*env);
    BOOST_REQUIRE(decoded.has_value());
    BOOST_TEST(v.verify_slot(decoded->slot, key1).has_value());
    BOOST_TEST(!v.verify_slot(decoded->slot, key2).has_value());
}

BOOST_AUTO_TEST_CASE(remote_signers_never_hold_keys_and_are_checked) {
    auto local = test_signer();
    // A KMS stand-in: signs with whatever key the reference names.
    std::vector<std::string> asked;
    ec2::remote_signer kms{
        [&](ec2::key_backend b, const std::string& ref,
            std::span<const std::byte> m) -> std::optional<std::vector<std::byte>> {
            asked.push_back(ref);
            BOOST_TEST((b == ec2::key_backend::kms));
            const auto k = ref == "arn:k1" ? local_key1() : local_key2();
            auto sig = local->sign(k, m);
            if (!sig) {
                return std::nullopt;
            }
            return std::vector<std::byte>(sig->begin(), sig->end());
        }};
    const ec2::outbox_command c{._type = static_cast<std::uint16_t>(mb::Type::destroy_vm),
                                ._body = mb::encode_body(mb::DestroyVm{.vm_id = 9})};
    const auto good = key_of(key1, ec2::test::rfc_test1_public, ec2::key_backend::kms, "arn:k1");
    const auto env = ec2::sign_envelope(kms, good, s7, 1, c);
    BOOST_TEST(env.has_value());
    // KMS answers with another key's signature: the table's public key
    // catches it and nothing comes back.
    const auto misrouted =
        key_of(key1, ec2::test::rfc_test1_public, ec2::key_backend::kms, "arn:k2");
    BOOST_TEST(!ec2::sign_envelope(kms, misrouted, s7, 1, c).has_value());
    BOOST_TEST(asked.size() == 2U);
    // A remote signer never signs with a local key, and a retired key
    // signs nothing.
    BOOST_TEST(!ec2::sign_envelope(kms, local_key1(), s7, 1, c).has_value());
    auto retired = good;
    retired._state = ec2::key_state::retired;
    BOOST_TEST(!ec2::sign_envelope(kms, retired, s7, 1, c).has_value());
    BOOST_TEST(asked.size() == 2U);
}

BOOST_AUTO_TEST_CASE(frames_are_signed_over_everything_but_the_signature) {
    auto signer = test_signer();
    p::MapUpdate m;
    m.server_id = s7;
    m.key_id = key1;
    m.vni = 100;
    m.map_version = 3;
    m.entries.emplace_back();
    m.entries.back().nic_id = 1;
    m.entries.back().mac[0] = std::byte{0x02};
    m.entries.back().owner_vtep[0] = std::byte{0xfd};
    m.entries.back().owner_vtep[15] = std::byte{0x01};
    const auto blank = p::encode_map_update(m);
    BOOST_REQUIRE(blank.has_value());
    const std::vector<std::byte> frame(blank->begin(), blank->end());
    const auto signed_frame = ec2::sign_frame(*signer, local_key1(), frame);
    BOOST_REQUIRE(signed_frame.has_value());
    const auto decoded = p::decode_map_update(*signed_frame);
    BOOST_REQUIRE(decoded.has_value());
    BOOST_TEST(ec2::ed25519_verify(ec2::test::fixed<32>(ec2::test::rfc_test1_public),
                                   p::map_update_signed_bytes(*signed_frame), decoded->signature));
    // The frame names key 1: key 2 will not sign it.
    BOOST_TEST(!ec2::sign_frame(*signer, local_key2(), frame).has_value());
}

// ---- outbox -------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(sequence_numbers_start_above_what_hull_ran) {
    group_cluster g;
    g.run(register_cmd(s7));
    BOOST_TEST(g.run(create_vm(1))._seq == 1U);
    BOOST_TEST(g.run(create_vm(2))._seq == 2U);
    // hull says it ran up to 10 (a controller restored from an old backup).
    auto inv = std::get<p::Inventory>(inventory(5, {}));
    inv.last_command_seq = 10;
    g.run(ec2::link_up_command{s7, 5, 0});
    g.run(ec2::submit_reports_command{s7, 5, 1, {report_bytes(s7, 1, inv)}});
    BOOST_TEST(g.run(create_vm(3))._seq == 11U);
    // Commands 1 and 2 were never signed, so they are not closed by the
    // inventory: hull never saw them. Signed ones would be.
    BOOST_TEST(g.leader.server(s7)->_commands.size() == 3U);
    auto big = create_vm(4);
    big._body.resize(mb::max_body + 1);
    BOOST_TEST((g.run(big)._status == ec2::server_group_status::invalid));
    g.run(ec2::declare_lost_command{s7, 1});
    BOOST_TEST((g.run(create_vm(5))._status == ec2::server_group_status::lost));
}

BOOST_AUTO_TEST_CASE(envelopes_must_be_the_recorded_command) {
    group_cluster g;
    g.run(register_cmd(s7));
    auto signer = test_signer();
    g.run(create_vm(1));
    const auto& rec = g.leader.server(s7)->_commands.at(1);
    auto other = rec;
    other._body = mb::encode_body(mb::CreateVm{.vm_id = 666, .vcpus = 64, .memory_mib = 1});
    using st = ec2::server_group_status;
    const auto forged = *ec2::sign_envelope(*signer, local_key1(), s7, 1, other);
    BOOST_TEST((g.run(ec2::store_envelope_command{s7, 1, key1, forged})._status == st::mismatch));
    const auto wrong_seq = *ec2::sign_envelope(*signer, local_key1(), s7, 2, rec);
    BOOST_TEST(
        (g.run(ec2::store_envelope_command{s7, 1, key1, wrong_seq})._status == st::mismatch));
    const auto env = *ec2::sign_envelope(*signer, local_key1(), s7, 1, rec);
    BOOST_TEST((g.run(ec2::store_envelope_command{s7, 1, key2, env})._status == st::mismatch));
    BOOST_TEST((g.run(ec2::store_envelope_command{s7, 1, key1, env})._status == st::ok));
    // The same bytes again (a second leader re-signing) are fine; other
    // bytes for a signed command are not.
    BOOST_TEST((g.run(ec2::store_envelope_command{s7, 1, key1, env})._status == st::ok));
    const auto by_key2 = *ec2::sign_envelope(*signer, local_key2(), s7, 1, rec);
    BOOST_TEST((g.run(ec2::store_envelope_command{s7, 1, key2, by_key2})._status == st::stale));
    BOOST_TEST((g.run(ec2::store_envelope_command{s7, 9, key1, env})._status == st::stale));
}

BOOST_AUTO_TEST_CASE(commands_run_in_order_and_outcomes_close_them) {
    group_cluster g;
    g.run(register_cmd(s7));
    auto signer = test_signer();
    auto backend = g.backend();
    ec2::sim_helm helm{s7, controller_keys()};
    for (std::uint64_t vm = 1; vm <= 3; ++vm) {
        g.run(create_vm(vm));
    }
    auto again = create_vm(1);
    again._origin = "test/again";
    g.run(again);  // a conflict on hull
    // The same origin twice records one command (a retried workflow step).
    BOOST_TEST(g.run(create_vm(1))._seq == 1U);
    const auto propose = [&g](std::uint64_t s, std::vector<std::byte> c) {
        return g.propose(s, std::move(c));
    };
    BOOST_TEST(ec2::sign_pending(*signer, local_key1(), *g.leader.server(s7), propose) == 4U);
    BOOST_TEST(ec2::sign_pending(*signer, local_key1(), *g.leader.server(s7), propose) == 0U);
    helm.connect(*backend, 0);
    helm.pump(1);  // the outcomes go back as reports
    helm.pump(2);
    BOOST_TEST((helm.hull()._executed == std::vector<std::uint64_t>{1, 2, 3, 4}));
    const auto* rec = g.leader.server(s7);
    BOOST_TEST(rec->_commands.empty());
    BOOST_REQUIRE(rec->_outcomes.size() == 4U);
    BOOST_TEST(rec->_outcomes[0]._status == static_cast<std::uint16_t>(p::CommandStatus::ok));
    BOOST_TEST(rec->_outcomes[0]._origin == "test/1");
    BOOST_TEST(rec->_outcomes[3]._status == static_cast<std::uint16_t>(p::CommandStatus::conflict));
    BOOST_TEST(rec->_accepted_keys.contains(key1));
    // A reconnect sends nothing hull already ran.
    const auto before = helm.received().size();
    helm.partition(3);
    helm.heal(*backend, 4);
    helm.pump(5);
    BOOST_TEST(helm.received().size() == before);
}

BOOST_AUTO_TEST_CASE(an_unsigned_command_holds_back_the_ones_after_it) {
    group_cluster g;
    g.run(register_cmd(s7));
    auto signer = test_signer();
    auto backend = g.backend();
    g.run(create_vm(1));
    g.run(create_vm(2));
    // Only command 2 gets an envelope (say a leader signed out of order).
    const auto env2 =
        *ec2::sign_envelope(*signer, local_key1(), s7, 2, g.leader.server(s7)->_commands.at(2));
    g.run(ec2::store_envelope_command{s7, 2, key1, env2});
    ec2::sim_helm helm{s7, controller_keys()};
    helm.connect(*backend, 0);
    helm.pump(1);
    BOOST_TEST(helm.hull()._executed.empty());  // 2 would make 1 stale
    const auto propose = [&g](std::uint64_t s, std::vector<std::byte> c) {
        return g.propose(s, std::move(c));
    };
    BOOST_TEST(ec2::sign_pending(*signer, local_key1(), *g.leader.server(s7), propose) == 1U);
    helm.pump(2);
    helm.pump(3);
    BOOST_TEST((helm.hull()._executed == std::vector<std::uint64_t>{1, 2}));
}

BOOST_AUTO_TEST_CASE(frames_keep_only_the_newest_per_key) {
    group_cluster g;
    g.run(register_cmd(s7));
    auto backend = g.backend();
    using st = ec2::server_group_status;
    const auto frame = [](std::uint8_t tag) { return std::vector<std::byte>{std::byte{tag}}; };
    const auto map_type = static_cast<std::uint16_t>(p::RecordType::map_update);
    BOOST_TEST(
        (g.run(ec2::store_frame_command{s7, "map/100", map_type, 1, key1, frame(1)})._status ==
         st::ok));
    BOOST_TEST(
        (g.run(ec2::store_frame_command{s7, "map/100", map_type, 2, key1, frame(2)})._status ==
         st::ok));
    BOOST_TEST(
        (g.run(ec2::store_frame_command{s7, "map/100", map_type, 1, key1, frame(1)})._status ==
         st::stale));
    BOOST_TEST(
        (g.run(ec2::store_frame_command{s7, "map/100", map_type, 2, key1, frame(2)})._status ==
         st::ok));
    BOOST_TEST(
        (g.run(ec2::store_frame_command{s7, "map/101", map_type, 0, key1, frame(3)})._status ==
         st::invalid));
    const auto out = backend->outbound(s7);
    BOOST_REQUIRE(out.size() == 1U);
    BOOST_TEST(out[0]._key == "frame/map/100/2");
    BOOST_TEST((out[0]._payload == frame(2)));
    // Snapshots keep the outbox.
    g.run(create_vm(1));
    g.take_snapshot();
    g.change_leader();
    BOOST_TEST(g.leader.server(s7)->_frames.size() == 1U);
    BOOST_TEST(g.leader.server(s7)->_commands.size() == 1U);
}

BOOST_AUTO_TEST_CASE(a_fleet_node_without_signing_rights_cannot_forge) {
    // The fleet node relays from the outbox and from what it is given; an
    // attacker controlling it can inject envelopes, but without the
    // controller's key every one is refused and changes nothing.
    group_cluster g;
    g.run(register_cmd(s7));
    std::vector<ec2::outbound_record> injected;
    auto backend = g.backend([&injected](std::uint64_t) { return injected; });
    ec2::local_signer attacker;
    BOOST_REQUIRE(attacker.add("mine", ec2::test::fixed<32>(ec2::test::rfc_test2_secret)));
    // Claims key 1, signs with its own key.
    auto fake = key_of(key1, ec2::test::rfc_test2_public, ec2::key_backend::local, "mine");
    const ec2::outbox_command c{
        ._type = static_cast<std::uint16_t>(mb::Type::create_vm),
        ._body = mb::encode_body(mb::CreateVm{.vm_id = 7, .vcpus = 1, .memory_mib = 64})};
    injected.push_back({._key = "evil/1",
                        ._type = p::RecordType::envelope,
                        ._payload = *ec2::sign_envelope(attacker, fake, s7, 1, c)});
    ec2::sim_helm helm{s7, controller_keys()};
    helm.connect(*backend, 0);
    helm.pump(1);
    BOOST_TEST(helm.hull()._vms.empty());
    BOOST_REQUIRE(!helm.outcomes().empty());
    BOOST_TEST((helm.outcomes().back().status == p::CommandStatus::bad_signature));
    BOOST_TEST(g.leader.server(s7)->_accepted_keys.empty());
}

BOOST_AUTO_TEST_CASE(rotation_retires_a_key_only_once_every_server_accepted_the_new_one) {
    group_cluster g;
    key_table t;
    for (const auto id : {s7, s8}) {
        g.run(register_cmd(id));
    }
    g.run(register_cmd(9));
    g.run(ec2::declare_lost_command{9, 0});  // a lost server does not hold rotation up
    t.run(ec2::add_signing_key_command{key1, ec2::test::fixed<32>(ec2::test::rfc_test1_public),
                                       ec2::key_backend::local, "k1"});
    t.run(ec2::use_signing_key_command{key1});
    auto signer = test_signer();
    auto backend = g.backend();
    std::map<std::uint64_t, std::unique_ptr<ec2::sim_helm>> helms;
    for (const auto id : {s7, s8}) {
        helms[id] = std::make_unique<ec2::sim_helm>(id, t.sm.verifying_keys());
        helms[id]->connect(*backend, 0);
    }
    const auto propose = [&g](std::uint64_t s, std::vector<std::byte> c) {
        return g.propose(s, std::move(c));
    };
    std::uint64_t vm = 100;
    const auto run_one = [&](std::uint64_t server, std::int64_t now) {
        auto cmd = create_vm(++vm);
        cmd._server_id = server;
        g.run(cmd);
        ec2::sign_pending(*signer, *t.sm.signing(), *g.leader.server(server), propose);
        helms[server]->pump(now);
        helms[server]->pump(now + 1);
    };
    // 1. Add key 2; servers are configured to accept both.
    BOOST_TEST((t.run(ec2::add_signing_key_command{
                    key2, ec2::test::fixed<32>(ec2::test::rfc_test2_public),
                    ec2::key_backend::local, "k2"}) == ec2::key_table_status::ok));
    helms[s7]->set_controller_keys(t.sm.verifying_keys());
    // 2. Sign with key 2. s8 was not reconfigured yet: its command fails.
    t.run(ec2::use_signing_key_command{key2});
    run_one(s7, 10);
    run_one(s8, 20);
    const auto servers = [&g] {
        std::vector<ec2::server_record> v;
        for (const auto& [id, r] : g.leader.servers()) {
            v.push_back(r);
        }
        return v;
    };
    BOOST_TEST(g.leader.server(s7)->_accepted_keys.contains(key2));
    BOOST_TEST(!g.leader.server(s8)->_accepted_keys.contains(key2));
    BOOST_TEST((g.leader.server(s8)->_outcomes.back()._status ==
                static_cast<std::uint16_t>(p::CommandStatus::bad_signature)));
    BOOST_TEST(!ec2::retire_ready(key2, servers()));
    // s8 is reconfigured; the next command proves it.
    helms[s8]->set_controller_keys(t.sm.verifying_keys());
    run_one(s8, 30);
    BOOST_TEST(ec2::retire_ready(key2, servers()));
    // 3. Retire key 1; servers drop it.
    BOOST_TEST((t.run(ec2::retire_signing_key_command{key1, 2}) == ec2::key_table_status::ok));
    for (auto& [id, h] : helms) {
        h->set_controller_keys(t.sm.verifying_keys());
    }
    run_one(s7, 40);
    BOOST_TEST((g.leader.server(s7)->_outcomes.back()._status ==
                static_cast<std::uint16_t>(p::CommandStatus::ok)));
}

// ---- property: no sequence hole or reuse -----------------------------------------

BOOST_AUTO_TEST_CASE(no_sequence_hole_or_reuse_under_leader_changes) {
    for (int seed = 1; seed <= 40; ++seed) {
        std::mt19937_64 rng(static_cast<std::uint64_t>(seed));
        group_cluster g;
        g.run(register_cmd(s7));
        auto signer = test_signer();
        auto backend = g.backend();
        ec2::sim_helm helm{s7, controller_keys(), static_cast<std::uint64_t>(seed)};
        helm.connect(*backend, 0);
        const auto propose = [&g](std::uint64_t s, std::vector<std::byte> c) {
            return g.propose(s, std::move(c));
        };
        std::map<std::uint64_t, std::vector<std::byte>> first_envelope;
        std::uint64_t vm = 0;
        std::uint64_t recorded = 0;
        std::int64_t now = 0;
        for (int step = 0; step < 200; ++step) {
            now += 10;
            switch (rng() % 8) {
                case 0:
                case 1:
                case 2: {
                    // A workflow step records a command; its answer may be
                    // lost, and the step retries only once it learns the
                    // outcome, so a lost answer is a recorded command it
                    // does not know the number of: that is fine, it still
                    // runs once.
                    if (rng() % 5 == 0) {
                        g.lose_before_commit = 1;
                    } else if (rng() % 5 == 0) {
                        g.lose_after_commit = 1;
                    }
                    (void)g.propose(s7, ec2::encode_command(create_vm(++vm)));
                    break;
                }
                case 3: {
                    if (rng() % 3 == 0) {
                        g.lose_before_commit = 1;
                    } else if (rng() % 3 == 0) {
                        g.lose_after_commit = 1;
                    }
                    ec2::sign_pending(*signer, local_key1(), *g.leader.server(s7), propose);
                    break;
                }
                case 4:
                    if (rng() % 3 == 0) {
                        g.take_snapshot();
                    }
                    g.change_leader();
                    break;
                case 5:
                    helm.partition(now);
                    helm.heal(*backend, now);
                    break;
                default:
                    helm.pump(now);
                    break;
            }
            g.lose_before_commit = 0;
            g.lose_after_commit = 0;
            // Every envelope ever stored for a sequence number is the same.
            for (const auto& [seq, c] : g.leader.server(s7)->_commands) {
                if (c._envelope.empty()) {
                    continue;
                }
                const auto [it, fresh] = first_envelope.try_emplace(seq, c._envelope);
                BOOST_TEST((fresh || it->second == c._envelope), "seed " << seed << " seq " << seq);
            }
        }
        // Drain: sign everything, reconnect, deliver.
        g.change_leader();
        while (ec2::sign_pending(*signer, local_key1(), *g.leader.server(s7), propose) > 0) {
        }
        helm.partition(now + 1);
        helm.heal(*backend, now + 2);
        for (int i = 0; i < 4; ++i) {
            helm.pump(now + 3 + i);
        }
        recorded = g.leader.server(s7)->_command_seq;
        BOOST_TEST(recorded > 20U, "seed " << seed);  // the run did something
        // hull ran 1..recorded, each once, in order: no hole, no reuse.
        std::vector<std::uint64_t> want(recorded);
        for (std::uint64_t i = 0; i < recorded; ++i) {
            want[i] = i + 1;
        }
        BOOST_TEST((helm.hull()._executed == want), "seed " << seed);
        BOOST_TEST(g.leader.server(s7)->_commands.empty(), "seed " << seed);
    }
}
