// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Delegated cell keys (`.kiro/specs/fleet-cells/` task 4, Requirements
// 5.1, 5.3-5.5): certifying a cell key and signing its certificate with a
// root key before it is published, the frames antikythera's receivers
// decode and verify, the rules a certificate must meet, switching a cell's
// signer, retiring and revoking, the revocation list and its pruning,
// rotation from the root signer to delegated keys, between keys and back,
// and snapshots.

#define BOOST_TEST_MODULE ec2_cell_keys_test
#include <boost/test/unit_test.hpp>

#include <kythira/ec2/ec2_cell_keys.hpp>

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace ec2 = kythira::ec2;
using ec2::cell_key_purpose;
using ec2::cell_key_status;
using ec2::rotation_step;

namespace {

auto secret(std::uint8_t seed) -> ec2::ed25519_secret {
    ec2::ed25519_secret s{};
    for (std::size_t i = 0; i < s.size(); ++i) {
        s.at(i) = static_cast<std::byte>(seed + i);
    }
    return s;
}

auto key(std::uint8_t seed) -> ec2::ed25519_key {
    auto k = ec2::ed25519_key::from_secret(secret(seed));
    BOOST_REQUIRE(k.has_value());
    return std::move(*k);
}

constexpr std::uint16_t k_root = 1;
constexpr std::uint64_t k_day = 86'400;
constexpr std::uint64_t k_now = 1'800'000'000;

/// The root key (key table key 1) and the roots' signing hook.
struct fixture {
    ec2::ed25519_key root = key(1);
    ec2::cell_key_registry_state_machine reg;
    std::uint64_t index = 0;

    auto sign_fn() -> ec2::root_sign_fn {
        return [this](std::uint16_t id,
                      std::span<const std::byte> m) -> std::optional<ec2::ed25519_signature> {
            if (id != k_root) {
                return std::nullopt;
            }
            return root.sign(m);
        };
    }

    auto run(const ec2::cell_key_command& c) -> ec2::cell_key_result {
        return ec2::cell_key_registry_state_machine::decode_result(
            reg.apply(ec2::encode_command(c), ++index));
    }

    auto certify(ec2::cell_id cell, std::uint16_t key_id, std::uint8_t seed,
                 cell_key_purpose p = cell_key_purpose::cell) -> ec2::certify_cell_key_command {
        return {._root_key_id = k_root,
                ._root_public = root.public_key(),
                ._cell = cell,
                ._cell_key_id = key_id,
                ._purpose = p,
                ._public = key(seed).public_key(),
                ._store = ec2::cell_key_store::kms,
                ._ref = "arn:kythira:kms:cell-key-" + std::to_string(key_id),
                ._not_before = k_now - k_day,
                ._not_after = k_now + (90 * k_day)};
    }

    /// Runs whatever the leader would propose after a change.
    auto sign_all() -> std::size_t {
        const auto work = ec2::sign_cell_key_work(reg, sign_fn());
        for (const auto& c : work) {
            BOOST_TEST((run(c)._status == cell_key_status::ok));
        }
        return work.size();
    }

    /// Certifies and signs; returns the serial.
    auto certified(ec2::cell_id cell, std::uint16_t key_id, std::uint8_t seed,
                   cell_key_purpose p = cell_key_purpose::cell) -> std::uint64_t {
        const auto r = run(certify(cell, key_id, seed, p));
        BOOST_REQUIRE((r._status == cell_key_status::ok));
        sign_all();
        return r._serial;
    }

    auto switch_to(ec2::cell_id cell, std::uint64_t serial,
                   cell_key_purpose p = cell_key_purpose::cell) -> cell_key_status {
        return run(ec2::switch_cell_signer_command{
                       ._cell = cell, ._purpose = p, ._serial = serial, ._now = k_now})
            ._status;
    }

    auto revoke(std::uint64_t serial) -> cell_key_status {
        return run(ec2::revoke_cell_key_command{._serial = serial,
                                                ._root_key_id = k_root,
                                                ._root_public = root.public_key()})
            ._status;
    }
};

}  // namespace

// ---- certificates -------------------------------------------------------------

// Requirement 5.1: a certificate names the cell, the key ID, the public key
// and the window, and is published only once the root has signed it; the
// frame is antikythera's and verifies under the root key.
BOOST_AUTO_TEST_CASE(certify_then_sign_before_publishing) {
    fixture f;
    const auto r = f.run(f.certify(3, 100, 10));
    BOOST_TEST((r._status == cell_key_status::ok));
    BOOST_TEST(r._serial == 1U);
    BOOST_TEST((f.reg.record(1)->_state == ec2::cell_key_state::pending));
    BOOST_TEST(!f.reg.certificate_frame(1).has_value());
    BOOST_TEST(f.reg.delivery_frames().empty());

    BOOST_TEST(f.sign_all() == 1U);
    BOOST_TEST(f.sign_all() == 0U);  // nothing left to sign
    BOOST_TEST((f.reg.record(1)->_state == ec2::cell_key_state::certified));
    const auto frame = f.reg.certificate_frame(1);
    BOOST_REQUIRE(frame.has_value());
    BOOST_TEST(frame->size() == ak::proto::cell_key_certificate_size);
    BOOST_TEST(f.reg.delivery_frames().size() == 1U);

    const auto cert = ak::proto::decode_cell_key_certificate(*frame);
    BOOST_REQUIRE(cert.has_value());
    BOOST_TEST(cert->key_id == k_root);
    BOOST_TEST(cert->cell_id == 3U);
    BOOST_TEST(cert->cell_key_id == 100U);
    BOOST_TEST((cert->purpose == cell_key_purpose::cell));
    BOOST_TEST((cert->public_key == key(10).public_key()));
    BOOST_TEST(cert->serial == 1U);
    BOOST_TEST(ec2::ed25519_verify(f.root.public_key(), ak::proto::cell_key_signed_bytes(*frame),
                                   cert->signature));

    // Serials increase per certificate.
    BOOST_TEST(f.run(f.certify(4, 101, 11))._serial == 2U);
}

BOOST_AUTO_TEST_CASE(certify_refuses_what_receivers_would) {
    fixture f;
    auto same_as_root = f.certify(1, k_root, 10);
    BOOST_TEST((f.run(same_as_root)._status == cell_key_status::invalid));
    auto network_in_a_cell = f.certify(2, 100, 10, cell_key_purpose::regional_network);
    BOOST_TEST((f.run(network_in_a_cell)._status == cell_key_status::invalid));
    auto no_ref = f.certify(1, 100, 10);
    no_ref._ref.clear();
    BOOST_TEST((f.run(no_ref)._status == cell_key_status::invalid));
    auto backwards = f.certify(1, 100, 10);
    backwards._not_after = backwards._not_before;
    BOOST_TEST((f.run(backwards)._status == cell_key_status::invalid));
    auto zero_key = f.certify(1, 100, 10);
    zero_key._public = {};
    BOOST_TEST((f.run(zero_key)._status == cell_key_status::invalid));
    auto past_max_cell = f.certify(ec2::k_max_cell + 1, 100, 10);
    BOOST_TEST((f.run(past_max_cell)._status == cell_key_status::invalid));
    BOOST_TEST(f.reg.records().empty());

    // An exact retry answers the first serial; any other reuse of the key
    // ID, or of a root as a certified key, is refused.
    const auto first = f.run(f.certify(1, 100, 10));
    BOOST_TEST((f.run(f.certify(1, 100, 10)) == first));
    BOOST_TEST((f.run(f.certify(2, 100, 10))._status == cell_key_status::exists));
    auto root_as_cell_key = f.certify(1, 200, 12);
    root_as_cell_key._root_key_id = 100;
    BOOST_TEST((f.run(root_as_cell_key)._status == cell_key_status::exists));
    auto cell_key_is_a_root = f.certify(1, k_root, 12);
    cell_key_is_a_root._root_key_id = 7;
    BOOST_TEST((f.run(cell_key_is_a_root)._status == cell_key_status::exists));
    BOOST_TEST(f.reg.records().size() == 1U);

    // The regional network key has no cell.
    BOOST_TEST((f.run(f.certify(0, 300, 13, cell_key_purpose::regional_network))._status ==
                cell_key_status::ok));
}

// The leader checks certify against the key table before proposing it.
BOOST_AUTO_TEST_CASE(certify_checked_against_the_key_table) {
    fixture f;
    const std::map<std::uint16_t, ec2::ed25519_public> table{{k_root, f.root.public_key()},
                                                             {2, key(2).public_key()}};
    BOOST_TEST(ec2::check_certify(f.certify(1, 100, 10), table));
    BOOST_TEST(!ec2::check_certify(f.certify(1, 2, 10), table));  // a table key
    auto unknown_root = f.certify(1, 100, 10);
    unknown_root._root_key_id = 9;
    BOOST_TEST(!ec2::check_certify(unknown_root, table));
    auto wrong_public = f.certify(1, 100, 10);
    wrong_public._root_public = key(2).public_key();
    BOOST_TEST(!ec2::check_certify(wrong_public, table));
}

// A backend that signs with the wrong key, or a forged signature, never
// gets a certificate published.
BOOST_AUTO_TEST_CASE(bad_root_signatures_are_refused) {
    fixture f;
    const auto serial = f.run(f.certify(1, 100, 10))._serial;
    const auto wrong = key(99);
    const ec2::root_sign_fn misrouted = [&wrong](std::uint16_t, std::span<const std::byte> m)
        -> std::optional<ec2::ed25519_signature> { return wrong.sign(m); };
    BOOST_TEST(ec2::sign_cell_key_work(f.reg, misrouted).empty());
    BOOST_TEST(ec2::sign_cell_key_work(f.reg, {}).empty());

    const auto bytes = ec2::certificate_signed_bytes(*f.reg.record(serial));
    BOOST_REQUIRE(bytes.has_value());
    const auto forged = wrong.sign(*bytes);
    BOOST_REQUIRE(forged.has_value());
    BOOST_TEST(
        (f.run(ec2::store_cell_key_signature_command{._serial = serial, ._signature = *forged})
             ._status == cell_key_status::bad_signature));
    BOOST_TEST((f.run(ec2::store_cell_key_signature_command{._serial = 99})._status ==
                cell_key_status::unknown));
    BOOST_TEST(!f.reg.certificate_frame(serial).has_value());

    // The real signature, and its retry, are accepted; another one after
    // it is not.
    BOOST_TEST(f.sign_all() == 1U);
    const auto good = f.root.sign(*bytes);
    BOOST_REQUIRE(good.has_value());
    BOOST_TEST((f.run(ec2::store_cell_key_signature_command{._serial = serial, ._signature = *good})
                    ._status == cell_key_status::ok));
    BOOST_TEST(
        (f.run(ec2::store_cell_key_signature_command{._serial = serial, ._signature = *forged})
             ._status == cell_key_status::wrong_state));
}

// ---- signers ------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(switching_a_cells_signer) {
    fixture f;
    BOOST_TEST((f.reg.signer(1, cell_key_purpose::cell) == ec2::cell_signer{}));  // root
    const auto pending = f.run(f.certify(1, 100, 10))._serial;
    BOOST_TEST((f.switch_to(1, pending) == cell_key_status::wrong_state));
    f.sign_all();
    BOOST_TEST((f.switch_to(2, pending) == cell_key_status::wrong_state));  // another cell's
    BOOST_TEST((f.switch_to(1, 42) == cell_key_status::unknown));
    BOOST_TEST(
        (f.switch_to(1, pending, cell_key_purpose::regional_network) == cell_key_status::invalid));

    auto early = f.certify(1, 101, 11);
    early._not_before = k_now + k_day;
    early._not_after = k_now + (2 * k_day);
    const auto later = f.run(early)._serial;
    f.sign_all();
    BOOST_TEST((f.switch_to(1, later) == cell_key_status::outside_window));

    BOOST_TEST((f.switch_to(1, pending) == cell_key_status::ok));
    BOOST_TEST((f.reg.signer(1, cell_key_purpose::cell) ==
                ec2::cell_signer{ec2::cell_signer_kind::certified, pending}));
    BOOST_TEST((f.reg.signer(2, cell_key_purpose::cell) == ec2::cell_signer{}));
    BOOST_TEST((f.run(ec2::retire_cell_key_command{pending})._status == cell_key_status::in_use));
    BOOST_TEST((f.run(ec2::retire_cell_key_command{later})._status == cell_key_status::ok));
    BOOST_TEST((f.run(ec2::retire_cell_key_command{later})._status == cell_key_status::ok));
    BOOST_TEST(!f.reg.certificate_frame(later).has_value());
    BOOST_TEST(f.reg.delivery_frames().size() == 1U);

    // Back to the root signer.
    BOOST_TEST((f.switch_to(1, 0) == cell_key_status::ok));
    BOOST_TEST((f.reg.signer(1, cell_key_purpose::cell) == ec2::cell_signer{}));
}

// ---- revocation ----------------------------------------------------------------

// Requirement 5.4: the root revokes with a signed list every server
// accepts; revoking the signing key halts the cell's signing.
BOOST_AUTO_TEST_CASE(revoking_publishes_a_signed_list) {
    fixture f;
    BOOST_TEST(!f.reg.revocations_frame().has_value());
    const auto a = f.certified(1, 100, 10);
    const auto b = f.certified(2, 101, 11);
    BOOST_TEST((f.switch_to(2, b) == cell_key_status::ok));

    BOOST_TEST((f.revoke(b) == cell_key_status::ok));
    BOOST_TEST((f.revoke(b) == cell_key_status::ok));  // a retry changes nothing
    BOOST_TEST(f.reg.list_version() == 1U);
    BOOST_TEST((f.reg.signer(2, cell_key_purpose::cell)._kind == ec2::cell_signer_kind::halted));
    BOOST_TEST(!f.reg.certificate_frame(b).has_value());
    BOOST_TEST((f.switch_to(2, b) == cell_key_status::wrong_state));
    BOOST_TEST((f.run(ec2::retire_cell_key_command{b})._status == cell_key_status::wrong_state));
    BOOST_TEST(!f.reg.revocations_frame().has_value());  // unsigned yet

    BOOST_TEST((f.revoke(a) == cell_key_status::ok));
    BOOST_TEST(f.reg.list_version() == 2U);
    // A signature of version 1 is stale now.
    BOOST_TEST((f.run(ec2::store_revocations_signature_command{._list_version = 1})._status ==
                cell_key_status::stale));
    BOOST_TEST((f.run(ec2::store_revocations_signature_command{._list_version = 2})._status ==
                cell_key_status::bad_signature));
    BOOST_TEST(f.sign_all() == 1U);

    const auto frame = f.reg.revocations_frame();
    BOOST_REQUIRE(frame.has_value());
    const auto list = ak::proto::decode_cell_key_revocations(*frame);
    BOOST_REQUIRE(list.has_value());
    BOOST_TEST(list->key_id == k_root);
    BOOST_TEST(list->list_version == 2U);
    BOOST_REQUIRE(list->entries.size() == 2U);
    BOOST_TEST(list->entries[0].serial == a);  // ascending
    BOOST_TEST(list->entries[1].serial == b);
    BOOST_TEST(list->entries[0].not_after == f.reg.record(a)->_not_after);
    BOOST_TEST(ec2::ed25519_verify(f.root.public_key(), ak::proto::cell_key_signed_bytes(*frame),
                                   list->signature));

    // An operator can move the halted cell to the root signer again.
    BOOST_TEST((f.switch_to(2, 0) == cell_key_status::ok));
    BOOST_TEST((f.revoke(77) == cell_key_status::unknown));
}

BOOST_AUTO_TEST_CASE(the_list_holds_at_most_1024_and_prunes_expired_entries) {
    fixture f;
    for (std::uint16_t i = 0; i <= ak::proto::max_cell_key_revocations; ++i) {
        auto c = f.certify(1, static_cast<std::uint16_t>(1000 + i), 10);
        c._not_after = k_now + ((i % 2 == 0) ? k_day : 90 * k_day);
        BOOST_REQUIRE((f.run(c)._status == cell_key_status::ok));
    }
    for (std::uint64_t s = 1; s <= ak::proto::max_cell_key_revocations; ++s) {
        BOOST_REQUIRE((f.revoke(s) == cell_key_status::ok));
    }
    const auto last = ak::proto::max_cell_key_revocations + 1;
    BOOST_TEST((f.revoke(last) == cell_key_status::full));
    // The last certificate (never revoked) and the list.
    BOOST_TEST(f.sign_all() == 2U);
    BOOST_TEST(f.reg.revocations_frame().has_value());
    const auto version = f.reg.list_version();

    // Nothing has expired yet: the list stays as signed.
    BOOST_TEST((f.run(ec2::prune_cell_keys_command{k_now})._status == cell_key_status::ok));
    BOOST_TEST(f.reg.list_version() == version);
    // A day on, the short-lived half expired: the list shrinks, is a new
    // version, and needs signing again; their records go too.
    BOOST_TEST((f.run(ec2::prune_cell_keys_command{k_now + k_day})._status == cell_key_status::ok));
    BOOST_TEST(f.reg.list_version() == version + 1);
    BOOST_TEST(f.reg.revocations().entries.size() == ak::proto::max_cell_key_revocations / 2);
    BOOST_TEST(!f.reg.revocations_frame().has_value());
    BOOST_TEST(f.sign_all() == 1U);
    BOOST_TEST(f.reg.revocations_frame().has_value());
    BOOST_TEST(f.reg.record(1) == nullptr);
    BOOST_TEST(f.reg.record(2) != nullptr);
    BOOST_TEST((f.revoke(last) == cell_key_status::ok));  // room again
}

// ---- rotation ------------------------------------------------------------------

namespace {

/// Drives the planner to `done`, running each step the way the regional
/// controller would; returns the steps taken.
auto rotate(fixture& f, ec2::cell_id cell, std::uint16_t target, std::uint8_t seed,
            cell_key_purpose p = cell_key_purpose::cell) -> std::vector<rotation_step> {
    std::vector<rotation_step> steps;
    ec2::rotation_progress progress;
    for (int guard = 0; guard < 20; ++guard) {
        const auto plan = ec2::plan_cell_key_rotation(f.reg, cell, p, target, progress);
        steps.push_back(plan._step);
        switch (plan._step) {
            case rotation_step::certify:
                BOOST_REQUIRE(
                    (f.run(f.certify(cell, target, seed, p))._status == cell_key_status::ok));
                break;
            case rotation_step::sign:
                BOOST_REQUIRE(f.sign_all() == 1U);
                break;
            case rotation_step::push:
                BOOST_REQUIRE(f.reg.certificate_frame(plan._serial).has_value());
                progress._delivered = true;
                break;
            case rotation_step::switch_signer:
                BOOST_REQUIRE((f.switch_to(cell, plan._serial, p) == cell_key_status::ok));
                break;
            case rotation_step::wait:
                progress._servers_on_new = true;
                break;
            case rotation_step::retire:
                BOOST_REQUIRE((f.run(ec2::retire_cell_key_command{plan._serial})._status ==
                               cell_key_status::ok));
                break;
            case rotation_step::done:
            case rotation_step::blocked:
                return steps;
        }
    }
    BOOST_FAIL("rotation did not finish");
    return steps;
}

}  // namespace

// Requirement 5.4: new certificate first, then switch, then retire.
BOOST_AUTO_TEST_CASE(rotation_certifies_pushes_switches_waits_then_retires) {
    fixture f;
    using enum rotation_step;
    BOOST_TEST((rotate(f, 1, 100, 10) ==
                std::vector<rotation_step>{certify, sign, push, switch_signer, done}));
    const auto first = f.reg.by_key_id(100)->_serial;
    BOOST_TEST((f.reg.signer(1, cell_key_purpose::cell) ==
                ec2::cell_signer{ec2::cell_signer_kind::certified, first}));

    BOOST_TEST(
        (rotate(f, 1, 101, 11) ==
         std::vector<rotation_step>{certify, sign, push, switch_signer, wait, retire, done}));
    BOOST_TEST((f.reg.record(first)->_state == ec2::cell_key_state::retired));
    BOOST_TEST(f.reg.delivery_frames().size() == 1U);
    BOOST_TEST((rotate(f, 1, 101, 11) == std::vector<rotation_step>{done}));

    // Another cell is untouched throughout.
    BOOST_TEST((f.reg.signer(2, cell_key_purpose::cell) == ec2::cell_signer{}));
    // A retired key cannot be the target again.
    BOOST_TEST((rotate(f, 1, 100, 10) == std::vector<rotation_step>{blocked}));
}

// Requirement 5.5: a one-cell deployment moves to delegated keys and back
// with servers running, and the regional network key rotates the same way.
BOOST_AUTO_TEST_CASE(one_cell_moves_to_delegated_keys_and_back) {
    fixture f;
    using enum rotation_step;
    BOOST_TEST((rotate(f, ec2::k_default_cell, 0, 0) == std::vector<rotation_step>{done}));
    BOOST_TEST((rotate(f, ec2::k_default_cell, 100, 10) ==
                std::vector<rotation_step>{certify, sign, push, switch_signer, done}));
    // Back to the root signer: every server trusts its roots already, so
    // nothing is certified or pushed; the old certificate retires once
    // servers accepted commands under the root key.
    BOOST_TEST((rotate(f, ec2::k_default_cell, 0, 0) ==
                std::vector<rotation_step>{switch_signer, wait, retire, done}));
    BOOST_TEST((f.reg.signer(ec2::k_default_cell, cell_key_purpose::cell) == ec2::cell_signer{}));
    BOOST_TEST(f.reg.delivery_frames().empty());

    BOOST_TEST((rotate(f, ec2::k_default_cell, 300, 13, cell_key_purpose::regional_network) ==
                std::vector<rotation_step>{certify, sign, push, switch_signer, done}));
    BOOST_TEST((f.reg.signer(ec2::k_default_cell, cell_key_purpose::cell) == ec2::cell_signer{}));
}

// ---- codecs and snapshots ----------------------------------------------------------

BOOST_AUTO_TEST_CASE(commands_round_trip_and_garbage_is_invalid) {
    fixture f;
    const std::vector<ec2::cell_key_command> all{
        f.certify(5, 100, 10),
        ec2::store_cell_key_signature_command{._serial = 3, ._signature = {std::byte{7}}},
        ec2::switch_cell_signer_command{
            ._cell = 5, ._purpose = cell_key_purpose::cell, ._serial = 3, ._now = k_now},
        ec2::retire_cell_key_command{4},
        ec2::revoke_cell_key_command{
            ._serial = 4, ._root_key_id = 2, ._root_public = {std::byte{1}}},
        ec2::store_revocations_signature_command{._list_version = 9},
        ec2::prune_cell_keys_command{k_now},
    };
    for (const auto& c : all) {
        const auto bytes = ec2::encode_command(c);
        BOOST_TEST((ec2::encode_command(ec2::decode_cell_key_command(bytes)) == bytes));
        auto truncated = bytes;
        truncated.pop_back();
        BOOST_TEST((ec2::cell_key_registry_state_machine::decode_result(f.reg.apply(truncated, 1))
                        ._status == cell_key_status::invalid));
    }
    auto bad_purpose = ec2::encode_command(f.certify(5, 100, 10));
    bad_purpose.at(2 + 2 + 32 + 4 + 2) = std::byte{3};
    BOOST_CHECK_THROW((void)ec2::decode_cell_key_command(bad_purpose), ec2::ec2_codec_error);
    BOOST_TEST(f.reg.records().empty());
}

BOOST_AUTO_TEST_CASE(snapshot_restores_everything) {
    fixture f;
    const auto a = f.certified(1, 100, 10);
    f.certified(2, 101, 11);
    (void)f.run(f.certify(3, 102, 12));  // left pending
    BOOST_TEST((f.switch_to(1, a) == cell_key_status::ok));
    BOOST_TEST((f.revoke(2) == cell_key_status::ok));
    f.sign_all();

    ec2::cell_key_registry_state_machine copy;
    copy.restore_from_snapshot(f.reg.get_state(), 77);
    BOOST_TEST(copy.last_applied_index() == 77U);
    BOOST_TEST((copy.get_state() == f.reg.get_state()));
    BOOST_TEST((copy.records() == f.reg.records()));
    BOOST_TEST((copy.signer(1, cell_key_purpose::cell) == f.reg.signer(1, cell_key_purpose::cell)));
    BOOST_TEST((copy.revocations_frame() == f.reg.revocations_frame()));
    // The used key IDs came across: 100 cannot be certified again.
    BOOST_TEST((ec2::cell_key_registry_state_machine::decode_result(
                    copy.apply(ec2::encode_command(f.certify(4, 100, 10)), 78))
                    ._status == cell_key_status::exists));
}
