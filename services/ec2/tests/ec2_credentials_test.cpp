// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// VTEP credentials (`.kiro/specs/ec2-controller-scale/` task 5,
// Requirement 4.1): a credential_request for a VTEP and key the server's
// inventory reports is answered with a signed VtepCredential in its outbox,
// and the same one again while it has long enough left; serials are per
// cell, from blocks, never reused across leaders; a rotated key, a lost
// server and a decommission revoke, and the cell's signed revocation list
// reaches every server; expired entries leave the list; the list refuses
// to pass antikythera's limit; and a model network role, holding only the
// controller's public key, accepts exactly the credentials it should.

#define BOOST_TEST_MODULE ec2_credentials_test
#include <boost/test/unit_test.hpp>

#include "ec2_fleet_test_support.hpp"
#include "ec2_signing_test_support.hpp"

#include <kythira/ec2/ec2_credentials.hpp>

#include <map>
#include <optional>
#include <set>
#include <vector>

namespace ec2 = kythira::ec2;
namespace p = ak::proto;
using namespace kythira::ec2::test::fleet;

namespace {

constexpr std::uint32_t k_cell = 3;
constexpr std::uint64_t k_now = 1'800'000'000;

auto wire_vtep(std::uint64_t server, std::uint8_t n = 0) -> p::VtepAddress {
    p::VtepAddress a{};
    a[0] = std::byte{0xfd};
    a[14] = static_cast<std::byte>(n);
    a[15] = static_cast<std::byte>(server);
    return a;
}

auto tunnel_key(std::uint64_t server, std::uint8_t epoch = 1) -> p::TunnelPublicKey {
    p::TunnelPublicKey k{};
    k.fill(static_cast<std::byte>(server));
    k[0] = static_cast<std::byte>(epoch);
    return k;
}

auto signing_key() -> ec2::signing_key {
    return {._key_id = key1,
            ._public = ec2::test::fixed<32>(ec2::test::rfc_test1_public),
            ._backend = ec2::key_backend::local,
            ._ref = "k1",
            ._state = ec2::key_state::signing};
}

/// A network role as antikythera's would check: the controller's public
/// key, the newest verified revocation list of its cell.
struct model_role {
    ec2::ed25519_public pub = ec2::test::fixed<32>(ec2::test::rfc_test1_public);
    std::uint64_t list_version = 0;
    std::set<std::uint64_t> revoked;

    static auto verify(const ec2::ed25519_public& pub, std::span<const std::byte> f) -> bool {
        return f.size() > 64 && ec2::ed25519_verify(pub, f.first(f.size() - 64), f.last<64>());
    }
    auto take_list(std::span<const std::byte> f) -> bool {
        const auto l = p::decode_credential_revocations(f);
        if (!l || !verify(pub, f) || l->cell_id != k_cell || l->list_version <= list_version) {
            return false;
        }
        list_version = l->list_version;
        revoked.clear();
        for (const auto& e : l->entries) {
            revoked.insert(e.serial);
        }
        return true;
    }
    /// A peer's credential, as the tunnel's `credential` message brings it.
    auto accepts(std::span<const std::byte> f, std::uint64_t now) const -> bool {
        const auto c = p::decode_vtep_credential(f);
        return c && verify(pub, f) && c->cell_id == k_cell && c->not_before <= now &&
               now < c->not_after && !revoked.contains(c->serial);
    }
};

struct world {
    group_cluster servers;
    ec2::credential_state_machine cell{k_cell};
    std::uint64_t cell_index = 0;
    std::size_t allocations = 0;
    ec2::local_signer signer;
    std::optional<ec2::signing_key> key = signing_key();
    ec2::credential_config cfg{._serial_block = 2};

    world() {
        BOOST_REQUIRE(signer.add("k1", ec2::test::fixed<32>(ec2::test::rfc_test1_secret)));
        for (const std::uint64_t s : {11U, 12U, 13U}) {
            servers.run(register_cmd(s));
            servers.run(ec2::link_up_command{._server_id = s, ._boot_id = 1, ._now_ms = 1});
        }
    }

    auto issuer() -> ec2::credential_issuer {
        return ec2::credential_issuer{
            [this](std::vector<std::byte> c) {
                if (std::to_integer<int>(c.at(1)) == 0) {
                    ++allocations;
                }
                return cell.apply(c, ++cell_index);
            },
            [this]() -> const ec2::credential_state_machine& { return cell; },
            [this](std::uint64_t s, std::vector<std::byte> c) {
                return servers.propose(s, std::move(c));
            },
            signer,
            [this] { return key; },
            cfg};
    }

    static auto inventory_of(std::uint64_t server, std::uint8_t epoch = 1) -> p::Inventory {
        auto inv = std::get<p::Inventory>(inventory(1, {}));
        inv.vteps.push_back(wire_vtep(server));
        inv.tunnels.push_back({.modes = p::tunnel_mode_bit(p::TunnelMode::wireguard),
                               .public_key = tunnel_key(server, epoch),
                               .flags = 0});
        return inv;
    }

    static auto request(std::uint64_t server, std::uint8_t epoch = 1) -> p::CredentialRequest {
        return {.slot = 0,
                .key_epoch = epoch,
                .vtep = wire_vtep(server),
                .public_key = tunnel_key(server, epoch)};
    }

    auto frame(std::uint64_t server, const std::string& key) -> const ec2::outbox_frame* {
        const auto& frames = servers.leader.server(server)->_frames;
        const auto it = frames.find(key);
        return it == frames.end() ? nullptr : &it->second;
    }
    auto credential(std::uint64_t server) -> std::vector<std::byte> {
        const auto* f = frame(server, ec2::credential_frame_key(0));
        BOOST_REQUIRE(f != nullptr);
        BOOST_TEST(f->_type == static_cast<std::uint16_t>(p::RecordType::vtep_credential));
        return f->_payload;
    }
};

}  // namespace

BOOST_AUTO_TEST_CASE(a_request_gets_a_verified_credential_and_the_same_one_again) {
    world w;
    auto issuer = w.issuer();
    BOOST_TEST((issuer.handle(11, world::request(11), world::inventory_of(11), k_now) ==
                ec2::credential_answer::issued));
    const auto first = w.credential(11);
    const auto c = p::decode_vtep_credential(first);
    BOOST_REQUIRE(c.has_value());
    BOOST_TEST(c->server_id == 11U);
    BOOST_TEST(c->cell_id == k_cell);
    BOOST_TEST(c->key_epoch == 1U);
    BOOST_TEST((c->vtep == wire_vtep(11)));
    BOOST_TEST((c->public_key == tunnel_key(11)));
    BOOST_TEST(c->not_after - c->not_before == 24U * 3600U);
    model_role role;
    BOOST_TEST(role.accepts(first, k_now + 10));
    BOOST_TEST(!role.accepts(first, k_now + 25 * 3600));  // expired

    // Asked again (a retry, or a new leader): the same bytes, no serial.
    const auto allocations = w.allocations;
    BOOST_TEST((w.issuer().handle(11, world::request(11), world::inventory_of(11), k_now + 60) ==
                ec2::credential_answer::reused));
    BOOST_TEST(w.credential(11) == first);
    BOOST_TEST(w.allocations == allocations);
    BOOST_TEST(w.cell.issued().size() == 1U);

    // Only what the server's own inventory reports.
    auto other = world::request(11);
    other.vtep = wire_vtep(12);
    BOOST_TEST((issuer.handle(11, other, world::inventory_of(11), k_now) ==
                ec2::credential_answer::unknown_key));
    auto wrong_key = world::request(11);
    wrong_key.public_key = tunnel_key(12);
    BOOST_TEST((issuer.handle(11, wrong_key, world::inventory_of(11), k_now) ==
                ec2::credential_answer::unknown_key));
    BOOST_TEST((issuer.handle(11, world::request(11), std::nullopt, k_now) ==
                ec2::credential_answer::unknown_key));
    // No signing key: try again later.
    w.key.reset();
    BOOST_TEST((w.issuer().handle(12, world::request(12), world::inventory_of(12), k_now) ==
                ec2::credential_answer::refused));
}

BOOST_AUTO_TEST_CASE(serials_are_per_cell_from_blocks_never_reused) {
    world w;
    std::set<std::uint64_t> serials;
    {
        auto a = w.issuer();
        for (const std::uint64_t s : {11U, 12U, 13U}) {
            BOOST_REQUIRE((a.handle(s, world::request(s), world::inventory_of(s), k_now) ==
                           ec2::credential_answer::issued));
            serials.insert(p::decode_vtep_credential(w.credential(s))->serial);
        }
    }
    BOOST_TEST(w.allocations == 2U);  // blocks of two
    // A new leader takes a new block: serial 4 of the old block is skipped.
    auto b = w.issuer();
    BOOST_REQUIRE((b.handle(11, world::request(11, 2), world::inventory_of(11, 2), k_now) ==
                   ec2::credential_answer::issued));
    const auto next = p::decode_vtep_credential(w.credential(11))->serial;
    BOOST_TEST(!serials.contains(next));
    BOOST_TEST(next == 5U);
    BOOST_TEST(w.allocations == 3U);
}

BOOST_AUTO_TEST_CASE(rotation_lost_and_decommission_revoke) {
    world w;
    auto issuer = w.issuer();
    for (const std::uint64_t s : {11U, 12U, 13U}) {
        BOOST_REQUIRE((issuer.handle(s, world::request(s), world::inventory_of(s), k_now) ==
                       ec2::credential_answer::issued));
    }
    const auto old11 = w.credential(11);
    const auto cred12 = w.credential(12);
    const auto cred13 = w.credential(13);
    model_role role;
    // The cell's list reaches every server; version 1, empty.
    BOOST_TEST(issuer.publish_revocations({11, 12, 13}).empty());
    BOOST_TEST(role.take_list(w.frame(12, ec2::revocations_frame_key(k_cell))->_payload));
    BOOST_TEST(role.accepts(old11, k_now));

    // 11 rotates its key (epoch 2): the new credential replaces the old in
    // its outbox, and the old one is revoked.
    BOOST_REQUIRE((issuer.handle(11, world::request(11, 2), world::inventory_of(11, 2), k_now) ==
                   ec2::credential_answer::issued));
    const auto new11 = w.credential(11);
    BOOST_TEST(new11 != old11);
    BOOST_TEST(w.cell.revoked().size() == 1U);
    // 12 is declared lost, 13 drained for decommission.
    BOOST_TEST(issuer.revoke_server(12, ec2::revoke_reason::lost)->_revoked == 1U);
    BOOST_TEST(issuer.revoke_server(13, ec2::revoke_reason::decommission)->_revoked == 1U);
    BOOST_TEST(issuer.revoke_server(13, ec2::revoke_reason::decommission)->_revoked == 0U);
    BOOST_TEST(w.cell.list_version() == 4U);
    BOOST_TEST(!w.cell.list_signature().has_value());
    BOOST_TEST(issuer.publish_revocations({11, 12, 13}).empty());
    BOOST_TEST(w.cell.list_signature().has_value());
    const auto* list = w.frame(11, ec2::revocations_frame_key(k_cell));
    BOOST_TEST(list->_version == 4U);
    BOOST_TEST(role.take_list(list->_payload));
    BOOST_TEST(!role.accepts(old11, k_now));
    BOOST_TEST(!role.accepts(cred12, k_now));
    BOOST_TEST(!role.accepts(cred13, k_now));
    BOOST_TEST(role.accepts(new11, k_now));
    // An older list does not replace a newer one.
    BOOST_TEST(!role.take_list(list->_payload));
    // A signature for a version that moved on is stale.
    BOOST_TEST((ec2::decode_credential_result(
                    w.cell.apply(ec2::encode_command(ec2::sign_revocations_command{
                                     ._list_version = 2, ._key_id = key1}),
                                 ++w.cell_index))
                    ._status == ec2::credential_status::stale));
}

BOOST_AUTO_TEST_CASE(renewal_and_expiry) {
    world w;
    auto issuer = w.issuer();
    BOOST_REQUIRE((issuer.handle(11, world::request(11), world::inventory_of(11), k_now) ==
                   ec2::credential_answer::issued));
    const auto first = p::decode_vtep_credential(w.credential(11))->serial;
    // Past half its life: a new credential, the old one not revoked (the
    // same key), both valid until their own not_after.
    BOOST_REQUIRE((issuer.handle(11, world::request(11), world::inventory_of(11),
                                 k_now + 13 * 3600) == ec2::credential_answer::issued));
    const auto second = p::decode_vtep_credential(w.credential(11))->serial;
    BOOST_TEST(second > first);
    BOOST_TEST(w.cell.revoked().empty());
    BOOST_TEST(w.cell.issued().size() == 2U);
    // A revocation lasts until its credential would have expired.
    (void)issuer.revoke_server(11, ec2::revoke_reason::lost);
    BOOST_TEST(w.cell.revoked().size() == 2U);
    const auto v = w.cell.list_version();
    issuer.expire(k_now + 24 * 3600);  // the first has expired
    BOOST_TEST(w.cell.revoked().size() == 1U);
    BOOST_TEST(w.cell.list_version() == v + 1);
    issuer.expire(k_now + 24 * 3600);  // nothing more: no new version
    BOOST_TEST(w.cell.list_version() == v + 1);
    issuer.expire(k_now + 40 * 3600);
    BOOST_TEST(w.cell.revoked().empty());
}

BOOST_AUTO_TEST_CASE(the_list_refuses_to_pass_its_limit_and_snapshots_round_trip) {
    ec2::credential_state_machine sm{k_cell};
    std::uint64_t index = 0;
    const auto run = [&](const ec2::credential_command& c) {
        return ec2::decode_credential_result(sm.apply(ec2::encode_command(c), ++index));
    };
    const auto n = p::max_revocations;
    BOOST_REQUIRE(run(ec2::allocate_serials_command{65536})._first == 1U);
    for (std::uint64_t s = 1; s <= n + 1; ++s) {
        ec2::issued_credential c{._serial = s,
                                 ._server_id = s <= n ? 1 + (s % 64) : 100,
                                 ._slot = static_cast<std::uint8_t>(s % 200),
                                 ._key_epoch = 1,
                                 ._not_before = k_now,
                                 ._not_after = k_now + 3600,
                                 ._key_id = key1};
        BOOST_REQUIRE(
            (run(ec2::record_credential_command{c})._status == ec2::credential_status::ok));
    }
    std::uint32_t revoked = 0;
    for (std::uint64_t server = 1; server <= 64; ++server) {
        revoked += run(ec2::revoke_server_command{._server_id = server})._revoked;
    }
    BOOST_TEST(revoked == n);
    BOOST_TEST((run(ec2::revoke_server_command{._server_id = 100})._status ==
                ec2::credential_status::full));
    BOOST_TEST(sm.refused_full() == 1U);
    BOOST_TEST(sm.of_server(100).size() == 1U);  // still issued, not revoked
    // A serial never handed out, or zero, is refused.
    BOOST_TEST((run(ec2::record_credential_command{{._serial = 70000,
                                                    ._server_id = 3,
                                                    ._key_epoch = 1,
                                                    ._not_before = 1,
                                                    ._not_after = 2}})
                    ._status == ec2::credential_status::invalid));
    // The full list still encodes within antikythera's limit.
    BOOST_TEST(ec2::build_revocations(sm, key1).has_value());

    ec2::credential_state_machine back;
    back.restore_from_snapshot(sm.get_state(), index);
    BOOST_TEST(back.get_state() == sm.get_state());
    BOOST_TEST(back.of_server(100).size() == 1U);
    BOOST_TEST(back.cell_id() == k_cell);
}
