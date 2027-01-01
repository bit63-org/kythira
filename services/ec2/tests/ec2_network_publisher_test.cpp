// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The network publisher (`.kiro/specs/ec2-compatible-api/` task 10,
// Requirements 11.9-11.12): CREATE_NETWORK and DELETE_NETWORK as servers
// join and leave a VPC, each member's signed VpcConfig before its
// MapUpdate, TunnelPeers per VTEP from the inventories' WireGuard keys, and
// passes that converge after lost answers and change nothing when re-run.

#define BOOST_TEST_MODULE ec2_network_publisher_test
#include <boost/test/unit_test.hpp>

#include "ec2_fleet_test_support.hpp"
#include "ec2_signing_test_support.hpp"

#include <kythira/ec2/ec2_network_publisher.hpp>

#include "proto/map_update.hpp"
#include "proto/security_policy.hpp"
#include "proto/tunnel_peers.hpp"
#include "proto/vpc_config.hpp"

#include <cstdint>
#include <set>
#include <string>
#include <vector>

namespace ec2 = kythira::ec2;
namespace p = ak::proto;
namespace mb = ak::helm::mailbox;
using namespace kythira::ec2::test::fleet;

namespace {

const std::string k_account = "111122223333";
constexpr std::uint32_t k_vni = 4097;

auto vtep_of(std::uint64_t server) -> ec2::ipv6_address {
    ec2::ipv6_address a{};
    a.at(0) = 0xfd;
    a.at(15) = static_cast<std::uint8_t>(server);
    return a;
}

auto wire_vtep(std::uint64_t server) -> p::VtepAddress {
    p::VtepAddress out{};
    const auto a = vtep_of(server);
    for (std::size_t i = 0; i < a.size(); ++i) {
        out.at(i) = static_cast<std::byte>(a.at(i));
    }
    return out;
}

auto tunnel_key_of(std::uint64_t server) -> p::TunnelPublicKey {
    p::TunnelPublicKey k{};
    k.fill(static_cast<std::byte>(server));
    return k;
}

struct world {
    group_cluster servers;
    ec2::network_state_machine net;
    std::uint64_t net_index = 0;
    std::uint64_t next_id = 1;
    ec2::local_signer signer;
    std::unique_ptr<ec2::network_publisher> publisher;
    std::uint64_t vpc = 0;
    std::uint64_t subnet = 0;

    world() {
        BOOST_REQUIRE(signer.add("k1", ec2::test::fixed<32>(ec2::test::rfc_test1_secret)));
        for (const std::uint64_t s : {11U, 12U, 13U}) {
            servers.run(register_cmd(s));
            servers.run(ec2::link_up_command{._server_id = s, ._boot_id = 1, ._now_ms = 1});
            auto inv = std::get<p::Inventory>(inventory(1, {}));
            inv.vteps.push_back(wire_vtep(s));
            // Server 13 has not reported a tunnel key yet.
            inv.tunnels.push_back({.modes = s == 13 ? p::TunnelModes{0}
                                                    : p::tunnel_mode_bit(p::TunnelMode::wireguard),
                                   .public_key = s == 13 ? p::TunnelPublicKey{} : tunnel_key_of(s),
                                   .flags = 0});
            const auto r =
                servers.run(ec2::submit_reports_command{._server_id = s,
                                                        ._boot_id = 1,
                                                        ._now_ms = 1,
                                                        ._reports = {report_bytes(s, 1, inv)}});
            BOOST_REQUIRE(r._status == ec2::server_group_status::ok);
        }
        ec2::network_publish_context ctx;
        ctx._propose = [this](std::uint64_t s, std::vector<std::byte> c) {
            return servers.propose(s, std::move(c));
        };
        ctx._read = [this](std::uint64_t s) -> std::optional<ec2::server_record> {
            const auto* r = servers.leader.server(s);
            return r == nullptr ? std::nullopt : std::optional{*r};
        };
        ctx._signing_key = [] {
            return std::optional{
                ec2::signing_key{._key_id = key1,
                                 ._public = ec2::test::fixed<32>(ec2::test::rfc_test1_public),
                                 ._backend = ec2::key_backend::local,
                                 ._ref = "k1",
                                 ._state = ec2::key_state::signing}};
        };
        ctx._signer = &signer;
        publisher = std::make_unique<ec2::network_publisher>(std::move(ctx));

        ec2::create_vpc_command v;
        v._account = k_account;
        v._vpc_id = vpc = id();
        v._vni = k_vni;
        v._block_association_id = id();
        v._cidr = {0x0a000000, 16};
        v._main_table_id = id();
        v._main_association_id = id();
        run(v);
        subnet = id();
        run(ec2::create_subnet_command{k_account, subnet, vpc, "us-east-1a", {0x0a000100, 24}});
    }

    auto id() -> std::uint64_t { return next_id++; }

    auto run(const ec2::network_command& c) -> ec2::network_result {
        const auto r = ec2::decode_network_result(net.apply(ec2::encode_command(c), ++net_index));
        BOOST_REQUIRE_MESSAGE(r.ok(), r._code + ": " + r._message);
        return r;
    }

    /// An interface attached on `server`; its attachment ID.
    auto attach_on(std::uint64_t server) -> std::uint64_t {
        const auto nic = id();
        ec2::create_interface_command n;
        n._account = k_account;
        n._interface_id = nic;
        n._subnet_id = subnet;
        n._mac = 0x02'4b'59'00'00'00ULL + nic;
        run(n);
        ec2::attach_interface_command a;
        a._account = k_account;
        a._interface_id = nic;
        a._attachment._attachment_id = id();
        a._attachment._instance_id = 1000 + nic;
        a._attachment._server_id = server;
        a._attachment._vtep = vtep_of(server);
        run(a);
        return a._attachment._attachment_id;
    }

    auto detach(std::uint64_t attachment) -> void {
        run(ec2::detach_interface_command{k_account, attachment});
    }

    auto publish(std::set<std::uint64_t> s = {11, 12, 13}) -> ec2::publish_report {
        return publisher->publish_vpc(net, k_vni, s);
    }

    auto record(std::uint64_t s) -> const ec2::server_record& { return *servers.leader.server(s); }

    /// The command types recorded for `s`, in sequence order.
    auto commands(std::uint64_t s) -> std::vector<std::uint16_t> {
        std::vector<std::uint16_t> out;
        for (const auto& [seq, c] : record(s)._commands) {
            out.push_back(c._type);
            BOOST_TEST(!c._envelope.empty());  // signed
        }
        return out;
    }
};

constexpr auto k_create = static_cast<std::uint16_t>(mb::Type::create_network);
constexpr auto k_delete = static_cast<std::uint16_t>(mb::Type::delete_network);

auto verified(const ec2::outbox_frame& f) -> bool {
    const auto pub = ec2::test::fixed<32>(ec2::test::rfc_test1_public);
    const std::span<const std::byte> all = f._payload;
    return all.size() > ec2::k_ed25519_signature_size &&
           ec2::ed25519_verify(pub, all.first(all.size() - ec2::k_ed25519_signature_size),
                               all.last(ec2::k_ed25519_signature_size));
}

}  // namespace

BOOST_AUTO_TEST_CASE(a_member_gets_its_network_and_its_frames_once) {
    world w;
    w.attach_on(11);
    const auto first = w.publish();
    BOOST_TEST(first._retry.empty());
    BOOST_TEST(first._commands == 1U);
    BOOST_TEST(first._frames == 3U);
    BOOST_TEST(w.commands(11) == std::vector<std::uint16_t>{k_create});
    BOOST_TEST(w.commands(12).empty());

    const auto& frames = w.record(11)._frames;
    BOOST_REQUIRE(frames.size() == 3U);
    const auto& config = frames.at(ec2::network_frame_key(k_vni, "config"));
    // Task 17b: the interface's groups, between the config and the map.
    const auto& policy = frames.at(ec2::network_frame_key(k_vni, "groups"));
    BOOST_TEST(policy._type == static_cast<std::uint16_t>(p::RecordType::security_policy));
    BOOST_TEST(verified(policy));
    const auto groups = p::decode_security_policy(policy._payload);
    BOOST_REQUIRE(groups.has_value());
    BOOST_TEST(groups->server_id == 11U);
    BOOST_TEST(groups->tracking.size() == 1U);
    const auto& map = frames.at(ec2::network_frame_key(k_vni, "map"));
    BOOST_TEST(config._type == static_cast<std::uint16_t>(p::RecordType::vpc_config));
    BOOST_TEST(map._type == static_cast<std::uint16_t>(p::RecordType::map_update));
    BOOST_TEST(verified(config));
    BOOST_TEST(verified(map));
    BOOST_TEST(p::decode_vpc_config(config._payload).has_value());
    const auto decoded = p::decode_map_update(map._payload);
    BOOST_REQUIRE(decoded.has_value());
    BOOST_TEST(decoded->vni == k_vni);
    BOOST_TEST(decoded->server_id == 11U);
    BOOST_TEST(w.record(11)._expected._networks.at(k_vni) == map._version);

    // Nothing changed: a second pass stores and records nothing.
    const auto again = w.publish();
    BOOST_TEST(again._frames == 0U);
    BOOST_TEST(again._commands == 0U);
}

BOOST_AUTO_TEST_CASE(new_versions_reach_members_without_a_second_create) {
    world w;
    w.attach_on(11);
    (void)w.publish();
    const auto before = w.record(11)._frames.at(ec2::network_frame_key(k_vni, "map"))._version;
    w.attach_on(12);
    const auto r = w.publish();
    BOOST_TEST(r._commands == 1U);  // 12's CREATE_NETWORK only
    BOOST_TEST(w.commands(11) == std::vector<std::uint16_t>{k_create});
    BOOST_TEST(w.commands(12) == std::vector<std::uint16_t>{k_create});
    const auto after = w.record(11)._frames.at(ec2::network_frame_key(k_vni, "map"))._version;
    BOOST_TEST(after > before);
    BOOST_TEST(w.record(11)._expected._networks.at(k_vni) == after);
}

BOOST_AUTO_TEST_CASE(a_server_that_leaves_drops_its_frames_and_deletes_the_network) {
    world w;
    const auto a = w.attach_on(11);
    w.attach_on(12);
    (void)w.publish();
    w.detach(a);
    const auto r = w.publish();
    BOOST_TEST(r._dropped == 1U);
    BOOST_TEST(w.commands(11) == (std::vector<std::uint16_t>{k_create, k_delete}));
    BOOST_TEST(w.record(11)._frames.empty());
    BOOST_TEST(!w.record(11)._expected._networks.contains(k_vni));
    BOOST_TEST(!w.record(12)._frames.empty());
    const auto again = w.publish();
    BOOST_TEST(again._commands == 0U);
    BOOST_TEST(again._dropped == 0U);

    // Joining again is a new CREATE_NETWORK, for the new version.
    w.attach_on(11);
    (void)w.publish();
    BOOST_TEST(w.commands(11) == (std::vector<std::uint16_t>{k_create, k_delete, k_create}));
}

BOOST_AUTO_TEST_CASE(lost_answers_converge_without_duplicates) {
    for (std::size_t lose = 0; lose < 6; ++lose) {
        BOOST_TEST_CONTEXT("losing answer " << lose) {
            world w;
            w.attach_on(11);
            // The next `lose + 1` proposals commit but their answers are
            // lost, as after a timeout; later passes must not repeat them.
            w.servers.lose_after_commit = lose + 1;
            std::size_t passes = 0;
            auto r = w.publish();
            while (!r._retry.empty() && passes++ < 5) {
                w.servers.change_leader();
                r = w.publish();
            }
            BOOST_TEST(r._retry.empty());
            BOOST_TEST(w.commands(11) == std::vector<std::uint16_t>{k_create});
            BOOST_TEST(w.record(11)._frames.size() == 3U);
            BOOST_TEST(w.record(11)._expected._networks.contains(k_vni));
        }
    }
}

BOOST_AUTO_TEST_CASE(deleting_the_vpc_removes_it_everywhere) {
    world w;
    const auto a = w.attach_on(11);
    const auto b = w.attach_on(12);
    (void)w.publish();
    w.detach(a);
    w.detach(b);
    for (const auto& [nid, _] : std::map(w.net.interfaces())) {
        w.run(ec2::delete_interface_command{k_account, nid});
    }
    w.run(ec2::delete_subnet_command{k_account, w.subnet});
    w.run(ec2::delete_vpc_command{k_account, w.vpc});
    (void)w.publish();
    for (const std::uint64_t s : {11U, 12U}) {
        BOOST_TEST(w.commands(s) == (std::vector<std::uint16_t>{k_create, k_delete}));
        BOOST_TEST(w.record(s)._frames.empty());
    }
    BOOST_TEST(w.commands(13).empty());
}

BOOST_AUTO_TEST_CASE(tunnel_peers_follow_shared_vnis_and_reported_keys) {
    world w;
    w.attach_on(11);
    const auto b = w.attach_on(12);
    w.attach_on(13);
    (void)w.publish();
    const auto targets = ec2::network_publisher::tunnel_neighbours(w.net, {11});
    BOOST_TEST(targets == (std::set<std::uint64_t>{11, 12, 13}));
    const auto r = w.publisher->publish_tunnel_peers(w.net, targets);
    BOOST_TEST(r._retry.empty());
    BOOST_TEST(r._frames == 3U);

    const auto peers_of = [&w](std::uint64_t s) {
        const auto& f = w.record(s)._frames.at(ec2::tunnel_frame_key(vtep_of(s)));
        BOOST_TEST(verified(f));
        auto t = p::decode_tunnel_peers(f._payload);
        BOOST_REQUIRE(t.has_value());
        BOOST_TEST(t->server_id == s);
        BOOST_TEST(t->peers_version == f._version);
        return *t;
    };
    // 11 sees 12 (13 has no key yet); 13 sees both.
    auto t11 = peers_of(11);
    BOOST_REQUIRE(t11.peers.size() == 1U);
    BOOST_TEST((t11.peers[0].vtep == wire_vtep(12)));
    BOOST_TEST((t11.peers[0].key == tunnel_key_of(12)));
    BOOST_TEST(peers_of(13).peers.size() == 2U);

    // Unchanged: nothing new.
    BOOST_TEST(w.publisher->publish_tunnel_peers(w.net, targets)._frames == 0U);

    // 12 leaves: 11 is left with no peer, at a new version.
    w.detach(b);
    const auto after = w.publisher->publish_tunnel_peers(w.net, targets);
    BOOST_TEST(after._frames == 3U);  // 11, 13, and 12's own (now empty)
    const auto t11b = peers_of(11);
    BOOST_TEST(t11b.peers.empty());
    BOOST_TEST(t11b.peers_version == 2U);
    BOOST_TEST(peers_of(12).peers.empty());
}

// ec2-controller-scale task 5 (Requirement 4.2): a VTEP gets no new
// TunnelPeers while it and every peer report `certified`, and gets them
// again when one stops.
BOOST_AUTO_TEST_CASE(tunnel_peers_retire_while_every_peer_is_certified) {
    world w;
    w.attach_on(11);
    w.attach_on(12);
    w.attach_on(13);
    (void)w.publish();
    const std::set<std::uint64_t> all{11, 12, 13};
    BOOST_TEST(w.publisher->publish_tunnel_peers(w.net, all)._frames == 3U);
    std::uint64_t seq = 1;
    const auto report = [&](const std::set<std::uint64_t>& certified) {
        ++seq;
        for (const std::uint64_t s : all) {
            auto inv = std::get<p::Inventory>(inventory(1, {}));
            inv.vteps.push_back(wire_vtep(s));
            inv.tunnels.push_back(
                {.modes = p::tunnel_mode_bit(p::TunnelMode::wireguard),
                 .public_key = tunnel_key_of(s),
                 .flags = certified.contains(s) ? p::tunnel_flag_certified : std::uint8_t{0}});
            const auto r =
                w.servers.run(ec2::submit_reports_command{._server_id = s,
                                                          ._boot_id = 1,
                                                          ._now_ms = 1,
                                                          ._reports = {report_bytes(s, seq, inv)}});
            BOOST_REQUIRE(r._status == ec2::server_group_status::ok);
        }
    };
    // Every VTEP certified: 13's new key would change 11's and 12's peers,
    // but none of them gets a new frame.
    report(all);
    auto r = w.publisher->publish_tunnel_peers(w.net, all);
    BOOST_TEST(r._retired == 3U);
    BOOST_TEST(r._frames == 0U);
    // 13 stops: every VTEP shares the VNI with it, so all resume; 11 and
    // 12 get 13's key at a new version, 13's own peers are unchanged.
    report({11, 12});
    r = w.publisher->publish_tunnel_peers(w.net, all);
    BOOST_TEST(r._retired == 0U);
    BOOST_TEST(r._frames == 2U);
    const auto& f = w.record(11)._frames.at(ec2::tunnel_frame_key(vtep_of(11)));
    BOOST_TEST(f._version == 2U);
    BOOST_TEST(p::decode_tunnel_peers(f._payload)->peers.size() == 2U);
}
