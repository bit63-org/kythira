// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/ec2-compatible-api/ task 1 (Requirement 1.4): kythira's EC2
// module consumes antikythera's src/proto/ and helm's mailbox codec through
// the antikythera-proto overlay port, and reproduces antikythera's signing
// test vectors (src/proto/test_vectors.hpp) byte for byte from kythira's
// own build. Every frame the controller signs is here: the command envelope
// (vector 1), MapUpdate, ReplicaConfig, VolumeOp, VolumeLayout, VpcConfig,
// GroupPolicy, StandingSet, power and decommission commands, HostImage and
// BootImage, SecurityPolicy, VTEP credentials and their revocations, cell
// keys, TunnelPeers, EdgeMapping and InstanceMetadata. For each vector this
// encodes the listed fields with the overlay's codecs, signs with the
// listed RFC 8032 key through OpenSSL (kythira::ec2::ed25519_key), compares
// the bytes, decodes them back, and checks the signature verifies under its
// key_id and fails under the other key.
//
// The cases follow antikythera's tests/proto_vectors_test.cpp one for one,
// with hull's SignatureVerifier replaced by a verifier over OpenSSL. A
// failure here means the pinned antikythera commit and kythira disagree on
// a wire format: fix the format in antikythera, then move the pin.

#define BOOST_TEST_MODULE ec2_proto_vectors_test
#include <boost/test/unit_test.hpp>

#include "ec2_signing_test_support.hpp"

#include "helm/mailbox.hpp"
#include "proto/boot_image.hpp"
#include "proto/cell_key.hpp"
#include "proto/edge_mapping.hpp"
#include "proto/envelope.hpp"
#include "proto/host_image.hpp"
#include "proto/host_lifecycle.hpp"
#include "proto/instance_metadata.hpp"
#include "proto/map_update.hpp"
#include "proto/power_policy.hpp"
#include "proto/replica_config.hpp"
#include "proto/security_policy.hpp"
#include "proto/standing_set.hpp"
#include "proto/test_vectors.hpp"
#include "proto/tunnel_peers.hpp"
#include "proto/volume_layout.hpp"
#include "proto/volume_op.hpp"
#include "proto/vpc_config.hpp"
#include "proto/vtep_credential.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace mb = ak::helm::mailbox;
namespace proto = ak::proto;
namespace vec = ak::proto::vectors;
using kythira::ec2::test::from_hex;
using kythira::ec2::test::TestSigner;
using kythira::ec2::test::unit_timeout_seconds;

namespace {

constexpr std::uint8_t local_unicast = 0x02;
constexpr std::uint8_t ula_prefix = 0xFD;
constexpr std::uint64_t map2_nic_a = 0x10;
constexpr std::uint64_t map2_nic_b = 0x11;
constexpr std::uint64_t map2_subnet_a = 0x5B01;
constexpr std::uint64_t map2_subnet_b = 0x5B02;
constexpr std::size_t last = 15;
constexpr std::uint8_t guest_net = 10;
constexpr std::uint8_t guest_ula_second = 0x12;
constexpr std::uint16_t rcfg4_port = 7300;
constexpr std::uint16_t layout6_port = 7400;

auto verifier() -> kythira::ec2::test::Verifier {
    kythira::ec2::test::Verifier v;
    v.add(vec::envelope1_key_id, vec::key1_public);
    v.add(vec::map0_key_id, vec::key2_public);
    return v;
}

auto map2_entry(std::uint64_t nic, std::uint8_t vtep_last, std::uint64_t subnet,
                bool source_dest_check = true, bool security_groups = false) -> proto::MapEntry {
    proto::MapEntry e{.nic_id = nic};
    e.source_dest_check = source_dest_check;
    e.security_groups_enforced = security_groups;
    e.subnet_id = subnet;
    e.mac[0] = std::byte{local_unicast};
    e.mac[proto::mac_size - 1] = std::byte{static_cast<std::uint8_t>(nic)};
    e.owner_vtep[0] = std::byte{ula_prefix};
    e.owner_vtep[last] = std::byte{vtep_last};
    return e;
}

// 10.0.0.<nic> and fd12::<nic>: the guest addresses in vector 2.
auto guest_ipv4(std::uint64_t nic) -> proto::GuestIpv4 {
    return {.nic_id = nic,
            .address = {std::byte{guest_net}, {}, {}, std::byte{static_cast<std::uint8_t>(nic)}}};
}

auto guest_ipv6(std::uint64_t nic) -> proto::GuestIpv6 {
    proto::GuestIpv6 g{.nic_id = nic, .address = {}};
    g.address[0] = std::byte{ula_prefix};
    g.address[1] = std::byte{guest_ula_second};
    g.address[last] = std::byte{static_cast<std::uint8_t>(nic)};
    return g;
}

auto signed_map_update(const proto::MapUpdate& m, const TestSigner& signer)
    -> std::vector<std::byte> {
    auto frame = proto::encode_map_update(m);
    BOOST_REQUIRE(frame.has_value());
    const auto sig = signer.sign(proto::map_update_signed_bytes(*frame));
    proto::set_map_update_signature(*frame, sig);
    return *frame;
}

auto check_map_vector(std::string_view frame_hex, std::string_view sig_hex,
                      const proto::MapUpdate& fields, const TestSigner& signer) -> void {
    const auto want = from_hex(frame_hex);
    BOOST_TEST(signed_map_update(fields, signer) == want);
    BOOST_TEST(
        std::ranges::equal(std::span{want}.last(proto::ed25519_signature_size), from_hex(sig_hex)));

    auto m = proto::decode_map_update(want);
    BOOST_REQUIRE(m.has_value());
    auto expect = fields;
    std::ranges::copy(from_hex(sig_hex), expect.signature.begin());
    BOOST_TEST((*m == expect));

    const auto v = verifier();
    const auto sig = std::span<const std::byte, proto::ed25519_signature_size>{m->signature};
    BOOST_TEST(v.verify(proto::map_update_signed_bytes(want), sig, m->key_id).has_value());
    // The key ID is signed: the same bytes under the other key fail.
    const proto::KeyId other = m->key_id == vec::map2_key_id ? vec::map0_key_id : vec::map2_key_id;
    BOOST_TEST(!v.verify(proto::map_update_signed_bytes(want), sig, other).has_value());
}

// Checks a signed frame vector: encoding `frame` and signing it with
// `signer` reproduces the bytes, decoding gives the fields back, and the
// signature verifies under its key_id and fails under the other one.
template<typename Frame, typename Encode, typename Decode, typename Signed, typename SetSig>
auto check_signed_vector(std::string_view frame_hex, std::string_view sig_hex, const Frame& fields,
                         const TestSigner& signer, Encode encode, Decode decode,
                         Signed signed_bytes, SetSig set_signature) -> void {
    const auto want = from_hex(frame_hex);
    auto frame = encode(fields);
    BOOST_REQUIRE(frame.has_value());
    set_signature(*frame, signer.sign(signed_bytes(*frame)));
    BOOST_TEST(*frame == want);
    BOOST_TEST(
        std::ranges::equal(std::span{want}.last(proto::ed25519_signature_size), from_hex(sig_hex)));

    auto got = decode(want);
    BOOST_REQUIRE(got.has_value());
    auto expect = fields;
    std::ranges::copy(from_hex(sig_hex), expect.signature.begin());
    BOOST_TEST((*got == expect));

    const auto v = verifier();
    const auto sig = std::span<const std::byte, proto::ed25519_signature_size>{got->signature};
    BOOST_TEST(v.verify(signed_bytes(want), sig, got->key_id).has_value());
    const proto::KeyId other =
        got->key_id == vec::envelope1_key_id ? vec::map0_key_id : vec::envelope1_key_id;
    BOOST_TEST(!v.verify(signed_bytes(want), sig, other).has_value());
}

auto rcfg4_member(std::uint64_t server, proto::ReplicaRole role) -> proto::ReplicaMember {
    proto::ReplicaMember m{
        .server_id = server, .endpoint = {}, .port = rcfg4_port, .role = role, .replica_gen = 1};
    m.endpoint[0] = std::byte{ula_prefix};
    m.endpoint[last] = std::byte{static_cast<std::uint8_t>(server)};
    return m;
}

auto layout6_member(std::uint64_t server, proto::MemberKind kind, std::uint8_t drive)
    -> proto::LayoutMember {
    proto::LayoutMember m{
        .server_id = server, .endpoint = {}, .port = layout6_port, .kind = kind, .drive = drive};
    m.endpoint[0] = std::byte{ula_prefix};
    m.endpoint[last] = std::byte{static_cast<std::uint8_t>(server)};
    return m;
}

}  // namespace

BOOST_AUTO_TEST_SUITE(vectors, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(vector_keys_are_rfc8032_test_keys) {
    BOOST_TEST(vec::key1_secret == kythira::ec2::test::rfc_test1_secret);
    BOOST_TEST(vec::key1_public == kythira::ec2::test::rfc_test1_public);
    BOOST_TEST(vec::key2_secret == kythira::ec2::test::rfc_test2_secret);
    BOOST_TEST(vec::key2_public == kythira::ec2::test::rfc_test2_public);
}

BOOST_AUTO_TEST_CASE(envelope1_reproduces_and_hull_accepts_it) {
    const TestSigner signer{vec::key1_secret};
    const auto body = mb::encode_body(mb::CreateVm{.vm_id = vec::envelope1_vm_id,
                                                   .vcpus = vec::envelope1_vcpus,
                                                   .memory_mib = vec::envelope1_memory_mib,
                                                   .boot_mode = mb::BootMode::volume});
    const mb::Header h{.type = mb::Type::create_vm,
                       .seq = vec::envelope1_seq,
                       .body_len = static_cast<std::uint16_t>(body.size()),
                       .key_id = vec::envelope1_key_id,
                       .server_id = vec::envelope1_server_id};
    const auto slot = signer.signed_slot(h, body);
    auto bytes = proto::encode_envelope(
        {.server_id = vec::envelope1_server_id, .key_id = vec::envelope1_key_id, .slot = slot});
    BOOST_REQUIRE(bytes.has_value());

    const auto want = from_hex(vec::envelope1);
    BOOST_TEST(std::ranges::equal(*bytes, want));
    BOOST_TEST(std::ranges::equal(std::span{slot}.subspan(mb::signature_offset),
                                  from_hex(vec::envelope1_signature)));

    auto env = proto::decode_envelope(want);
    BOOST_REQUIRE(env.has_value());
    BOOST_TEST(env->server_id == vec::envelope1_server_id);
    BOOST_TEST(env->key_id == vec::envelope1_key_id);
    BOOST_TEST(proto::slot_seq(env->slot) == vec::envelope1_seq);
    BOOST_TEST(proto::slot_server_id(env->slot) == vec::envelope1_server_id);

    // What helm relays is what hull checks: a strict slot decode, then the
    // signature under the key the signed slot header names.
    auto msg = mb::decode(env->slot);
    BOOST_REQUIRE(msg.has_value());
    BOOST_TEST(msg->header.key_id == vec::envelope1_key_id);
    BOOST_TEST(msg->header.server_id == vec::envelope1_server_id);
    BOOST_TEST(verifier().verify_slot(env->slot, msg->header.key_id).has_value());
}

BOOST_AUTO_TEST_CASE(map2_reproduces_and_verifies) {
    check_map_vector(vec::map2, vec::map2_signature,
                     {.server_id = vec::map2_server_id,
                      .key_id = vec::map2_key_id,
                      .vni = vec::map2_vni,
                      .map_version = vec::map2_map_version,
                      .entries = {map2_entry(map2_nic_a, 1, map2_subnet_a, true, true),
                                  map2_entry(map2_nic_b, 2, map2_subnet_b, false)},
                      .ipv4 = {guest_ipv4(map2_nic_a), guest_ipv4(map2_nic_b)},
                      .ipv6 = {guest_ipv6(map2_nic_a)},
                      .signature = {}},
                     TestSigner{vec::key1_secret});
}

BOOST_AUTO_TEST_CASE(map0_reproduces_and_verifies) {
    check_map_vector(vec::map0, vec::map0_signature,
                     {.server_id = vec::map0_server_id,
                      .key_id = vec::map0_key_id,
                      .vni = vec::map0_vni,
                      .map_version = vec::map0_map_version,
                      .entries = {},
                      .ipv4 = {},
                      .ipv6 = {},
                      .signature = {}},
                     TestSigner{vec::key2_secret});
}

BOOST_AUTO_TEST_CASE(rcfg4_reproduces_and_verifies) {
    const proto::ReplicaConfig fields{
        .key_id = vec::rcfg4_key_id,
        .server_id = vec::rcfg4_server_id,
        .volume_id = vec::rcfg4_volume_id,
        .epoch = vec::rcfg4_epoch,
        .lineage_id = 0x1EE,
        .capacity_blocks = 1U << 18,
        .block_size = proto::block_size_4096,
        .flags = proto::replica_flags::multi_attach,
        .qos = {.iops = 3000, .mib_per_s = 125, .burst_iops = 16000, .burst_mib = 1000},
        .lease_ms = 4000,
        .resync_window_s = 900,
        .source = {},
        .members = {rcfg4_member(0x21, proto::ReplicaRole::primary),
                    rcfg4_member(0x22, proto::ReplicaRole::secondary)},
        .attachments = {{.attachment_id = 0xA1,
                         .server_id = 7,
                         .generation = 2,
                         .mode = proto::AttachMode::rw},
                        {.attachment_id = 0xA2,
                         .server_id = 8,
                         .generation = 1,
                         .mode = proto::AttachMode::rw}},
        .signature = {}};
    check_signed_vector(
        vec::rcfg4, vec::rcfg4_signature, fields, TestSigner{vec::key1_secret},
        [](const proto::ReplicaConfig& c) { return proto::encode_replica_config(c); },
        [](std::span<const std::byte> b) { return proto::decode_replica_config(b); },
        [](std::span<const std::byte> b) { return proto::replica_config_signed_bytes(b); },
        [](std::span<std::byte> b, const auto& sig) {
            proto::set_replica_config_signature(b, sig);
        });
}

BOOST_AUTO_TEST_CASE(vop5_reproduces_and_verifies) {
    const proto::VolumeOp fields{
        .key_id = vec::vop5_key_id,
        .server_id = vec::vop5_server_id,
        .volume_id = vec::vop5_volume_id,
        .epoch = vec::vop5_epoch,
        .op_id = vec::vop5_op_id,
        .args = proto::SnapshotCommit{.cut_id = vec::vop5_cut_id, .uploader = vec::vop5_server_id},
        .signature = {}};
    check_signed_vector(
        vec::vop5, vec::vop5_signature, fields, TestSigner{vec::key2_secret},
        [](const proto::VolumeOp& op) { return proto::encode_volume_op(op); },
        [](std::span<const std::byte> b) { return proto::decode_volume_op(b); },
        [](std::span<const std::byte> b) { return proto::volume_op_signed_bytes(b); },
        [](std::span<std::byte> b, const auto& sig) { proto::set_volume_op_signature(b, sig); });
}

// Vector 12: VpcConfig version 3 (vpc-subnets-routing task 2,
// vpc-internet-gateways task 1).
BOOST_AUTO_TEST_CASE(vpc12_reproduces_and_verifies) {
    const auto a4 = [](std::uint8_t c, std::uint8_t d) -> proto::Ipv4Address {
        return {std::byte{guest_net}, std::byte{0}, std::byte{c}, std::byte{d}};
    };
    // 2001:db8:1200:<fourth>::
    const auto a6 = [](std::uint8_t fourth) {
        proto::Ipv6Address a{};
        a[0] = std::byte{0x20};
        a[1] = std::byte{0x01};
        a[2] = std::byte{0x0D};
        a[3] = std::byte{0xB8};
        a[4] = std::byte{0x12};
        a[7] = std::byte{fourth};
        return a;
    };
    const auto route4 = [](proto::RouteKind kind, proto::Ipv4Address p, std::uint8_t length,
                           std::uint64_t nic) {
        proto::VpcRoute r{.kind = kind,
                          .family = proto::RouteFamily::ipv4,
                          .length = length,
                          .prefix = {},
                          .target_nic = nic};
        std::ranges::copy(p, r.prefix.begin());
        return r;
    };
    const proto::VpcRoute local6{.kind = proto::RouteKind::local,
                                 .family = proto::RouteFamily::ipv6,
                                 .length = 56,
                                 .prefix = a6(0),
                                 .target_nic = 0};
    const auto local4 = route4(proto::RouteKind::local, a4(0, 0), 16, 0);
    proto::VpcConfigFrame fields{};
    fields.server_id = vec::vpc12_server_id;
    fields.key_id = vec::vpc12_key_id;
    fields.vni = vec::vpc12_vni;
    fields.config_version = vec::vpc12_config_version;
    fields.gateway_mac = {std::byte{local_unicast}, {}, {}, {}, std::byte{0xFF}, std::byte{0x01}};
    fields.ipv4_blocks = {{.prefix = a4(0, 0), .length = 16}};
    fields.ipv6_block = a6(0);
    fields.dns4 = {a4(0, 2)};
    fields.domain = "ec2.internal";
    fields.lease_seconds = 3600;
    fields.subnets = {{.subnet_id = 0x5B01,
                       .table = 1,
                       .ipv4_prefix = a4(1, 0),
                       .ipv4_length = 24,
                       .ipv6_prefix = a6(1)},
                      {.subnet_id = 0x5B02,
                       .table = 2,
                       .ipv4_prefix = a4(2, 0),
                       .ipv4_length = 24,
                       .ipv6_prefix = std::nullopt}};
    const proto::VpcRoute igw6{.kind = proto::RouteKind::igw,
                               .family = proto::RouteFamily::ipv6,
                               .length = 0,
                               .prefix = {},
                               .target_nic = vec::vpc12_igw};
    fields.tables = {
        {.table = 1,
         .main = true,
         .routes = {route4(proto::RouteKind::igw, {}, 0, vec::vpc12_igw), local4,
                    route4(proto::RouteKind::nic, a4(2, 0), 24, map2_nic_b), igw6, local6}},
        {.table = 2,
         .main = false,
         .routes = {route4(proto::RouteKind::nat, {}, 0, vec::vpc12_nat), local4, local6}}};
    fields.gateways = {
        {.gateway_id = vec::vpc12_igw,
         .kind = proto::GatewayKind::igw,
         .subnet_id = 0,
         .addresses = {},
         .blocks = {}},
        {.gateway_id = vec::vpc12_nat,
         .kind = proto::GatewayKind::nat,
         .subnet_id = 0x5B01,
         .addresses = {a4(1, 10), a4(1, 11)},
         .blocks = {{.address_index = 0, .block = 5}, {.address_index = 1, .block = 0}}}};
    check_signed_vector(
        vec::vpc12, vec::vpc12_signature, fields, TestSigner{vec::key1_secret},
        [](const proto::VpcConfigFrame& c) { return proto::encode_vpc_config(c); },
        [](std::span<const std::byte> b) { return proto::decode_vpc_config(b); },
        [](std::span<const std::byte> b) { return proto::vpc_config_signed_bytes(b); },
        [](std::span<std::byte> b, const auto& sig) { proto::set_vpc_config_signature(b, sig); });
}

BOOST_AUTO_TEST_CASE(layout6_reproduces_and_verifies) {
    using K = proto::MemberKind;
    const proto::VolumeLayout fields{
        .key_id = vec::layout6_key_id,
        .server_id = vec::layout6_server_id,
        .volume_id = vec::layout6_volume_id,
        .epoch = vec::layout6_epoch,
        .lineage_id = 0x2EE,
        .capacity_blocks = 1U << 20,
        .block_size = proto::block_size_4096,
        .stripe_unit = 1U << 20,
        .flags = 0,
        .commit_rule = proto::CommitRule::all_in_sync,
        .group_skew_pct = 10,
        .qos = {.iops = 3000, .mib_per_s = 125, .burst_iops = 16000, .burst_mib = 1000},
        .timings = {.member_deadline_ms = 1000, .election_min_ms = 1000, .resync_window_s = 900},
        .mirror = {},
        .groups = {{.group_id = 0x5001,
                    .members = {layout6_member(0x21, K::data, 0), layout6_member(0x22, K::data, 1),
                                layout6_member(0x23, K::witness, 0)}},
                   {.group_id = 0x5002,
                    .members = {layout6_member(0x22, K::data, 0), layout6_member(0x23, K::data, 1),
                                layout6_member(0x24, K::witness, 0)}}},
        .gateways = {},
        .attachments = {{.attachment_id = 0xA1,
                         .server_id = 7,
                         .generation = 2,
                         .mode = proto::AttachMode::rw}},
        .source = std::nullopt,
        .signature = {}};
    check_signed_vector(
        vec::layout6, vec::layout6_signature, fields, TestSigner{vec::key1_secret},
        [](const proto::VolumeLayout& l) { return proto::encode_volume_layout(l); },
        [](std::span<const std::byte> b) { return proto::decode_volume_layout(b); },
        [](std::span<const std::byte> b) { return proto::volume_layout_signed_bytes(b); },
        [](std::span<std::byte> b, const auto& sig) {
            proto::set_volume_layout_signature(b, sig);
        });
}

BOOST_AUTO_TEST_CASE(policy13_reproduces_and_verifies) {
    proto::PowerPolicy fields{};
    fields.server_id = vec::policy13_server_id;
    fields.key_id = vec::policy13_key_id;
    fields.policy_version = vec::policy13_version;
    fields.time_floor = vec::policy13_time_floor;
    fields.tier = 0;
    fields.slot = 2;
    fields.tier_delay_s = 0;
    fields.slot_interval_ms = 5000;
    fields.max_jitter_ms = 2000;
    fields.keep_image.fill(std::byte{0xAB});
    check_signed_vector(
        vec::policy13, vec::policy13_signature, fields, TestSigner{vec::key1_secret},
        [](const proto::PowerPolicy& p) { return proto::encode_power_policy(p); },
        [](std::span<const std::byte> b) { return proto::decode_power_policy(b); },
        [](std::span<const std::byte> b) { return proto::power_policy_signed_bytes(b); },
        [](std::span<std::byte> b, const auto& sig) { proto::set_power_policy_signature(b, sig); });
}

BOOST_AUTO_TEST_CASE(power17_reproduces_and_verifies) {
    const proto::HostPower fields{.key_id = vec::power17_key_id,
                                  .server_id = vec::power17_server_id,
                                  .seq = vec::power17_seq,
                                  .action = proto::HostPowerAction::cycle,
                                  .force = true,
                                  .signature = {}};
    check_signed_vector(
        vec::power17, vec::power17_signature, fields, TestSigner{vec::key1_secret},
        [](const proto::HostPower& p) { return proto::encode_host_power(p); },
        [](std::span<const std::byte> b) { return proto::decode_host_power(b); },
        [](std::span<const std::byte> b) { return proto::host_lifecycle_signed_bytes(b); },
        [](std::span<std::byte> b, const auto& sig) {
            proto::set_host_lifecycle_signature(b, sig);
        });
}

BOOST_AUTO_TEST_CASE(decommission18_reproduces_and_verifies) {
    const proto::Decommission fields{.key_id = vec::decommission18_key_id,
                                     .server_id = vec::decommission18_server_id,
                                     .seq = vec::decommission18_seq,
                                     .signature = {}};
    check_signed_vector(
        vec::decommission18, vec::decommission18_signature, fields, TestSigner{vec::key1_secret},
        [](const proto::Decommission& d) { return proto::encode_decommission(d); },
        [](std::span<const std::byte> b) { return proto::decode_decommission(b); },
        [](std::span<const std::byte> b) { return proto::host_lifecycle_signed_bytes(b); },
        [](std::span<std::byte> b, const auto& sig) {
            proto::set_host_lifecycle_signature(b, sig);
        });
}

BOOST_AUTO_TEST_CASE(host_image21_reproduces_and_verifies) {
    proto::HostImage fields{.key_id = vec::host_image21_key_id,
                            .image_version = vec::host_image21_version,
                            .size = vec::host_image21_size,
                            .kind = proto::HostImageKind::hull,
                            .digest = {},
                            .signature = {}};
    fields.digest.fill(std::byte{0xC4});
    check_signed_vector(
        vec::host_image21, vec::host_image21_signature, fields, TestSigner{vec::key1_secret},
        [](const proto::HostImage& h) { return proto::encode_host_image(h); },
        [](std::span<const std::byte> b) { return proto::decode_host_image(b); },
        [](std::span<const std::byte> b) { return proto::host_image_signed_bytes(b); },
        [](std::span<std::byte> b, const auto& sig) { proto::set_host_image_signature(b, sig); });
}

BOOST_AUTO_TEST_CASE(boot_image22_reproduces_and_verifies) {
    proto::BootImage fields{.key_id = vec::boot_image22_key_id,
                            .server_id = vec::boot_image22_server_id,
                            .assignment_version = vec::boot_image22_assignment_version,
                            .image = {},
                            .signature = {}};
    auto image = proto::decode_host_image(from_hex(vec::host_image21));
    BOOST_REQUIRE(image.has_value());
    fields.image = *image;
    check_signed_vector(
        vec::boot_image22, vec::boot_image22_signature, fields, TestSigner{vec::key1_secret},
        [](const proto::BootImage& b) { return proto::encode_boot_image(b); },
        [](std::span<const std::byte> b) { return proto::decode_boot_image(b); },
        [](std::span<const std::byte> b) { return proto::boot_image_signed_bytes(b); },
        [](std::span<std::byte> b, const auto& sig) { proto::set_boot_image_signature(b, sig); });
}

BOOST_AUTO_TEST_CASE(standing14_reproduces_and_verifies) {
    proto::StandingInstance in{};
    in.vm_id = vec::standing14_vm_id;
    in.manifest_digest.fill(std::byte{0xD1});
    in.commands = {{.type = proto::StandingCommandType::create_vm,
                    .body = mb::encode_body(mb::CreateVm{.vm_id = vec::standing14_vm_id,
                                                         .vcpus = 4,
                                                         .memory_mib = 8192,
                                                         .boot_mode = mb::BootMode::volume})}};
    in.nics = {{.nic_id = 0x10, .vni = 0xABCD}};
    proto::InstanceSecret secret{.name = "hsm-share",
                                 .hpke_enc = {},
                                 .ciphertext = std::vector<std::byte>(20, std::byte{0x51})};
    secret.hpke_enc.fill(std::byte{0x33});
    in.secrets = {secret};
    proto::StandingSet fields{};
    fields.server_id = vec::standing14_server_id;
    fields.key_id = vec::standing14_key_id;
    fields.generation = vec::standing14_generation;
    fields.time_floor = vec::policy13_time_floor;
    fields.instances = {in};
    check_signed_vector(
        vec::standing14, vec::standing14_signature, fields, TestSigner{vec::key1_secret},
        [](const proto::StandingSet& s) { return proto::encode_standing_set(s); },
        [](std::span<const std::byte> b) { return proto::decode_standing_set(b); },
        [](std::span<const std::byte> b) { return proto::standing_set_signed_bytes(b); },
        [](std::span<std::byte> b, const auto& sig) { proto::set_standing_set_signature(b, sig); });
}

BOOST_AUTO_TEST_CASE(sp23_reproduces_and_verifies) {
    using proto::SecurityRule;
    constexpr std::uint16_t http = 80;
    constexpr std::uint16_t https = 443;
    constexpr std::uint16_t app_port = 8080;
    constexpr std::uint16_t echo_request = 8;
    constexpr std::uint64_t web = 0x5600;
    constexpr std::uint64_t app = 0x5601;
    SecurityRule icmp{.protocol = proto::security_protocol_icmp,
                      .family = proto::security_family_ipv4,
                      .length = 16,
                      .from = echo_request,
                      .to = proto::security_icmp_any};
    icmp.peer[0] = std::byte{guest_net};
    const proto::SecurityPolicy fields{
        .server_id = vec::sp23_server_id,
        .key_id = vec::sp23_key_id,
        .vni = vec::sp23_vni,
        .policy_version = vec::sp23_policy_version,
        .groups = {{.group_id = web,
                    .inbound = {{.protocol = proto::security_protocol_tcp,
                                 .family = proto::security_family_ipv4,
                                 .from = http,
                                 .to = http},
                                {.protocol = proto::security_protocol_tcp,
                                 .family = proto::security_family_ipv6,
                                 .from = https,
                                 .to = https}},
                    .outbound = {{.flags = proto::security_rule_all_protocols,
                                  .family = proto::security_family_ipv4}}},
                   {.group_id = app,
                    .inbound = {icmp,
                                {.protocol = proto::security_protocol_tcp,
                                 .flags = proto::security_rule_peer_group,
                                 .from = app_port,
                                 .to = app_port,
                                 .peer = proto::security_group_peer(web)}},
                    .outbound = {}}},
        .members = {{.nic_id = 0x10, .groups = {web, app}},
                    {.nic_id = 0x11, .groups = {app}},
                    {.nic_id = 0x20, .groups = {web}}},
        .tracking = {{.nic_id = 0x10,
                      .tcp_established = 3600,
                      .udp_stream = 120,
                      .udp = 45,
                      .max_flows = 1000}},
    };
    check_signed_vector(
        vec::sp23, vec::sp23_signature, fields, TestSigner{vec::key1_secret},
        [](const proto::SecurityPolicy& p) { return proto::encode_security_policy(p); },
        [](std::span<const std::byte> b) { return proto::decode_security_policy(b); },
        [](std::span<const std::byte> b) { return proto::security_policy_signed_bytes(b); },
        [](std::span<std::byte> b, const auto& sig) {
            proto::set_security_policy_signature(b, sig);
        });
}

BOOST_AUTO_TEST_CASE(credential90_reproduces_and_verifies) {
    proto::VtepCredential fields{.key_id = vec::credential90_key_id,
                                 .server_id = vec::credential90_server_id,
                                 .cell_id = 3,
                                 .modes = proto::tunnel_mode_bit(proto::TunnelMode::wireguard),
                                 .slot = 1,
                                 .key_epoch = 2,
                                 .vtep = {},
                                 .public_key = {},
                                 .not_before = vec::credential90_not_before,
                                 .not_after = vec::credential90_not_before + 86'400,
                                 .serial = 0x10,
                                 .signature = {}};
    fields.vtep[0] = std::byte{ula_prefix};
    fields.vtep[last] = std::byte{1};
    std::ranges::copy(from_hex(vec::credential90_public_key), fields.public_key.begin());
    check_signed_vector(
        vec::credential90, vec::credential90_signature, fields, TestSigner{vec::key1_secret},
        [](const proto::VtepCredential& c) { return proto::encode_vtep_credential(c); },
        [](std::span<const std::byte> b) { return proto::decode_vtep_credential(b); },
        [](std::span<const std::byte> b) { return proto::credential_signed_bytes(b); },
        [](std::span<std::byte> b, const auto& sig) { proto::set_credential_signature(b, sig); });
}

BOOST_AUTO_TEST_CASE(revocations91_reproduces_and_verifies) {
    const proto::CredentialRevocations fields{
        .key_id = vec::revocations91_key_id,
        .cell_id = vec::revocations91_cell_id,
        .list_version = vec::revocations91_list_version,
        .entries = {{.serial = 0x0C, .not_after = vec::credential90_not_before + 86'400},
                    {.serial = 0x0F, .not_after = vec::credential90_not_before + 43'200}},
        .signature = {}};
    check_signed_vector(
        vec::revocations91, vec::revocations91_signature, fields, TestSigner{vec::key2_secret},
        [](const proto::CredentialRevocations& l) {
            return proto::encode_credential_revocations(l);
        },
        [](std::span<const std::byte> b) { return proto::decode_credential_revocations(b); },
        [](std::span<const std::byte> b) { return proto::credential_signed_bytes(b); },
        [](std::span<std::byte> b, const auto& sig) { proto::set_credential_signature(b, sig); });
}

BOOST_AUTO_TEST_CASE(cell_cert110_reproduces_and_verifies) {
    proto::CellKeyCertificate fields{.key_id = vec::cell_cert110_key_id,
                                     .cell_id = vec::cell_cert110_cell_id,
                                     .cell_key_id = vec::cell_cert110_cell_key_id,
                                     .purpose = proto::CellKeyPurpose::cell,
                                     .public_key = {},
                                     .not_before = vec::cell_cert110_not_before,
                                     .not_after = vec::cell_cert110_not_before + (30 * 86'400),
                                     .serial = vec::cell_cert110_serial,
                                     .signature = {}};
    std::ranges::copy(from_hex(vec::key2_public), fields.public_key.begin());
    check_signed_vector(
        vec::cell_cert110, vec::cell_cert110_signature, fields, TestSigner{vec::key1_secret},
        [](const proto::CellKeyCertificate& c) { return proto::encode_cell_key_certificate(c); },
        [](std::span<const std::byte> b) { return proto::decode_cell_key_certificate(b); },
        [](std::span<const std::byte> b) { return proto::cell_key_signed_bytes(b); },
        [](std::span<std::byte> b, const auto& sig) { proto::set_cell_key_signature(b, sig); });
}

BOOST_AUTO_TEST_CASE(cell_rev111_reproduces_and_verifies) {
    const proto::CellKeyRevocations fields{
        .key_id = vec::cell_rev111_key_id,
        .list_version = vec::cell_rev111_list_version,
        .entries = {{.serial = 3, .not_after = vec::cell_cert110_not_before + 86'400},
                    {.serial = 4, .not_after = vec::cell_cert110_not_before + (2 * 86'400)}},
        .signature = {}};
    check_signed_vector(
        vec::cell_rev111, vec::cell_rev111_signature, fields, TestSigner{vec::key1_secret},
        [](const proto::CellKeyRevocations& l) { return proto::encode_cell_key_revocations(l); },
        [](std::span<const std::byte> b) { return proto::decode_cell_key_revocations(b); },
        [](std::span<const std::byte> b) { return proto::cell_key_signed_bytes(b); },
        [](std::span<std::byte> b, const auto& sig) { proto::set_cell_key_signature(b, sig); });
}

// vpc-internet-gateways task 2: the edge flag and the edge table.
namespace {

auto vt(std::uint8_t tail) -> proto::VtepAddress {
    proto::VtepAddress a{};
    a[0] = std::byte{0xFD};
    a[15] = std::byte{tail};
    return a;
}

// IPv4 a.b.c.d in a 16-byte edge field.
auto e4(std::uint8_t a, std::uint8_t b, std::uint8_t c, std::uint8_t d) -> proto::Ipv6Address {
    return {std::byte{a}, std::byte{b}, std::byte{c}, std::byte{d}};
}

auto e6(std::initializer_list<std::uint8_t> bytes) -> proto::Ipv6Address {
    proto::Ipv6Address a{};
    std::size_t i = 0;
    for (const auto b : bytes) {
        a[i++] = std::byte{b};
    }
    return a;
}

}  // namespace

BOOST_AUTO_TEST_CASE(peers30_reproduces_and_verifies) {
    proto::TunnelPeers fields{.server_id = 7,
                              .key_id = 1,
                              .vtep = vt(1),
                              .peers_version = 3,
                              .peers = {},
                              .signature = {}};
    proto::TunnelPeer a{.vtep = vt(2), .mode = proto::TunnelMode::wireguard, .spi = 0, .key = {}};
    a.key.fill(std::byte{0x22});
    proto::TunnelPeer e{
        .vtep = vt(0xE1), .mode = proto::TunnelMode::wireguard, .spi = 0, .key = {}, .edge = true};
    e.key.fill(std::byte{0x33});
    fields.peers = {a, e};
    check_signed_vector(
        vec::peers30, vec::peers30_signature, fields, TestSigner{vec::key1_secret},
        [](const proto::TunnelPeers& t) { return proto::encode_tunnel_peers(t); },
        [](std::span<const std::byte> b) { return proto::decode_tunnel_peers(b); },
        [](std::span<const std::byte> b) { return proto::tunnel_peers_signed_bytes(b); },
        [](std::span<std::byte> b, const auto& sig) { proto::set_tunnel_peers_signature(b, sig); });
}

BOOST_AUTO_TEST_CASE(edge31_reproduces_and_verifies) {
    using K = proto::EdgeEntryKind;
    constexpr std::uint32_t vni = 0xABCD;
    const auto entry = [](K kind, std::uint8_t family, std::uint8_t length, std::uint32_t v,
                          proto::Ipv6Address pub, proto::Ipv6Address priv, std::uint64_t id,
                          proto::VtepAddress owner, std::uint16_t port) {
        return proto::EdgeEntry{.op = proto::EdgeOp::put,
                                .kind = kind,
                                .family = family,
                                .length = length,
                                .vni = v,
                                .public_address = pub,
                                .private_address = priv,
                                .id = id,
                                .owner_vtep = owner,
                                .port = port};
    };
    const auto v6addr =
        e6({0x20, 0x01, 0x0D, 0xB8, 0x12, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 5});
    proto::EdgeMapping fields{};
    fields.server_id = 7;
    fields.key_id = 1;
    fields.kind = proto::EdgeMappingKind::snapshot;
    fields.part = 0;
    fields.part_count = 2;
    fields.snapshot_id = vec::edge31_snapshot;
    fields.to_sequence = 41;
    fields.entries = {
        entry(K::pool, 4, 24, 0, e4(203, 0, 113, 0), {}, 0, {}, 0),
        entry(K::pool, 6, 40, 0, e6({0x20, 0x01, 0x0D, 0xB8, 0xFF}), {}, 0, {}, 0),
        entry(K::internet_gateway, 0, 0, vni, {}, {}, 0x6001, {}, 0),
        entry(K::address, 4, 32, vni, e4(203, 0, 113, 9), e4(10, 0, 1, 5), 0x11, vt(2), 0),
        entry(K::address, 4, 32, vni, e4(203, 0, 113, 10), e4(10, 0, 1, 10), 0x6003, {}, 0),
        entry(K::nat_block, 4, 32, vni, e4(203, 0, 113, 10), {}, 0x6003, vt(2), 5120),
        entry(K::address, 6, 128, vni, v6addr, v6addr, 0x11, vt(2), 0)};
    check_signed_vector(
        vec::edge31, vec::edge31_signature, fields, TestSigner{vec::key1_secret},
        [](const proto::EdgeMapping& m) { return proto::encode_edge_mapping(m); },
        [](std::span<const std::byte> b) { return proto::decode_edge_mapping(b); },
        [](std::span<const std::byte> b) { return proto::edge_mapping_signed_bytes(b); },
        [](std::span<std::byte> b, const auto& sig) { proto::set_edge_mapping_signature(b, sig); });
}

BOOST_AUTO_TEST_CASE(edge32_reproduces_and_verifies) {
    proto::EdgeMapping fields{};
    fields.server_id = 7;
    fields.key_id = 1;
    fields.kind = proto::EdgeMappingKind::delta;
    fields.from_sequence = 42;
    fields.to_sequence = 43;
    proto::EdgeEntry gone{};
    gone.op = proto::EdgeOp::remove;
    gone.kind = proto::EdgeEntryKind::address;
    gone.family = 4;
    gone.length = 32;
    gone.public_address = e4(203, 0, 113, 9);
    proto::EdgeEntry eigw{};
    eigw.kind = proto::EdgeEntryKind::egress_only_gateway;
    eigw.family = 0;
    eigw.vni = 0xABCD;
    eigw.id = 0x6002;
    fields.entries = {gone, eigw};
    check_signed_vector(
        vec::edge32, vec::edge32_signature, fields, TestSigner{vec::key1_secret},
        [](const proto::EdgeMapping& m) { return proto::encode_edge_mapping(m); },
        [](std::span<const std::byte> b) { return proto::decode_edge_mapping(b); },
        [](std::span<const std::byte> b) { return proto::edge_mapping_signed_bytes(b); },
        [](std::span<std::byte> b, const auto& sig) { proto::set_edge_mapping_signature(b, sig); });
}

BOOST_AUTO_TEST_CASE(metadata33_reproduces_and_verifies) {
    proto::InstanceMetadata fields{};
    fields.server_id = 7;
    fields.key_id = 1;
    fields.nic_id = 0x11;
    fields.metadata_version = 3;
    fields.vni = 0xABCD;
    fields.http_endpoint = proto::MetadataEndpoint::enabled;
    fields.http_tokens = proto::MetadataTokens::required;
    fields.put_hop_limit = 2;
    fields.pending_time = 1'700'000'000;
    fields.instance_id = "i-0123456789abcdef0";
    fields.image_id = "ami-0123456789abcdef0";
    fields.instance_type = "m5.large";
    fields.account_id = "123456789012";
    fields.local_hostname = "ip-10-0-1-5.ec2.internal";
    fields.availability_zone = "harbor-1a";
    fields.region = "harbor-1";
    fields.interface_id = "eni-0123456789abcdef0";
    fields.vpc_id = "vpc-0123456789abcdef0";
    const auto a4 = [](std::uint8_t a, std::uint8_t b, std::uint8_t c, std::uint8_t d) {
        return proto::Ipv4Address{std::byte{a}, std::byte{b}, std::byte{c}, std::byte{d}};
    };
    fields.associations = {
        {.private_address = a4(10, 0, 1, 5), .public_address = a4(203, 0, 113, 9)},
        {.private_address = a4(10, 0, 1, 6), .public_address = a4(203, 0, 113, 20)}};
    for (const char c : std::string_view{"#!/bin/sh\necho hi\n"}) {
        fields.user_data.push_back(static_cast<std::byte>(c));
    }
    check_signed_vector(
        vec::metadata33, vec::metadata33_signature, fields, TestSigner{vec::key1_secret},
        [](const proto::InstanceMetadata& m) { return proto::encode_instance_metadata(m); },
        [](std::span<const std::byte> b) { return proto::decode_instance_metadata(b); },
        [](std::span<const std::byte> b) { return proto::instance_metadata_signed_bytes(b); },
        [](std::span<std::byte> b, const auto& sig) {
            proto::set_instance_metadata_signature(b, sig);
        });
}

BOOST_AUTO_TEST_SUITE_END()
