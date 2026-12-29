// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// Shared by the VPC stream tests (`.kiro/specs/ec2-controller-scale/`
// tasks 2 and 3): a network group with a log, a signing key, a counting
// signer, and a member that follows signed stream frames by antikythera's
// sequence rules and checks every reference after each frame.

#include <boost/test/unit_test.hpp>

#include "ec2_signing_test_support.hpp"

#include <kythira/ec2/ec2_vpc_stream_frames.hpp>

#include "proto/vpc_stream.hpp"

#include <map>
#include <set>
#include <string>
#include <vector>

namespace kythira::ec2::stream_test {

namespace ec2 = kythira::ec2;
namespace p = ak::proto;
using kythira::ec2::test::fixed;

inline constexpr std::string_view k_account = "111122223333";

inline auto key(ec2::local_signer& s) -> ec2::signing_key {
    BOOST_REQUIRE(s.add("k1", fixed<32>(ec2::test::rfc_test1_secret)));
    return {._key_id = 3,
            ._public = fixed<32>(ec2::test::rfc_test1_public),
            ._backend = ec2::key_backend::local,
            ._ref = "k1",
            ._state = ec2::key_state::signing};
}

class counting_signer final : public ec2::signer {
public:
    explicit counting_signer(ec2::signer& inner) : _inner{&inner} {}
    std::size_t _calls = 0;
    bool _refuse = false;
    [[nodiscard]] auto sign(const ec2::signing_key& k, std::span<const std::byte> m)
        -> std::optional<ec2::ed25519_signature> override {
        ++_calls;
        if (_refuse) {
            return std::nullopt;
        }
        return _inner->sign(k, m);
    }

private:
    ec2::signer* _inner;
};

inline auto vtep(std::uint64_t server) -> ec2::ipv6_address {
    ec2::ipv6_address a{};
    a[0] = 0xfd;
    a[14] = static_cast<std::uint8_t>(server >> 8U);
    a[15] = static_cast<std::uint8_t>(server);
    return a;
}

/// The network group with a log, so replicas can replay it.
struct group {
    ec2::vpc_stream_group g;
    std::vector<std::vector<std::byte>> log;
    std::uint64_t next_id = 1;

    auto commit(std::vector<std::byte> c) -> std::vector<std::byte> {
        log.push_back(c);
        return g.apply(c, log.size());
    }
    auto net(const ec2::network_command& c) -> ec2::network_result {
        return ec2::decode_network_result(commit(ec2::encode_command(c)));
    }
    auto stream(const ec2::stream_command& c) -> ec2::stream_result {
        return ec2::decode_stream_result(commit(ec2::encode_command(c)));
    }
    auto propose() -> ec2::vpc_stream_cutter::propose_fn {
        return [this](std::vector<std::byte> c) { return commit(std::move(c)); };
    }
    auto id() -> std::uint64_t { return next_id++; }

    std::uint64_t vpc = 0;
    std::uint64_t main_table = 0;
    std::vector<std::uint64_t> subnets;

    auto make_vpc(bool ipv6 = true) -> void {
        ec2::create_vpc_command v;
        v._account = std::string{k_account};
        v._vpc_id = vpc = id();
        v._vni = 4242;
        v._block_association_id = id();
        v._cidr = {0x0a000000, 16};
        v._main_table_id = main_table = id();
        v._main_association_id = id();
        if (ipv6) {
            ec2::ipv6_block b;
            b._association_id = id();
            b._prefix = {0xfd, 0x4b, 0x59, 0x00, 0x00, 0x10, 0x92, 0x00};
            v._ipv6 = b;
        }
        BOOST_REQUIRE(net(v).ok());
    }
    auto make_subnet(std::uint32_t third_octet) -> std::uint64_t {
        const auto s = id();
        BOOST_REQUIRE(
            net(ec2::create_subnet_command{
                    std::string{k_account}, s, vpc, "z", {0x0a000000 | (third_octet << 8U), 24}})
                .ok());
        subnets.push_back(s);
        return s;
    }
    /// A NIC attached on `server`; returns (interface, attachment).
    auto make_nic(std::uint64_t subnet, std::uint64_t server)
        -> std::pair<std::uint64_t, std::uint64_t> {
        ec2::create_interface_command n;
        n._account = std::string{k_account};
        n._interface_id = id();
        n._subnet_id = subnet;
        BOOST_REQUIRE(net(n).ok());
        ec2::attach_interface_command a;
        a._account = std::string{k_account};
        a._interface_id = n._interface_id;
        a._attachment._attachment_id = id();
        a._attachment._instance_id = id();
        a._attachment._server_id = server;
        a._attachment._vtep = vtep(server);
        BOOST_REQUIRE(net(a).ok());
        return {n._interface_id, a._attachment._attachment_id};
    }
    auto on(bool lookup = false) -> ec2::stream_result {
        return stream(ec2::set_stream_mode_command{._vpc_id = vpc, ._on = true, ._lookup = lookup});
    }
    [[nodiscard]] auto s() const -> const ec2::vpc_stream& { return *g.find_stream(vpc); }
};

inline auto ak_type(std::uint8_t t) -> p::StreamRecordType {
    return static_cast<p::StreamRecordType>(t);
}

/// Decodes and verifies a frame; fails the test otherwise.
inline auto open(const std::vector<std::byte>& f, const ec2::signing_key& k) -> p::VpcStream {
    auto d = p::decode_vpc_stream(f);
    BOOST_REQUIRE_MESSAGE(d.has_value(), "frame refused: " << static_cast<int>(d.error()));
    ec2::ed25519_signature sig{};
    std::ranges::copy(d->signature, sig.begin());
    BOOST_REQUIRE(ec2::ed25519_verify(k._public, p::vpc_stream_signed_bytes(f), sig));
    BOOST_REQUIRE(d->key_id == k._key_id);
    return *d;
}

/// A member: antikythera's sequence rules (StreamApplier) over a model
/// state, checking at the end of each frame what its applier checks:
/// every reference resolves.
struct member {
    std::uint64_t sequence = 0;
    std::uint32_t incarnation = 0;
    ec2::stream_records state;
    std::map<std::uint64_t, ec2::stream_records> parts_of;  // snapshot id -> collected
    std::map<std::uint64_t, std::set<std::uint16_t>> parts_seen;
    std::size_t deltas = 0;
    std::size_t snapshots = 0;

    static auto le(std::span<const std::byte> b, std::size_t at, std::size_t n) -> std::uint64_t {
        std::uint64_t v = 0;
        for (std::size_t i = 0; i < n; ++i) {
            v |= std::to_integer<std::uint64_t>(b[at + i]) << (8U * i);
        }
        return v;
    }
    static auto has(const ec2::stream_records& st, ec2::stream_type t,
                    std::span<const std::byte> key) -> bool {
        return st.contains({static_cast<std::uint8_t>(t), ec2::stream_sort_key(t, key)});
    }
    static auto key8(std::uint64_t id) -> std::vector<std::byte> {
        std::vector<std::byte> b;
        for (int i = 0; i < 8; ++i) {
            b.push_back(static_cast<std::byte>((id >> (8U * static_cast<unsigned>(i))) & 0xFFU));
        }
        return b;
    }
    static auto consistent(const ec2::stream_records& st) -> bool {
        using T = ec2::stream_type;
        std::set<std::vector<std::byte>> macs;
        bool settings = false;
        for (const auto& [k, b] : st) {
            switch (static_cast<T>(k.first)) {
                case T::vpc_settings:
                    settings = true;
                    break;
                case T::nic_binding:
                    if (!has(st, T::subnet, std::span{b}.first(16).subspan(8)) ||
                        !macs.insert({b.begin() + 32, b.begin() + 38}).second) {
                        return false;
                    }
                    break;
                case T::ipv4_address:
                    if (!has(st, T::nic_binding, std::span{b}.subspan(4, 8))) {
                        return false;
                    }
                    break;
                case T::ipv6_address:
                    if (!has(st, T::nic_binding, std::span{b}.subspan(16, 8))) {
                        return false;
                    }
                    break;
                case T::subnet:
                    if (!has(st, T::route_table, std::span{b}.subspan(12, 2))) {
                        return false;
                    }
                    break;
                case T::route:
                    if (!has(st, T::route_table, std::span{b}.first(2)) ||
                        (std::to_integer<int>(b[20]) == 2 &&
                         !has(st, T::nic_binding, std::span{b}.subspan(24, 8)))) {
                        return false;
                    }
                    break;
                case T::route_table:
                    break;
            }
        }
        return st.empty() || settings;
    }

    auto take(const p::VpcStream& f) -> void {
        std::vector<ec2::stream_record> recs;
        for (const auto& r : f.records) {
            recs.push_back(
                {static_cast<ec2::stream_type>(r.type), static_cast<ec2::stream_op>(r.op), r.body});
        }
        if (f.incarnation > incarnation) {
            incarnation = f.incarnation;
            sequence = 0;
            state.clear();
        }
        if (f.kind == p::StreamKind::snapshot) {
            auto& collected = parts_of[f.snapshot_id];
            if (parts_seen[f.snapshot_id].insert(f.part).second) {
                ec2::apply_stream_records(collected, recs);
            }
            if (parts_seen[f.snapshot_id].size() == f.part_count && f.to_sequence > sequence) {
                BOOST_REQUIRE(consistent(collected));
                state = collected;
                sequence = f.to_sequence;
                ++snapshots;
            }
            return;
        }
        if (f.from_sequence != sequence + 1) {
            return;  // a replay or a gap; the controller sends a snapshot
        }
        auto next = state;
        ec2::apply_stream_records(next, recs);
        BOOST_REQUIRE_MESSAGE(consistent(next), "delta " << f.to_sequence << " breaks a reference");
        state = std::move(next);
        sequence = f.to_sequence;
        ++deltas;
    }

    /// Takes whatever the stream offers past its sequence: the deltas in
    /// order, or the snapshot when one is newer and the deltas do not
    /// follow.
    auto follow(const ec2::vpc_stream& s, const ec2::signing_key& k) -> void {
        const bool follows = !s._deltas.empty() && s._deltas.front()._from <= sequence + 1;
        if (!follows && s._snapshot && s._snapshot->signed_() &&
            s._snapshot->_sequence > sequence) {
            auto frames = ec2::build_snapshot_frames(s, k._key_id);
            BOOST_REQUIRE(frames.has_value());
            for (const auto& f : *frames) {
                take(open(f, k));
            }
        }
        for (const auto& d : s._deltas) {
            if (d._to <= sequence || !d._signature) {
                if (!d._signature) {
                    break;
                }
                continue;
            }
            auto f = ec2::build_delta_frame(s, d, k._key_id);
            BOOST_REQUIRE(f.has_value());
            take(open(*f, k));
        }
    }
};

}  // namespace kythira::ec2::stream_test
