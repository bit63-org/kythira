// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Stream references and the frame store (`.kiro/specs/ec2-controller-scale/`
// task 3, Requirements 1.2, 1.4 and 3.1-3.5): references round-trip, the
// newest wins and one server group gets one append per flush; the fleet
// node's resolver sends what a reference stands for from the member's
// committed sequence (deltas, or the snapshot first), inline up to 16 KiB
// and by FrameNotice past it once the bulk channel is up, and nothing to
// a server that is not a member; the frame store serves by digest with
// LRU and token buckets; it moves between co-located and split both ways
// with every fetch answered; and StreamStatus reports drive "live
// everywhere".

#define BOOST_TEST_MODULE ec2_stream_refs_test
#include <boost/test/unit_test.hpp>

#include "ec2_stream_test_support.hpp"

#include <kythira/ec2/ec2_stream_refs.hpp>

#include <map>
#include <mutex>
#include <string>
#include <vector>

namespace ec2 = kythira::ec2;
namespace p = ak::proto;
using namespace kythira::ec2::stream_test;

namespace {

/// Servers 1..n in one server group, behind the co-located backend and
/// the resolver.
struct fleet {
    group& net;
    ec2::server_group_state_machine servers;
    std::uint64_t index = 0;
    ec2::group_frame_source source{
        [this](const std::function<void(const ec2::vpc_stream_group&)>& f) { f(net.g); }};
    ec2::frame_store store{source};
    std::set<std::uint64_t> bulk;
    ec2::server_group_backend inner{
        [this](std::uint64_t, std::vector<std::byte> c) -> std::optional<std::vector<std::byte>> {
            return servers.apply(c, ++index);
        },
        [this](std::uint64_t id) -> std::optional<ec2::server_record> {
            const auto* r = servers.server(id);
            return r == nullptr ? std::nullopt : std::optional{*r};
        }};
    ec2::stream_ref_backend backend{inner, source, &store,
                                    [this](std::uint64_t s) { return bulk.contains(s); }};
    std::size_t appends = 0;
    ec2::stream_reference_writer writer{
        [](std::uint64_t s) { return (s - 1) / 10; },
        [this](std::uint64_t, const std::vector<ec2::server_command>& b) {
            ++appends;
            for (const auto& c : b) {
                BOOST_REQUIRE(
                    (ec2::decode_server_result(servers.apply(ec2::encode_command(c), ++index))
                         ._status == ec2::server_group_status::ok));
            }
            return true;
        }};

    explicit fleet(group& g, std::uint64_t n) : net{g} {
        for (std::uint64_t s = 1; s <= n; ++s) {
            (void)servers.apply(
                ec2::encode_command(ec2::server_command{
                    ec2::register_server_command{._server_id = s,
                                                 ._domain = {._cell = 1, ._spine = 1, ._rack = 1},
                                                 ._nic_slot = 1,
                                                 ._nic_functions = 64}}),
                ++index);
        }
    }
    /// The network group's members of the VPC get its position.
    auto publish() -> void {
        const auto& s = net.s();
        const auto members = net.g.network().members(*net.g.network().find_vpc(net.vpc));
        writer.note(s, members);
        (void)writer.flush();
    }
    /// The frames a server's link carries now, opened.
    auto frames(std::uint64_t server, const ec2::signing_key& k) -> std::vector<p::VpcStream> {
        std::vector<p::VpcStream> out;
        for (const auto& r : backend.outbound(server)) {
            if (r._type == p::RecordType::vpc_stream) {
                out.push_back(open(r._payload, k));
            }
        }
        return out;
    }
};

}  // namespace

BOOST_AUTO_TEST_CASE(references_round_trip_and_batch_per_group) {
    const ec2::stream_reference r{._vpc_id = 9, ._vni = 4242, ._incarnation = 2, ._sequence = 77};
    BOOST_TEST((ec2::decode_stream_reference(ec2::encode_stream_reference(r)) == r));
    auto bad = ec2::encode_stream_reference(r);
    bad.push_back(std::byte{0});
    BOOST_TEST(!ec2::decode_stream_reference(bad).has_value());
    BOOST_TEST(ec2::stream_reference_key(4242, 2) == "n/4242/stream/2");

    std::map<std::uint64_t, std::vector<ec2::server_command>> got;
    bool refuse = true;
    ec2::stream_reference_writer w{[](std::uint64_t s) { return s / 100; },
                                   [&](std::uint64_t g, const std::vector<ec2::server_command>& b) {
                                       if (refuse) {
                                           return false;
                                       }
                                       got[g] = b;
                                       return true;
                                   }};
    ec2::vpc_stream s{._vpc_id = 9, ._vni = 4242, ._incarnation = 2, ._on = true, ._sequence = 5};
    const std::vector<std::uint64_t> members{1, 2, 150};
    w.note(s, members);
    s._sequence = 6;
    w.note(s, members);
    BOOST_TEST(w.flush() == 0U);  // refused: kept
    BOOST_TEST(w.pending() == 3U);
    refuse = false;
    BOOST_TEST(w.flush() == 2U);  // two server groups
    BOOST_TEST(w.pending() == 0U);
    BOOST_REQUIRE(got.at(0).size() == 2U);
    const auto& c = std::get<ec2::store_frame_command>(got.at(0).front());
    BOOST_TEST(c._version == 6U);  // newest wins
    BOOST_TEST(c._key == "n/4242/stream/2");
    // The publisher's drop of a VPC's frames drops the reference too.
    BOOST_TEST(c._key.starts_with("n/4242/"));
}

BOOST_AUTO_TEST_CASE(resolver_sends_from_the_members_sequence) {
    group w;
    w.make_vpc(false);
    const auto a = w.make_subnet(1);
    (void)w.make_nic(a, 1);
    (void)w.make_nic(a, 2);
    ec2::local_signer ls;
    const auto k = key(ls);
    (void)w.on();
    ec2::vpc_stream_cutter cutter;
    fleet f{w, 3};
    // Not signed yet: the reference resolves to nothing.
    f.publish();
    BOOST_TEST(f.frames(1, k).empty());
    (void)cutter.step(w.g, w.propose(), ls, k, 0);
    f.publish();
    auto first = f.frames(1, k);
    BOOST_REQUIRE(first.size() == 1U);
    BOOST_TEST((first[0].kind == p::StreamKind::snapshot));
    // Server 3 is not a member.
    BOOST_TEST(f.frames(3, k).empty());
    // Two deltas; server 1 reported the snapshot, server 2 nothing.
    (void)w.make_nic(a, 1);
    cutter.barrier(w.vpc);
    (void)cutter.step(w.g, w.propose(), ls, k, 1);
    (void)w.make_nic(a, 2);
    cutter.barrier(w.vpc);
    (void)cutter.step(w.g, w.propose(), ls, k, 2);
    BOOST_REQUIRE(w.s()._sequence == 3U);
    (void)w.stream(ec2::stream_applied_command{._vpc_id = w.vpc, ._server_id = 1, ._sequence = 1});
    f.publish();
    const auto one = f.frames(1, k);
    BOOST_REQUIRE(one.size() == 2U);
    BOOST_TEST(one[0].from_sequence == 2U);
    BOOST_TEST(one[1].to_sequence == 3U);
    const auto two = f.frames(2, k);
    BOOST_REQUIRE(two.size() == 3U);  // the snapshot, then both deltas
    BOOST_TEST((two[0].kind == p::StreamKind::snapshot));
    member m;
    for (const auto& fr : two) {
        m.take(fr);
    }
    BOOST_TEST(m.sequence == 3U);
    BOOST_TEST(m.state == w.s()._cut);
    // Up to date: nothing more.
    (void)w.stream(ec2::stream_applied_command{._vpc_id = w.vpc, ._server_id = 1, ._sequence = 3});
    BOOST_TEST(f.frames(1, k).empty());
    // One reference per server in its outbox, whatever the deltas.
    const auto* rec = f.servers.server(1);
    BOOST_TEST(rec->_frames.size() == 1U);
    BOOST_TEST(rec->_frames.at("n/4242/stream/1")._version == 3U);
    BOOST_TEST(f.backend.bad_references() == 0U);
}

BOOST_AUTO_TEST_CASE(large_frames_go_by_notice_once_bulk_is_up) {
    group w;
    w.make_vpc(false);
    for (std::uint32_t n = 1; n <= 2; ++n) {
        (void)w.make_subnet(n);
    }
    const auto a = w.subnets.front();
    for (std::uint64_t s = 1; s <= 400; ++s) {
        (void)w.make_nic(w.subnets[s % 2], 1 + (s % 2));
    }
    ec2::local_signer ls;
    const auto k = key(ls);
    (void)w.on();
    ec2::vpc_stream_cutter cutter;
    (void)cutter.step(w.g, w.propose(), ls, k, 0);
    fleet f{w, 2};
    f.publish();
    // Bulk down: inline even though the snapshot is over 16 KiB.
    auto recs = f.backend.outbound(1);
    BOOST_REQUIRE(recs.size() == 1U);
    BOOST_TEST((recs[0]._type == p::RecordType::vpc_stream));
    BOOST_TEST(recs[0]._payload.size() > p::max_inline_frame_size);
    // Bulk up: a notice, and the frame store serves the bytes.
    f.bulk.insert(1);
    recs = f.backend.outbound(1);
    BOOST_REQUIRE(recs.size() == 1U);
    BOOST_REQUIRE((recs[0]._type == p::RecordType::frame_notice));
    const auto n = p::decode_frame_notice_record(recs[0]._payload);
    BOOST_REQUIRE(n.has_value());
    BOOST_TEST(n->server_id == 1U);
    BOOST_TEST(n->notice.vni_or_scope == 4242U);
    BOOST_TEST(n->notice.sequence_or_version == 1U);
    const auto got = f.store.serve(1, "GET", "/v1/frames/" + ec2::digest_hex(n->notice.sha256), 0);
    BOOST_REQUIRE(got._status == 200U);
    BOOST_TEST(got._body->size() == n->notice.size);
    BOOST_TEST((ec2::sha256_of(*got._body) == n->notice.sha256));
    (void)open(*got._body, k);
    // A small delta still goes inline.
    (void)w.make_nic(a, 1);
    cutter.barrier(w.vpc);
    (void)cutter.step(w.g, w.propose(), ls, k, 1);
    (void)w.stream(ec2::stream_applied_command{._vpc_id = w.vpc, ._server_id = 1, ._sequence = 1});
    f.publish();
    recs = f.backend.outbound(1);
    BOOST_REQUIRE(recs.size() == 1U);
    BOOST_TEST((recs[0]._type == p::RecordType::vpc_stream));
}

BOOST_AUTO_TEST_CASE(frame_store_buckets_lru_and_answers) {
    group w;
    w.make_vpc(false);
    const auto a = w.make_subnet(1);
    (void)w.make_nic(a, 1);
    ec2::local_signer ls;
    const auto k = key(ls);
    (void)w.on();
    ec2::vpc_stream_cutter cutter;
    (void)cutter.step(w.g, w.propose(), ls, k, 0);
    ec2::group_frame_source source{
        [&](const std::function<void(const ec2::vpc_stream_group&)>& f) { f(w.g); }};
    const auto frames =
        source.frames_for(1, {._vpc_id = w.vpc, ._vni = 4242, ._incarnation = 1, ._sequence = 1});
    BOOST_REQUIRE(frames.size() == 1U);
    const auto path = "/v1/frames/" + ec2::digest_hex(frames[0]._digest);

    ec2::frame_store store{source,
                           {._capacity_bytes = 1 << 20,
                            ._requests_per_s = 10,
                            ._request_burst = 2,
                            ._bytes_per_s = 1e9,
                            ._bytes_burst = 1e9}};
    BOOST_TEST(store.serve(1, "GET", "/v1/frames/zz", 0)._status == 400U);
    BOOST_TEST(store.serve(1, "PUT", path, 0)._status == 404U);
    BOOST_TEST(store.serve(1, "GET", "/v1/frames/" + std::string(64, '0'), 0)._status == 404U);
    // The unknown digest took one of the two tokens; the second serves,
    // filled from the network group; the third waits for a token.
    BOOST_TEST(store.serve(1, "GET", path, 0)._status == 200U);
    BOOST_TEST(store.filled() == 1U);
    const auto wait = store.serve(1, "GET", path, 0);
    BOOST_TEST(wait._status == 429U);
    BOOST_TEST(wait._retry_after_ms > 0);
    BOOST_TEST(store.serve(1, "GET", path, 2000)._status == 200U);
    BOOST_TEST(store.filled() == 1U);  // then from the cache
    // Another server has its own bucket.
    BOOST_TEST(store.serve(2, "GET", path, 2000)._status == 200U);
    // Bytes: a bucket smaller than the frame answers 429 until it fills.
    ec2::frame_store tight{source, {._bytes_per_s = 100, ._bytes_burst = 100}};
    const auto big = tight.serve(1, "GET", path, 0);
    BOOST_TEST(big._status == 200U);  // a full bucket serves one frame past it
    BOOST_TEST(tight.serve(1, "GET", path, 1)._status == 429U);
    // LRU: a store smaller than two frames keeps the newest.
    ec2::frame_store small{source, {._capacity_bytes = frames[0]._bytes->size() + 10}};
    small.put(frames[0]._digest, frames[0]._bytes);
    auto other = std::make_shared<const std::vector<std::byte>>(std::vector<std::byte>(64));
    small.put(ec2::sha256_of(*other), other);
    BOOST_TEST(small.bytes_held() == 64U);
}

// Co-located (the fleet node's own store) to split (a store on its own
// node, empty, with a fresh source) and back, while members fetch every
// notice: no fetch fails, every frame matches its digest and verifies.
BOOST_AUTO_TEST_CASE(frame_store_moves_between_co_located_and_split) {
    group w;
    w.make_vpc(false);
    for (std::uint32_t n = 1; n <= 4; ++n) {
        (void)w.make_subnet(n);
    }
    std::size_t made = 0;
    const auto nic = [&](std::uint64_t server) {
        (void)w.make_nic(w.subnets[made++ / 240], server);
    };
    for (std::uint64_t s = 1; s <= 300; ++s) {
        nic(1 + (s % 3));
    }
    ec2::local_signer ls;
    const auto k = key(ls);
    (void)w.on();
    ec2::vpc_stream_cutter cutter{{._snapshot_every = 3}};
    (void)cutter.step(w.g, w.propose(), ls, k, 0);
    fleet f{w, 3};
    f.bulk = {1, 2, 3};
    ec2::group_frame_source split_source{
        [&](const std::function<void(const ec2::vpc_stream_group&)>& fn) { fn(w.g); }};
    ec2::frame_store split{split_source};
    ec2::frame_store* where = &f.store;
    std::map<std::uint64_t, member> members;
    std::size_t fetched = 0;
    std::size_t moves = 0;
    for (int round = 0; round < 12; ++round) {
        if (round % 4 == 3) {
            where = where == &f.store ? &split : &f.store;
            ++moves;
        }
        for (int i = 0; i < 40; ++i) {
            nic(1 + (static_cast<std::uint64_t>(round + i) % 3));
        }
        cutter.barrier(w.vpc);
        (void)cutter.step(w.g, w.propose(), ls, k, round + 1);
        f.publish();
        for (std::uint64_t s = 1; s <= 3; ++s) {
            for (const auto& r : f.backend.outbound(s)) {
                std::vector<std::byte> bytes = r._payload;
                if (r._type == p::RecordType::frame_notice) {
                    const auto n = p::decode_frame_notice_record(r._payload);
                    BOOST_REQUIRE(n.has_value());
                    const auto got = where->serve(
                        s, "GET", "/v1/frames/" + ec2::digest_hex(n->notice.sha256), round * 1000);
                    BOOST_REQUIRE_MESSAGE(got._status == 200U, "fetch answered " << got._status);
                    BOOST_REQUIRE((ec2::sha256_of(*got._body) == n->notice.sha256));
                    bytes = *got._body;
                    ++fetched;
                }
                members[s].take(open(bytes, k));
            }
            (void)w.stream(ec2::stream_applied_command{
                ._vpc_id = w.vpc, ._server_id = s, ._sequence = members[s].sequence});
        }
    }
    BOOST_TEST(moves == 3U);
    BOOST_TEST(fetched > 0U);
    BOOST_TEST(split.filled() > 0U);  // the split store filled its misses
    for (auto& [s, m] : members) {
        BOOST_TEST(m.sequence == w.s()._sequence);
        BOOST_TEST((m.state == w.s()._cut));
    }
}

BOOST_AUTO_TEST_CASE(stream_status_drives_live_everywhere) {
    group w;
    w.make_vpc(false);
    const auto a = w.make_subnet(1);
    (void)w.make_nic(a, 1);
    (void)w.make_nic(a, 2);
    (void)w.on();
    p::StreamStatus st;
    st.vnis.push_back(
        {.vni = 4242, .incarnation = 1, .sequence = 1, .flags = 0, .oldest_hold_ms = 0});
    st.vnis.push_back(
        {.vni = 5000, .incarnation = 1, .sequence = 9, .flags = 0, .oldest_hold_ms = 0});
    const auto vpc_of = [&](std::uint32_t vni, std::uint32_t inc) -> std::optional<std::uint64_t> {
        if (vni == 4242 && inc == 1) {
            return w.vpc;
        }
        return std::nullopt;
    };
    for (const std::uint64_t server : {1, 2}) {
        const auto cmds = ec2::stream_status_commands(server, st, vpc_of);
        BOOST_REQUIRE(cmds.size() == 1U);  // the unknown VNI is left out
        BOOST_TEST(!w.g.live_everywhere(w.vpc, 1));
        (void)w.stream(cmds.front());
    }
    BOOST_TEST(w.g.live_everywhere(w.vpc, 1));
    st.vnis.front().flags = p::stream_vni_need_snapshot;
    const auto cmds = ec2::stream_status_commands(1, st, vpc_of);
    BOOST_TEST(cmds.front()._need_snapshot);
}
