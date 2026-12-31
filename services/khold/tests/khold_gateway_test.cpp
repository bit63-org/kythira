// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The co-located gateway function (.kiro/specs/khold-block-service/ task
// 9; Requirements 11.3, 11.4, 13.1, 13.2, 14.2 and 16.4) against scripted
// local groups: who may open a session, attachment checks, redirects only
// to layout members, per-attachment QoS, fair queueing across volumes, the
// in-flight bound, and splitting at stripe units.
#define BOOST_TEST_MODULE khold_gateway_test
#include <boost/test/unit_test.hpp>

#include "khold_test_layout.hpp"

#include <kythira/khold/gateway.hpp>

#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <optional>
#include <ostream>
#include <utility>
#include <vector>

// Printers for Boost.Test's messages.
namespace ak::proto {
inline auto operator<<(std::ostream& os, HoldV2Status s) -> std::ostream& {
    return os << "status " << static_cast<int>(s);
}
inline auto operator<<(std::ostream& os, HoldV2Opcode o) -> std::ostream& {
    return os << "opcode " << static_cast<int>(o);
}
}  // namespace ak::proto
namespace kythira::khold {
inline auto operator<<(std::ostream& os, const StripePart& p) -> std::ostream& {
    return os << "{group " << p.group_id << " lba " << p.lba << " blocks " << p.blocks << " first "
              << p.first << "}";
}
inline auto operator<<(std::ostream& os, GatewayError e) -> std::ostream& {
    return os << "gateway error " << static_cast<int>(e);
}
}  // namespace kythira::khold

namespace kh = kythira::khold;
namespace proto = ak::proto;
using S = proto::HoldV2Status;

namespace {

constexpr std::uint32_t bs = 4096;
constexpr std::uint32_t su = 64 * 1024;  // 16 blocks a unit
constexpr std::uint64_t capacity = 1024;
constexpr std::uint64_t epoch = 7;

// A local group whose leadership and answers the test sets; it keeps the
// parts it was handed until the test answers them.
class FakeGroup final : public kh::LocalGroup {
public:
    FakeGroup(std::uint64_t id, proto::VolumeLayout l) : _id{id}, _layout{std::move(l)} {}

    [[nodiscard]] auto group_id() const -> std::uint64_t override { return _id; }
    [[nodiscard]] auto layout() const -> std::optional<proto::VolumeLayout> override {
        return _layout;
    }
    [[nodiscard]] auto leadership() const -> kh::Leadership override { return lead; }
    auto serve(kh::Part part, kh::PartDone done) -> void override {
        served.push_back(part.header);
        last_part = part;
        if (answer_now) {
            done(answer_with(part));
            if (answer_twice) {
                done(answer_with(part));
            }
            return;
        }
        waiting.emplace_back(std::move(part), std::move(done));
    }
    auto tick() -> void override { ++ticks; }

    auto answer_one() -> void {
        auto [part, done] = std::move(waiting.front());
        waiting.pop_front();
        done(answer_with(part));
    }

    [[nodiscard]] auto answer_with(const kh::Part& p) const -> kh::PartResult {
        kh::PartResult r{status, lead.term, {}, {}};
        if (status == S::ok && p.header.opcode == proto::HoldV2Opcode::read) {
            r.data.assign(std::size_t{p.header.blocks} * bs, std::byte{0x5A});
            r.crcs = kh::block_crcs(r.data, bs);
        }
        return r;
    }

    kh::Leadership lead{true, 3, 1};
    S status{S::ok};
    bool answer_now{true};
    bool answer_twice{false};  // a broken group: every part answered twice
    std::vector<proto::HoldV2Header> served;
    std::optional<kh::Part> last_part;
    std::deque<std::pair<kh::Part, kh::PartDone>> waiting;
    int ticks{0};

private:
    std::uint64_t _id;
    proto::VolumeLayout _layout;
};

auto test_layout(std::size_t width = 2) -> proto::VolumeLayout {
    auto l = khold_test::layout(epoch, capacity, bs, su, width);
    l.gateways = {{9, khold_test::endpoint(9), khold_test::port}};
    return l;
}

auto header(proto::HoldV2Opcode op) -> proto::HoldV2Header {
    proto::HoldV2Header h;
    h.opcode = op;
    h.request_id = 1;
    h.volume_id = khold_test::volume_id;
    h.epoch = epoch;
    h.attachment_id = khold_test::attachment_id;
    h.generation = khold_test::generation;
    return h;
}

auto encode(proto::HoldV2Header h, proto::HoldV2Payload p = std::monostate{})
    -> std::vector<std::byte> {
    auto bytes = proto::encode_hold_v2_frame({.header = h, .payload = std::move(p)});
    BOOST_REQUIRE(bytes.has_value());
    return *bytes;
}

struct Rig {
    explicit Rig(kh::GatewayOptions o = {}) : gw{o} {
        g100 = std::make_shared<FakeGroup>(khold_test::first_group_id, test_layout());
        g101 = std::make_shared<FakeGroup>(khold_test::first_group_id + 1, test_layout());
        gw.add_group(g100);
        gw.add_group(g101);
    }

    auto open(std::uint64_t peer = 1) -> kh::Gateway::SessionId {
        return gw.open_session(peer, [this](std::vector<std::byte> b) {
            auto f = proto::decode_hold_v2_frame(b);
            BOOST_REQUIRE(f.has_value());
            // Spans into `b`: keep it with the frame.
            keep.push_back(std::move(b));
            out.push_back(*proto::decode_hold_v2_frame(keep.back()));
        });
    }

    auto send(kh::Gateway::SessionId id, proto::HoldV2Header h,
              proto::HoldV2Payload p = std::monostate{}) -> void {
        const auto bytes = encode(h, std::move(p));
        BOOST_REQUIRE(gw.on_frame(id, bytes).has_value());
    }

    auto hello(kh::Gateway::SessionId id, proto::HoldV2Role role = proto::HoldV2Role::initiator,
               proto::HoldV2Header h = header(proto::HoldV2Opcode::hello)) -> proto::HoldV2Frame {
        if (role != proto::HoldV2Role::initiator) {
            h.attachment_id = 0;
            h.generation = 0;
        }
        send(id, h, proto::HoldV2Hello{role});
        BOOST_REQUIRE(!out.empty());
        return last();
    }

    auto last() -> proto::HoldV2Frame { return out.back(); }

    auto write(kh::Gateway::SessionId id, std::uint64_t group, std::uint64_t lba,
               std::uint32_t blocks, std::uint64_t request = 1) -> void {
        auto h = header(proto::HoldV2Opcode::write);
        h.request_id = request;
        h.group_id = group;
        h.lba = lba;
        h.blocks = blocks;
        data.assign(std::size_t{blocks} * bs, std::byte{0x11});
        const auto c = kh::block_crcs(data, bs);
        crcs.assign(c.size() * 4, std::byte{0});
        for (std::size_t i = 0; i < c.size(); ++i) {
            for (std::size_t b = 0; b < 4; ++b) {
                crcs[(i * 4) + b] = std::byte{static_cast<std::uint8_t>(c[i] >> (8U * b))};
            }
        }
        send(id, h, proto::BlockData{.block_size = bs, .crcs = crcs, .data = data});
    }

    kh::Gateway gw;
    std::shared_ptr<FakeGroup> g100;
    std::shared_ptr<FakeGroup> g101;
    std::deque<std::vector<std::byte>> keep;
    std::vector<proto::HoldV2Frame> out;
    std::vector<std::byte> data;
    std::vector<std::byte> crcs;
};

}  // namespace

// ── splitting ───────────────────────────────────────────────────────────────

BOOST_AUTO_TEST_CASE(split_cuts_at_stripe_units_round_robin_over_groups) {
    const auto l = test_layout(3);
    // Units of 16 blocks: [14, 50) covers units 0 (2), 1 (16), 2 (16), 3 (2).
    const auto parts = kh::split_at_stripe_units(l, 14, 36);
    BOOST_REQUIRE(parts.has_value());
    const std::vector<kh::StripePart> want = {
        {100, 14, 2, 0}, {101, 16, 16, 2}, {102, 32, 16, 18}, {100, 48, 2, 34}};
    BOOST_TEST(*parts == want, boost::test_tools::per_element());
    // Each part lands where its group's geometry expects it.
    for (const auto& p : *parts) {
        const auto geo = kh::ColumnGeometry::of(l, p.group_id);
        BOOST_REQUIRE(geo.has_value());
        BOOST_TEST(geo->to_column(p.lba, p.blocks).has_value());
    }
    BOOST_TEST(kh::split_at_stripe_units(l, 3, 4)->size() == 1U);
    BOOST_TEST(!kh::split_at_stripe_units(l, capacity - 1, 2).has_value());
    BOOST_TEST(!kh::split_at_stripe_units(l, 0, 0).has_value());
    BOOST_TEST(!kh::split_at_stripe_units(l, capacity, 1).has_value());
}

// ── fair queueing ───────────────────────────────────────────────────────────

BOOST_AUTO_TEST_CASE(fair_queue_shares_by_cost_across_volumes_and_puts_tenants_first) {
    kh::FairQueue<int> q;
    // Volume 1 floods with 4 MiB parts (16 units); volume 2 sends 4 KiB
    // parts (1 unit). Volume 2 must not wait behind all of volume 1.
    for (int i = 0; i < 8; ++i) {
        q.push(1, kh::Lane::tenant, 16, 100 + i);
    }
    for (int i = 0; i < 32; ++i) {
        q.push(2, kh::Lane::tenant, 1, 200 + i);
    }
    q.push(3, kh::Lane::background, 1, 300);
    std::vector<int> order;
    while (auto v = q.pop()) {
        order.push_back(*v);
    }
    BOOST_REQUIRE_EQUAL(order.size(), 41U);
    // One big part, then 16 small ones, alternately: equal bytes per turn.
    BOOST_TEST(order[0] == 100);
    BOOST_TEST(order[1] == 200);
    BOOST_TEST(order[16] == 215);
    BOOST_TEST(order[17] == 101);
    BOOST_TEST(order[18] == 216);
    // The background part only after every tenant part.
    BOOST_TEST(order.back() == 300);
    BOOST_TEST(q.empty());
}

BOOST_AUTO_TEST_CASE(io_units_count_256_kib_and_one_for_zeroes) {
    auto h = header(proto::HoldV2Opcode::write);
    h.blocks = 64;  // 256 KiB
    BOOST_TEST(kh::io_units(h, bs) == 1U);
    h.blocks = 65;
    BOOST_TEST(kh::io_units(h, bs) == 2U);
    h.opcode = proto::HoldV2Opcode::discard;
    h.blocks = 8192;
    BOOST_TEST(kh::io_units(h, bs) == 1U);
}

// ── sessions ────────────────────────────────────────────────────────────────

BOOST_AUTO_TEST_CASE(hello_from_the_attached_server_gets_the_geometry) {
    Rig r;
    const auto s = r.open(1);
    const auto f = r.hello(s);
    BOOST_TEST(f.header.opcode == proto::HoldV2Opcode::hello_ok);
    BOOST_TEST(f.header.status == S::ok);
    const auto& ok = std::get<proto::HoldV2HelloOk>(f.payload);
    BOOST_TEST(ok.block_size == bs);
    BOOST_TEST(ok.capacity_blocks == capacity);
    BOOST_TEST(ok.stripe_unit == su);
    BOOST_TEST(ok.stripe_width == 2U);
    // A second HELLO on the same session is refused.
    BOOST_TEST(r.hello(s).header.status == S::bad_request);
}

BOOST_AUTO_TEST_CASE(hello_is_refused_to_anyone_the_layout_does_not_name) {
    Rig r;
    BOOST_TEST(r.hello(r.open(5)).header.status == S::bad_request);  // not the attached server

    auto h = header(proto::HoldV2Opcode::hello);
    h.generation = khold_test::generation - 1;  // a retired generation
    BOOST_TEST(r.hello(r.open(1), proto::HoldV2Role::initiator, h).header.status == S::fenced);

    h = header(proto::HoldV2Opcode::hello);
    h.attachment_id = 0xBAD;
    BOOST_TEST(r.hello(r.open(1), proto::HoldV2Role::initiator, h).header.status == S::fenced);

    BOOST_TEST(r.hello(r.open(9), proto::HoldV2Role::gateway).header.status == S::ok);
    BOOST_TEST(r.hello(r.open(2), proto::HoldV2Role::gateway).header.status == S::bad_request);
    BOOST_TEST(r.hello(r.open(2), proto::HoldV2Role::copier).header.status == S::ok);
    BOOST_TEST(r.hello(r.open(7), proto::HoldV2Role::copier).header.status == S::bad_request);

    h = header(proto::HoldV2Opcode::hello);
    h.volume_id = 0x9999;
    BOOST_TEST(r.hello(r.open(1), proto::HoldV2Role::initiator, h).header.status ==
               S::unknown_volume);
}

BOOST_AUTO_TEST_CASE(hello_at_another_epoch_answers_stale_epoch_with_the_newer_one) {
    Rig r;
    auto h = header(proto::HoldV2Opcode::hello);
    h.epoch = epoch - 2;
    const auto f = r.hello(r.open(1), proto::HoldV2Role::initiator, h);
    BOOST_TEST(f.header.status == S::stale_epoch);
    BOOST_TEST(f.header.epoch == epoch);

    h.epoch = epoch + 1;  // this node is behind: it keeps the sender's epoch
    const auto g = r.hello(r.open(1), proto::HoldV2Role::initiator, h);
    BOOST_TEST(g.header.status == S::stale_epoch);
    BOOST_TEST(g.header.epoch == epoch + 1);
}

BOOST_AUTO_TEST_CASE(requests_need_an_open_session_with_its_attachment) {
    Rig r;
    const auto s = r.open(1);
    r.write(s, 100, 0, 1);
    BOOST_TEST(r.last().header.status == S::bad_request);  // before HELLO
    auto p = header(proto::HoldV2Opcode::ping);
    r.send(s, p);
    BOOST_TEST(r.last().header.status == S::bad_request);

    r.hello(s);
    r.send(s, p);
    BOOST_TEST(r.last().header.status == S::ok);

    auto h = header(proto::HoldV2Opcode::read);
    h.group_id = 100;
    h.blocks = 1;
    h.generation = khold_test::generation + 1;  // not the session's
    r.send(s, h);
    BOOST_TEST(r.last().header.status == S::bad_request);
    h = header(proto::HoldV2Opcode::read);
    h.group_id = 100;
    h.blocks = 1;
    h.volume_id = 0x9999;
    r.send(s, h);
    BOOST_TEST(r.last().header.status == S::bad_request);

    // Initiators never hydrate; copiers hydrate and read, nothing else.
    h = header(proto::HoldV2Opcode::write);
    h.group_id = 100;
    h.blocks = 1;
    h.flags = proto::hold_flags::hydrate;
    r.data.assign(bs, std::byte{0});
    r.crcs.assign(4, std::byte{0});
    r.send(s, h, proto::BlockData{.block_size = bs, .crcs = r.crcs, .data = r.data});
    BOOST_TEST(r.last().header.status == S::bad_request);
    const auto c = r.open(2);
    r.hello(c, proto::HoldV2Role::copier);
    r.write(c, 100, 0, 1);
    BOOST_TEST(r.last().header.status == S::bad_request);
    BOOST_TEST(r.g100->served.empty());
    // A copier reads the source of a mirror migration (task 18).
    h = header(proto::HoldV2Opcode::read);
    h.attachment_id = 0;
    h.generation = 0;
    h.group_id = 100;
    h.blocks = 1;
    r.send(c, h);
    BOOST_TEST(r.g100->served.size() == 1U);
}

BOOST_AUTO_TEST_CASE(malformed_and_response_frames_close_the_connection) {
    Rig r;
    const auto s = r.open(1);
    std::vector<std::byte> junk(16, std::byte{0x42});
    BOOST_TEST(r.gw.on_frame(s, junk).error() == kh::GatewayError::malformed);
    auto h = header(proto::HoldV2Opcode::ping);
    h.flags = proto::hold_flags::response;
    BOOST_TEST(r.gw.on_frame(s, encode(h)).error() == kh::GatewayError::response_frame);
    BOOST_TEST(r.gw.on_frame(s + 100, encode(header(proto::HoldV2Opcode::ping))).error() ==
               kh::GatewayError::no_session);
}

// ── the data path ───────────────────────────────────────────────────────────

BOOST_AUTO_TEST_CASE(a_led_group_gets_the_part_in_process) {
    Rig r;
    const auto s = r.open(1);
    r.hello(s);
    r.write(s, 100, 3, 2, 42);
    BOOST_REQUIRE_EQUAL(r.g100->served.size(), 1U);
    BOOST_TEST(r.g100->served[0].lba == 3U);
    BOOST_REQUIRE(r.g100->last_part.has_value());
    BOOST_TEST(r.g100->last_part->data.size() == std::size_t{2} * bs);
    BOOST_TEST(r.g100->last_part->crcs == kh::block_crcs(r.data, bs));
    const auto f = r.last();
    BOOST_TEST(f.header.status == S::ok);
    BOOST_TEST(f.header.request_id == 42U);
    BOOST_TEST(f.header.term == 3U);

    auto h = header(proto::HoldV2Opcode::read);
    h.group_id = 101;
    h.lba = 16;
    h.blocks = 2;
    r.send(s, h);
    const auto rd = r.last();
    BOOST_TEST(rd.header.status == S::ok);
    const auto& d = std::get<proto::BlockData>(rd.payload);
    BOOST_TEST(d.data.size() == std::size_t{2} * bs);
    BOOST_TEST(ak::crc32c::of(d.data.subspan(0, bs)) ==
               kh::block_crcs(std::vector<std::byte>(bs, std::byte{0x5A}), bs)[0]);

    h.group_id = 555;
    r.send(s, h);
    BOOST_TEST(r.last().header.status == S::unknown_group);
}

BOOST_AUTO_TEST_CASE(group_statuses_pass_through) {
    Rig r;
    const auto s = r.open(1);
    r.hello(s);
    for (const auto st : {S::repairing, S::no_space, S::io_suspended, S::checksum, S::range}) {
        r.g100->status = st;
        r.write(s, 100, 0, 1);
        BOOST_TEST(r.last().header.status == st);
    }
    // stale_epoch carries the group's newer epoch.
    r.g100->status = S::stale_epoch;
    auto h = header(proto::HoldV2Opcode::read);
    h.group_id = 100;
    h.blocks = 1;
    h.epoch = epoch - 1;
    r.send(s, h);
    BOOST_TEST(r.last().header.status == S::stale_epoch);
    BOOST_TEST(r.last().header.epoch == epoch);
}

BOOST_AUTO_TEST_CASE(a_follower_redirects_only_to_a_member_of_the_group) {
    Rig r;
    const auto s = r.open(1);
    r.hello(s);
    r.g100->lead = {false, 5, 2};  // server 2 leads, and is a member
    r.write(s, 100, 0, 1, 77);
    auto f = r.last();
    BOOST_TEST(f.header.opcode == proto::HoldV2Opcode::redirect);
    BOOST_TEST(f.header.status == S::not_leader);
    BOOST_TEST(f.header.request_id == 77U);
    BOOST_TEST(f.header.group_id == 100U);
    auto rd = std::get<proto::HoldV2Redirect>(f.payload);
    BOOST_TEST(rd.leader_server == 2U);
    BOOST_TEST((rd.endpoint == khold_test::endpoint(2)));
    BOOST_TEST(rd.port == khold_test::port);
    BOOST_TEST(rd.leader_term == 5U);

    for (const std::uint64_t stranger : {std::uint64_t{3}, std::uint64_t{8}, std::uint64_t{0}}) {
        // 3 is the witness, 8 is not in the layout, 0 is unknown.
        r.g100->lead = {false, 6, stranger};
        r.write(s, 100, 0, 1);
        rd = std::get<proto::HoldV2Redirect>(r.last().payload);
        BOOST_TEST(rd.leader_server == 0U);
        BOOST_TEST(rd.port == 0U);
    }
    BOOST_TEST(r.g100->served.empty());

    // A part the group itself answers not_leader (it lost leadership while
    // the part waited) becomes a redirect too.
    r.g100->lead = {true, 6, 1};
    r.g100->status = S::not_leader;
    r.write(s, 100, 0, 1);
    BOOST_TEST(r.last().header.opcode == proto::HoldV2Opcode::redirect);
}

BOOST_AUTO_TEST_CASE(attachment_qos_throttles_an_initiator_past_its_limits) {
    Rig r;
    auto l = test_layout();
    l.qos = {50, 0, 50, 0};  // 50 IOPS, a burst of 50, no byte limit
    r.g100 = std::make_shared<FakeGroup>(khold_test::first_group_id, l);
    r.g101 = std::make_shared<FakeGroup>(khold_test::first_group_id + 1, l);
    r.gw.add_group(r.g100);
    r.gw.add_group(r.g101);
    const auto s = r.open(1);
    r.hello(s);
    int ok = 0;
    int throttled = 0;
    for (int i = 0; i < 80; ++i) {
        r.write(s, i % 2 == 0 ? 100 : 101, i % 2 == 0 ? 0 : 16, 1);
        (r.last().header.status == S::ok ? ok : throttled)++;
    }
    // The bucket is the attachment's, across both groups.
    BOOST_TEST(ok >= 50);
    BOOST_TEST(ok < 60);
    BOOST_TEST(throttled > 0);
    // A gateway session is not charged per attachment (the gateway that
    // forwards did that), so it still gets through.
    const auto g = r.open(9);
    r.hello(g, proto::HoldV2Role::gateway);
    auto h = header(proto::HoldV2Opcode::read);
    h.group_id = 100;
    h.blocks = 1;
    r.send(g, h);
    BOOST_TEST(r.last().header.status == S::ok);
}

BOOST_AUTO_TEST_CASE(parts_wait_for_room_and_leave_in_fair_order) {
    Rig r{kh::GatewayOptions{.max_in_flight = 1, .max_queued = 3}};
    r.g100->answer_now = false;
    const auto s = r.open(1);
    r.hello(s);
    const auto before = r.out.size();
    for (std::uint64_t i = 1; i <= 5; ++i) {
        r.write(s, 100, 0, 1, i);
    }
    BOOST_TEST(r.gw.in_flight() == 1U);
    BOOST_TEST(r.gw.queued() == 3U);
    BOOST_TEST(r.g100->served.size() == 1U);
    // The fifth found the queue full.
    BOOST_REQUIRE_EQUAL(r.out.size(), before + 1);
    BOOST_TEST(r.last().header.request_id == 5U);
    BOOST_TEST(r.last().header.status == S::throttled);
    while (!r.g100->waiting.empty()) {
        r.g100->answer_one();
    }
    BOOST_TEST(r.g100->served.size() == 4U);
    BOOST_TEST(r.gw.in_flight() == 0U);
    BOOST_REQUIRE_EQUAL(r.out.size(), before + 5);
    for (std::uint64_t i = 1; i <= 4; ++i) {
        BOOST_TEST(r.out[before + i].header.request_id == i);
        BOOST_TEST(r.out[before + i].header.status == S::ok);
    }
}

BOOST_AUTO_TEST_CASE(answers_for_a_closed_session_are_dropped) {
    Rig r;
    r.g100->answer_now = false;
    const auto s = r.open(1);
    r.hello(s);
    r.write(s, 100, 0, 1);
    const auto before = r.out.size();
    r.gw.close_session(s);
    r.g100->answer_one();
    BOOST_TEST(r.out.size() == before);
    BOOST_TEST(r.gw.in_flight() == 0U);
}

// A group that answers a part twice must not wedge the gateway: the
// second answer once counted the part out of the in-flight total again,
// which wrapped below zero and stopped every later dispatch.
BOOST_AUTO_TEST_CASE(a_second_answer_for_a_part_is_dropped) {
    Rig r{kh::GatewayOptions{.max_in_flight = 1, .max_queued = 4}};
    r.g100->answer_twice = true;
    const auto s = r.open(1);
    r.hello(s);
    const auto before = r.out.size();
    r.write(s, 100, 0, 1, 1);
    BOOST_TEST(r.gw.in_flight() == 0U);
    BOOST_TEST(r.gw.duplicate_answers() == 1U);
    BOOST_REQUIRE_EQUAL(r.out.size(), before + 1);
    // The next parts still go out and come back.
    r.g100->answer_twice = false;
    r.write(s, 100, 1, 1, 2);
    r.write(s, 100, 2, 1, 3);
    BOOST_TEST(r.g100->served.size() == 3U);
    BOOST_REQUIRE_EQUAL(r.out.size(), before + 3);
    BOOST_TEST(r.out[before + 2].header.request_id == 3U);
    BOOST_TEST(r.out[before + 2].header.status == S::ok);
}

BOOST_AUTO_TEST_CASE(tick_turns_every_local_group) {
    Rig r;
    r.gw.tick();
    r.gw.tick();
    BOOST_TEST(r.g100->ticks == 2);
    BOOST_TEST(r.g101->ticks == 2);
    BOOST_TEST(r.gw.unencodable() == 0U);
}
