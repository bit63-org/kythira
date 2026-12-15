// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Scrub and lost blocks (.kiro/specs/khold-block-service/ task 12,
// Requirement 8.4): the per-drive ScrubScheduler's order and pacing, a
// group's scrub reads, and blocks recorded lost when no copy reads clean.

#define BOOST_TEST_MODULE khold_scrub_test
#include <boost/test/unit_test.hpp>

#include <kythira/khold/block_store.hpp>
#include <kythira/khold/file_layer.hpp>
#include <kythira/khold/group_command.hpp>
#include <kythira/khold/scrub.hpp>
#include <kythira/khold/stripe_group.hpp>

#include "khold_test_layout.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <random>
#include <span>
#include <vector>

namespace kh = kythira::khold;
using namespace std::chrono_literals;
using clk = kh::ScrubScheduler::clock;

namespace {

constexpr std::uint32_t bs = 4096;
constexpr std::uint64_t column = 256;
constexpr const char* dir = "/d0/g";

auto write_cmd(std::uint64_t lba, std::size_t n, std::uint64_t s) -> kh::GroupCommand {
    std::mt19937_64 rng{s};
    kh::GroupCommand cmd;
    cmd.kind = kh::CommandKind::write;
    cmd.lba = lba;
    cmd.blocks = static_cast<std::uint32_t>(n);
    cmd.epoch = 1;
    cmd.attachment_id = khold_test::attachment_id;
    cmd.generation = khold_test::generation;
    cmd.payload.resize(n * bs);
    for (auto& b : cmd.payload) {
        b = static_cast<std::byte>(rng());
    }
    for (std::size_t i = 0; i < n; ++i) {
        cmd.crcs.push_back(ak::crc32c::of(std::span{cmd.payload}.subspan(i * bs, bs)));
    }
    return cmd;
}

struct Replica {
    kh::MemFileLayer files;
    std::shared_ptr<kh::StripeGroup> group;
    std::uint64_t index{0};

    Replica() {
        BOOST_REQUIRE(files.make_dir("/d0").has_value());
        auto s = kh::BlockStore::create(files, dir, {khold_test::first_group_id, 1, column, bs});
        BOOST_REQUIRE(s.has_value());
        group = std::make_shared<kh::StripeGroup>(khold_test::first_group_id, std::move(*s));
    }

    auto commit(const kh::GroupCommand& c) -> void {
        const auto bytes = kh::encode_command(c);
        ++index;
        (void)group->on_append(index, bytes);
        group->sync();
        group->apply(bytes, index);
    }

    // Bit rot: the block's bytes change under its stored CRC.
    auto rot(std::uint64_t lba) -> void {
        auto f = files.open(std::string{dir} + "/data", false);
        BOOST_REQUIRE(f.has_value());
        std::array<std::byte, 8> junk{};
        junk.fill(std::byte{0x5A});
        BOOST_REQUIRE((*f)->pwrite((lba * bs) + 100, junk).has_value());
    }

    auto bad(std::uint64_t lba, std::size_t n) -> std::vector<std::uint64_t> {
        std::vector<std::byte> out(n * bs);
        std::vector<std::uint32_t> crcs(n);
        auto b = group->read(lba, out, crcs);
        BOOST_REQUIRE(b.has_value());
        return *b;
    }
};

}  // namespace

BOOST_AUTO_TEST_CASE(one_replica_at_a_time_oldest_first_and_paced, *boost::unit_test::timeout(30)) {
    kh::ScrubOptions o;
    o.period = 100s;
    o.fill = 1.0;
    o.min_rate = 1;
    o.chunk_bytes = 64 * 1024;
    kh::ScrubScheduler s{o};
    const auto t0 = clk::time_point{} + 1h;
    s.add(7, column, bs, t0);
    s.add(3, column, bs, t0 + 1s);  // added later: scrubbed second
    // Two 1 MiB columns over 100 s.
    BOOST_CHECK_EQUAL(s.rate(), 2 * column * bs / 100);
    const auto wait = std::chrono::duration_cast<clk::duration>(
        std::chrono::duration<double>(65536.0 / static_cast<double>(s.rate())));

    auto now = t0 + 2s;
    std::uint64_t covered = 0;
    for (int i = 0; i < 16; ++i) {
        auto t = s.next(now);
        BOOST_REQUIRE(t.has_value());
        BOOST_CHECK_EQUAL(t->group_id, 7U);
        BOOST_CHECK_EQUAL(t->range.lba, covered);
        BOOST_CHECK_EQUAL(t->range.blocks, 16U);
        BOOST_CHECK(!s.next(now).has_value());  // paced
        BOOST_CHECK(!s.next(now + wait - 1ms).has_value());
        s.done(*t, i == 3 ? 1 : 0, now);
        covered += t->range.blocks;
        now += wait;
    }
    BOOST_CHECK_EQUAL(s.passes(7), 1U);
    BOOST_CHECK_EQUAL(s.found(7), 1U);
    BOOST_CHECK(s.last_pass(7).has_value());
    // Group 3 is now the oldest; its pass runs to its end first.
    auto t = s.next(now);
    BOOST_REQUIRE(t.has_value());
    BOOST_CHECK_EQUAL(t->group_id, 3U);
    BOOST_CHECK_EQUAL(t->range.lba, 0U);
    s.done(*t, 0, now);
    s.remove(3);
    BOOST_CHECK(!s.active().has_value());
    now += wait;
    t = s.next(now);
    BOOST_REQUIRE(t.has_value());
    BOOST_CHECK_EQUAL(t->group_id, 7U);
}

BOOST_AUTO_TEST_CASE(the_rate_fits_every_column_in_the_period, *boost::unit_test::timeout(30)) {
    kh::ScrubScheduler s;  // 14 days, planned at 70 %
    const auto t0 = clk::time_point{};
    BOOST_CHECK_EQUAL(s.rate(), kh::ScrubOptions{}.min_rate);  // nothing yet: the floor
    const std::uint64_t tib_blocks = (std::uint64_t{1} << 40U) / bs;
    for (std::uint64_t g = 1; g <= 10; ++g) {
        s.add(g, tib_blocks, bs, t0);
    }
    const double want = 10.0 * static_cast<double>(std::uint64_t{1} << 40U) / (14.0 * 86400 * 0.7);
    BOOST_CHECK_CLOSE(static_cast<double>(s.rate()), want, 0.01);
    // Many more and the ceiling holds.
    for (std::uint64_t g = 11; g <= 200; ++g) {
        s.add(g, tib_blocks, bs, t0);
    }
    BOOST_CHECK_EQUAL(s.rate(), kh::ScrubOptions{}.max_rate);
}

BOOST_AUTO_TEST_CASE(scrub_finds_rot_once_and_skips_what_is_known, *boost::unit_test::timeout(30)) {
    Replica r;
    r.commit(write_cmd(0, 4, 1));
    r.commit(write_cmd(100, 2, 2));
    BOOST_CHECK(r.group->scrub({0, column}).value().empty());
    r.rot(1);
    r.rot(101);
    const auto found = r.group->scrub({0, column});
    BOOST_REQUIRE(found.has_value());
    BOOST_CHECK((*found == std::vector<std::uint64_t>{1, 101}));
    // A range that misses them finds nothing; once suspect, not again.
    BOOST_CHECK(r.group->scrub({2, 90}).value().empty());
    const std::array<kh::BlockRange, 2> ranges{{{1, 1}, {101, 1}}};
    BOOST_REQUIRE(r.group->mark_suspect(ranges));
    BOOST_CHECK(r.group->scrub({0, column}).value().empty());
    // A peer asked for them says its copy is bad, not merely unvouched.
    BOOST_CHECK(r.group->copy_out_checked({1, 1}).command == std::nullopt);
}

BOOST_AUTO_TEST_CASE(lost_blocks_read_bad_until_written, *boost::unit_test::timeout(30)) {
    // The command: lost only on a settling zero.
    auto lost = kh::StripeGroup::lost_command({5, 2});
    BOOST_CHECK(kh::decode_command(kh::encode_command(lost), bs).has_value());
    auto no_settle = lost;
    no_settle.flags = kh::command_flags::lost;
    BOOST_CHECK(kh::decode_command(kh::encode_command(no_settle), bs).error() ==
                kh::CommandError::bad_flags);

    Replica r;
    r.commit(write_cmd(4, 4, 3));
    BOOST_CHECK_EQUAL(r.group->written_blocks(), 4U);
    r.rot(5);
    const std::array<std::uint64_t, 1> five{5};
    BOOST_REQUIRE(r.group->mark_unreadable(five));
    BOOST_CHECK(r.group->copy_out_checked({5, 1}).corrupt);
    // Recorded lost: the range settles, the block reads bad, it is lost,
    // and neither scrub nor a peer copy offers it again.
    r.commit(kh::StripeGroup::lost_command({5, 2}));
    BOOST_CHECK(r.group->suspect().empty());
    BOOST_CHECK((r.bad(4, 4) == std::vector<std::uint64_t>{5, 6}));
    const std::array<std::uint64_t, 3> ask{4, 5, 6};
    BOOST_CHECK((r.group->lost(ask) == std::vector<std::uint64_t>{5, 6}));
    BOOST_CHECK_EQUAL(r.group->written_blocks(), 2U);
    BOOST_CHECK(r.group->scrub({0, column}).value().empty());
    BOOST_CHECK(r.group->copy_out_checked({5, 1}).corrupt);
    // A write ends it.
    r.commit(write_cmd(5, 1, 4));
    BOOST_CHECK((r.bad(4, 4) == std::vector<std::uint64_t>{6}));
    BOOST_CHECK((r.group->lost(ask) == std::vector<std::uint64_t>{6}));
    BOOST_CHECK_EQUAL(r.group->written_blocks(), 3U);
    // So does a zero.
    kh::GroupCommand z;
    z.kind = kh::CommandKind::zero;
    z.lba = 6;
    z.blocks = 1;
    z.epoch = 1;
    z.attachment_id = khold_test::attachment_id;
    z.generation = khold_test::generation;
    r.commit(z);
    BOOST_CHECK(r.bad(4, 4).empty());
    BOOST_CHECK(r.group->lost(ask).empty());
}

BOOST_AUTO_TEST_CASE(a_rebuild_plan_carries_lost_blocks, *boost::unit_test::timeout(30)) {
    Replica leader;
    leader.commit(write_cmd(10, 3, 5));
    leader.commit(kh::StripeGroup::lost_command({11, 1}));
    // A member reports the whole column suspect (a rebuild): the plan
    // sends block 10 and 12 as content, 11 as lost, nothing to a peer.
    const std::array<kh::BlockRange, 1> all{{{0, column}}};
    leader.group->add_member_suspect(all);
    auto plan = leader.group->begin_reconcile();
    BOOST_REQUIRE(plan.has_value());
    BOOST_CHECK(plan->needs_peer.empty());
    bool saw_lost = false;
    for (const auto& c : plan->commands) {
        if ((c.flags & kh::command_flags::lost) != 0) {
            saw_lost = true;
            BOOST_CHECK_EQUAL(c.lba, 11U);
            BOOST_CHECK_EQUAL(c.blocks, 1U);
        }
    }
    BOOST_CHECK(saw_lost);
    // Applied on a member, the block is lost there too.
    Replica member;
    for (const auto& c : plan->commands) {
        member.commit(c);
    }
    const std::array<std::uint64_t, 3> ask{10, 11, 12};
    BOOST_CHECK((member.group->lost(ask) == std::vector<std::uint64_t>{11}));
    BOOST_CHECK((member.bad(10, 3) == std::vector<std::uint64_t>{11}));
}
