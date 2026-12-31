// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// ForwardGroup (.kiro/specs/khold-block-service/ task 14) against a
// scripted forward: what a gateway-only node answers when it runs out of
// tries. A write whose part went out and lost its answer may have been
// logged by a leader, so it must not come back as `not_leader` (which
// initiators take as "never applied"); found by khold_sim's random runs
// with layout moves (task 15).
#define BOOST_TEST_MODULE khold_forward_group_test
#include <boost/test/unit_test.hpp>

#include "khold_test_layout.hpp"

#include <kythira/khold/forward_group.hpp>

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace {

namespace kh = kythira::khold;
namespace proto = ak::proto;
using namespace std::chrono_literals;

constexpr std::uint32_t bs = 4096;

// Answers each try with the next scripted result; posts run at once.
struct Rig {
    std::vector<std::function<kh::ForwardResult()>> script;
    std::size_t tries{0};
    bool answer_twice{false};  // a broken link: every try answered twice
    std::size_t results{0};
    std::optional<kh::PartResult> result;
    std::shared_ptr<kh::ForwardGroup> group;

    Rig() {
        kh::ForwardOptions o;
        o.attempts = 3;
        o.retry = 0ms;
        group = std::make_shared<kh::ForwardGroup>(
            khold_test::first_group_id, khold_test::layout(1, 1024, bs, 16, 1),
            [this](const proto::LayoutMember&, const proto::VolumeLayout&, const kh::Part&,
                   kh::ForwardDone done) {
                const auto i = tries++;
                auto next = [&] {
                    return i < script.size()
                               ? script[i]()
                               : kh::ForwardResult{std::unexpected(std::string("down"))};
                };
                done(next());
                if (answer_twice) {
                    done(next());
                }
            },
            [](std::function<void()> fn) { fn(); }, std::make_shared<kh::RouteCache>(),
            std::make_shared<kh::ForwardStats>(), o);
    }

    auto run(proto::HoldV2Opcode op) -> proto::HoldV2Status {
        kh::Part p;
        p.header.opcode = op;
        p.header.blocks = 1;
        if (op == proto::HoldV2Opcode::write) {
            p.data.assign(bs, std::byte{1});
            p.crcs = {0};
        }
        group->serve(std::move(p), [this](kh::PartResult r) {
            ++results;
            result = std::move(r);
        });
        for (int i = 0; i < 20 && !result; ++i) {
            group->tick();
        }
        BOOST_REQUIRE(result.has_value());
        return result->status;
    }
};

auto lost() -> kh::ForwardResult {
    return std::unexpected(std::string("session failed"));
}
auto no_leader() -> kh::ForwardResult {
    kh::ForwardAnswer a;
    a.header.status = proto::HoldV2Status::not_leader;
    return a;
}

}  // namespace

BOOST_AUTO_TEST_CASE(a_write_that_lost_an_answer_gives_up_suspended) {
    Rig r;
    r.script = {lost, no_leader, no_leader};
    BOOST_CHECK(r.run(proto::HoldV2Opcode::write) == proto::HoldV2Status::io_suspended);
}

BOOST_AUTO_TEST_CASE(a_write_refused_by_every_member_gives_up_not_leader) {
    Rig r;
    r.script = {no_leader, no_leader, no_leader};
    BOOST_CHECK(r.run(proto::HoldV2Opcode::write) == proto::HoldV2Status::not_leader);
}

BOOST_AUTO_TEST_CASE(a_read_that_lost_an_answer_gives_up_not_leader) {
    Rig r;
    r.script = {lost, lost, lost};
    BOOST_CHECK(r.run(proto::HoldV2Opcode::read) == proto::HoldV2Status::not_leader);
}

// A link that runs `done` twice for one try (against the Forward
// contract) once had the second answer handled too: a refused try
// retried while the stray answer completed the part, so the part was
// answered twice and the gateway's in-flight count wrapped.
BOOST_AUTO_TEST_CASE(a_second_answer_for_one_try_is_ignored) {
    Rig r;
    r.answer_twice = true;
    r.script = {lost, [] {
                    kh::ForwardAnswer a;
                    a.header.status = proto::HoldV2Status::ok;
                    return kh::ForwardResult{a};
                }};
    BOOST_CHECK(r.run(proto::HoldV2Opcode::write) == proto::HoldV2Status::ok);
    for (int i = 0; i < 5; ++i) {
        r.group->tick();
    }
    BOOST_TEST(r.results == 1U);
}
