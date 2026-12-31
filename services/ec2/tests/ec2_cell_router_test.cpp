// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The cell router (`.kiro/specs/fleet-cells/` task 5, Requirements
// 3.1-3.5): capacity summaries on the wire, which cells fit a launch and in
// what order (the account's instances first, then room against recent
// reservations), stale summaries, hand-back on "no room", ClientToken
// binding across retries, cluster placement groups held to one cell, new
// volumes by free bytes, and RunInstances routed through the dispatcher.

#define BOOST_TEST_MODULE ec2_cell_router_test
#include <boost/test/unit_test.hpp>

#include <kythira/ec2/ec2_cell_router.hpp>
#include <kythira/ec2/ec2_cell_routing.hpp>

#include <array>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace ec2 = kythira::ec2;
namespace e = kythira::aws_ec2;

namespace {

constexpr std::int64_t k_now = 1'000'000;
constexpr std::array<unsigned char, 32> k_page_key{9};

/// A summary of `servers` k1 servers in one spine, each with at least
/// `cores` cores and `pages_each` pages free.
auto summary(ec2::cell_id cell, std::uint32_t servers, std::uint32_t cores,
             std::uint64_t pages_each = 64, std::int64_t as_of = k_now, std::uint32_t reserved = 0)
    -> ec2::cell_summary {
    ec2::cell_capacity c;
    c._family = "k1";
    for (std::size_t b = 0; b < ec2::k_core_bands.size(); ++b) {
        c._servers_by_band.at(b) = ec2::k_core_bands.at(b) <= cores ? servers : 0;
    }
    c._free_pages = pages_each * servers;
    c._servers_with_room = servers;
    c._reserved_rate = reserved;
    return {._cell = cell, ._as_of_ms = as_of, ._capacity = {c}, ._free_volume_bytes = 0};
}

auto request(std::uint32_t cores = 2, std::uint32_t count = 1) -> ec2::cell_launch_request {
    ec2::cell_launch_request r;
    r._account = "111122223333";
    r._family = "k1";
    r._cores = cores;
    r._pages = 4;
    r._min_count = count;
    return r;
}

auto placed(ec2::cell_id c) -> e::result<std::string> {
    return std::string("<cell>") + std::to_string(c) + "</cell>";
}

auto no_room() -> e::result<std::string> {
    return e::make_error("InsufficientInstanceCapacity", "no room");
}

}  // namespace

BOOST_AUTO_TEST_CASE(summaries_round_trip_and_refuse_garbage) {
    auto s = summary(3, 10, 8, 32, 77, 5);
    s._free_volume_bytes = 1ULL << 40U;
    s._capacity.push_back(s._capacity.front());
    s._capacity.back()._family = "k2";
    s._capacity.back()._failure_domain = 4;
    const auto bytes = ec2::encode_cell_summary(s);
    BOOST_TEST((ec2::decode_cell_summary(bytes) == s));
    auto trailing = bytes;
    trailing.push_back(std::byte{0});
    BOOST_CHECK_THROW((void)ec2::decode_cell_summary(trailing), ec2::ec2_codec_error);
    auto truncated = bytes;
    truncated.pop_back();
    BOOST_CHECK_THROW((void)ec2::decode_cell_summary(truncated), ec2::ec2_codec_error);
    BOOST_CHECK_THROW((void)ec2::decode_cell_summary(std::vector<std::byte>{std::byte{2}}),
                      ec2::ec2_codec_error);
    auto bad = s;
    bad._capacity.front()._family = "";
    BOOST_CHECK_THROW((void)ec2::decode_cell_summary(ec2::encode_cell_summary(bad)),
                      ec2::ec2_codec_error);
    ec2::codec::writer w;
    w.u8(ec2::k_cell_summary_version).u32(1).i64(0).u64(0).u32(0xFFFFFFFFU);
    BOOST_CHECK_THROW((void)ec2::decode_cell_summary(w.take()), ec2::ec2_codec_error);
}

BOOST_AUTO_TEST_CASE(families_are_the_type_prefix) {
    BOOST_TEST(ec2::instance_family("k1.small") == "k1");
    BOOST_TEST(ec2::instance_family("m5.24xlarge") == "m5");
    BOOST_TEST(ec2::instance_family("odd") == "odd");
}

// Requirement 3.2: a cell fits when its servers with enough cores, capped by
// its pages, can hold the minimum count.
BOOST_AUTO_TEST_CASE(cells_fit_by_cores_pages_and_count) {
    ec2::cell_router r({}, {});
    r.publish(summary(1, 10, 2));     // 2-core servers
    r.publish(summary(2, 10, 8));     // 8-core servers
    r.publish(summary(3, 2, 64));     // two big servers
    r.publish(summary(4, 10, 8, 4));  // 4 pages each: fits one 4-page instance per server
    BOOST_TEST((r.candidates(request(4), k_now) == std::vector<ec2::cell_id>{2, 4, 3}));
    BOOST_TEST((r.candidates(request(16), k_now) == std::vector<ec2::cell_id>{3}));
    // Three instances: cell 3 has only two servers.
    BOOST_TEST((r.candidates(request(16, 3), k_now).empty()));
    auto other = request(2);
    other._family = "k9";
    BOOST_TEST(r.candidates(other, k_now).empty());
    // Pages cap the room: 8 instances of 8 pages need 64 pages.
    auto pages = request(2, 8);
    pages._pages = 8;
    const auto c = r.candidates(pages, k_now);
    BOOST_TEST((std::find(c.begin(), c.end(), 4U) == c.end()));
}

// Requirement 3.1: a cell that stopped publishing drops out; an older
// summary never replaces a newer one.
BOOST_AUTO_TEST_CASE(stale_summaries_drop_their_cell) {
    ec2::cell_router r({._stale_after_ms = 30'000, ._recent_window_ms = 10'000}, {});
    r.publish(summary(1, 10, 8, 64, k_now - 31'000));
    r.publish(summary(2, 10, 8, 64, k_now - 29'000));
    BOOST_TEST((r.candidates(request(), k_now) == std::vector<ec2::cell_id>{2}));
    r.publish(summary(2, 0, 8, 64, k_now - 40'000));  // late and older: ignored
    BOOST_TEST((r.candidates(request(), k_now) == std::vector<ec2::cell_id>{2}));
    BOOST_TEST(r.summaries().size() == 2U);
}

// Requirement 3.5: the account's fewest instances first, then room against
// reservations (the cell's rate and this router's recent picks).
BOOST_AUTO_TEST_CASE(order_is_account_spread_then_score) {
    std::map<ec2::cell_id, std::uint32_t> mine{{1, 5}, {2, 0}, {3, 0}};
    ec2::cell_router_hooks hooks;
    hooks._account_instances = [&](std::string_view, ec2::cell_id c) { return mine[c]; };
    ec2::cell_router r({}, hooks);
    r.publish(summary(1, 100, 8));
    r.publish(summary(2, 20, 8));
    r.publish(summary(3, 40, 8));
    BOOST_TEST((r.candidates(request(), k_now) == std::vector<ec2::cell_id>{3, 2, 1}));
    // Cell 3 reserving fast: 40/(1+3) = 10 < 20/1.
    r.publish(summary(3, 40, 8, 64, k_now, 3));
    BOOST_TEST((r.candidates(request(), k_now) == std::vector<ec2::cell_id>{2, 3, 1}));
    // This router's own picks count too: two launches into cell 2 make it
    // 20/3 < 10 for a while.
    for (int i = 0; i < 2; ++i) {
        (void)r.launch(request(), k_now, [](ec2::cell_id c) { return placed(c); });
    }
    BOOST_TEST((r.candidates(request(), k_now) == std::vector<ec2::cell_id>{3, 2, 1}));
    BOOST_TEST((r.candidates(request(), k_now + 11'000) == std::vector<ec2::cell_id>{2, 3, 1}));
}

// Requirements 3.2 and 3.4: "no room" hands the launch to the next cell, the
// ClientToken follows it, and a retry goes straight back.
BOOST_AUTO_TEST_CASE(no_room_hands_back_and_tokens_follow) {
    ec2::cell_bindings b;
    ec2::cell_router r({}, b.hooks());
    r.publish(summary(1, 100, 8));
    r.publish(summary(2, 50, 8));
    auto req = request();
    req._client_token = "tok-1";
    std::vector<ec2::cell_id> asked;
    const auto answer = r.launch(req, k_now, [&](ec2::cell_id c) {
        asked.push_back(c);
        return c == 1 ? no_room() : placed(c);
    });
    BOOST_TEST(answer.has_value());
    BOOST_TEST((asked == std::vector<ec2::cell_id>{1, 2}));
    // The retry goes to cell 2, though cell 1 ranks first.
    asked.clear();
    (void)r.launch(req, k_now, [&](ec2::cell_id c) {
        asked.push_back(c);
        return placed(c);
    });
    BOOST_TEST((asked == std::vector<ec2::cell_id>{2}));
    // Every cell full: EC2's capacity error.
    auto full = request();
    const auto none = r.launch(full, k_now, [](ec2::cell_id) { return no_room(); });
    BOOST_TEST(none.err().code == "InsufficientInstanceCapacity");
    ec2::cell_router empty({}, {});
    BOOST_TEST(empty.launch(full, k_now, [](ec2::cell_id c) { return placed(c); }).err().code ==
               "InsufficientInstanceCapacity");
}

// A cell that did not answer may have placed: the walk stops there and the
// token stays bound to it.
BOOST_AUTO_TEST_CASE(an_unanswered_cell_keeps_the_token) {
    ec2::cell_bindings b;
    ec2::cell_router r({}, b.hooks());
    r.publish(summary(1, 100, 8));
    r.publish(summary(2, 50, 8));
    auto req = request();
    req._client_token = "tok-2";
    std::vector<ec2::cell_id> asked;
    const auto answer = r.launch(req, k_now, [&](ec2::cell_id c) -> e::result<std::string> {
        asked.push_back(c);
        return e::make_error(e::codes::unavailable, "down");
    });
    BOOST_TEST(answer.err().code == "Unavailable");
    BOOST_TEST((asked == std::vector<ec2::cell_id>{1}));
    asked.clear();
    (void)r.launch(req, k_now, [&](ec2::cell_id c) {
        asked.push_back(c);
        return placed(c);
    });
    BOOST_TEST((asked == std::vector<ec2::cell_id>{1}));
}

// Requirement 3.3: a cluster group stays in the cell its first launch
// placed it in; spread groups may span cells.
BOOST_AUTO_TEST_CASE(cluster_groups_stay_in_one_cell) {
    ec2::cell_bindings b;
    b.add_group("111122223333", "tight", ec2::placement_strategy::cluster);
    b.add_group("111122223333", "wide", ec2::placement_strategy::spread);
    ec2::cell_router r({}, b.hooks());
    r.publish(summary(1, 100, 8));
    r.publish(summary(2, 50, 8));
    auto req = request();
    req._placement_group = "tight";
    std::vector<ec2::cell_id> asked;
    (void)r.launch(req, k_now, [&](ec2::cell_id c) {
        asked.push_back(c);
        return c == 1 ? no_room() : placed(c);
    });
    BOOST_TEST((asked == std::vector<ec2::cell_id>{1, 2}));
    // Bound to cell 2 now: only cell 2, and no room there is no room.
    asked.clear();
    const auto full = r.launch(req, k_now, [&](ec2::cell_id c) {
        asked.push_back(c);
        return no_room();
    });
    BOOST_TEST((asked == std::vector<ec2::cell_id>{2}));
    BOOST_TEST(full.err().code == "InsufficientInstanceCapacity");
    // A spread group is ordered like any launch, and never bound.
    req._placement_group = "wide";
    asked.clear();
    (void)r.launch(req, k_now, [&](ec2::cell_id c) {
        asked.push_back(c);
        return placed(c);
    });
    BOOST_TEST((asked.front() == 1U));
}

BOOST_AUTO_TEST_CASE(volumes_go_by_free_bytes) {
    ec2::cell_router r({}, {});
    auto a = summary(1, 1, 1);
    a._free_volume_bytes = 100ULL << 30U;
    auto c = summary(2, 1, 1);
    c._free_volume_bytes = 500ULL << 30U;
    r.publish(a);
    r.publish(c);
    ec2::cell_launch_request v;
    v._account = "1";
    v._volume = true;
    v._volume_bytes = 200ULL << 30U;
    BOOST_TEST((r.candidates(v, k_now) == std::vector<ec2::cell_id>{2}));
    const auto none = r.launch(v, k_now, [](ec2::cell_id) -> e::result<std::string> {
        return e::make_error("InsufficientVolumeCapacity", "full");
    });
    BOOST_TEST(none.err().code == "InsufficientVolumeCapacity");
}

BOOST_AUTO_TEST_CASE(requests_are_read_from_the_call) {
    const ec2::instance_shape_lookup shape =
        [](std::string_view t) -> std::optional<std::pair<std::uint32_t, std::uint64_t>> {
        if (t == "k1.large") {
            return std::pair{4U, std::uint64_t{8}};
        }
        return std::nullopt;
    };
    ec2::routed_call call;
    call._operation = "RunInstances";
    call._principal.account = "111122223333";
    call._params = e::params({{"InstanceType", "k1.large"},
                              {"MinCount", "3"},
                              {"MaxCount", "5"},
                              {"ClientToken", "abc"},
                              {"Placement.GroupName", "g"}});
    const auto req = ec2::launch_request_from(call, shape);
    BOOST_REQUIRE(req.has_value());
    BOOST_TEST(req->_family == "k1");
    BOOST_TEST(req->_cores == 4U);
    BOOST_TEST(req->_pages == 8U);
    BOOST_TEST(req->_min_count == 3U);
    BOOST_TEST(req->_client_token == "abc");
    BOOST_TEST(req->_placement_group == "g");
    // Unknown types and bad counts are left for a cell to refuse.
    call._params = e::params({{"InstanceType", "zz.huge"}, {"MinCount", "1"}});
    BOOST_TEST(!ec2::launch_request_from(call, shape).has_value());
    call._params = e::params({{"InstanceType", "k1.large"}, {"MinCount", "x"}});
    BOOST_TEST(!ec2::launch_request_from(call, shape).has_value());
    call._operation = "CreateVolume";
    call._params = e::params({{"Size", "100"}});
    const auto vol = ec2::launch_request_from(call, shape);
    BOOST_REQUIRE(vol.has_value());
    BOOST_TEST(vol->_volume);
    BOOST_TEST(vol->_volume_bytes == (100ULL << 30U));
}

// RunInstances through the dispatcher: the router picks, the first cell has
// no room, the second places; an unreadable call falls back to `_place`.
BOOST_AUTO_TEST_CASE(dispatcher_launches_through_the_router) {
    ec2::cell_bindings b;
    ec2::cell_router router({}, b.hooks());
    router.publish(summary(1, 100, 8));
    router.publish(summary(2, 50, 8));
    std::vector<ec2::cell_id> asked;
    ec2::cell_dispatch_hooks hooks;
    hooks._cells = [] { return std::vector<ec2::cell_id>{0, 1, 2}; };
    hooks._call_cell = [&](ec2::cell_id c, const ec2::routed_call&) -> e::result<std::string> {
        asked.push_back(c);
        return c == 1 ? no_room() : placed(c);
    };
    hooks._place = [](const ec2::routed_call&) -> e::result<ec2::cell_id> { return 0U; };
    hooks._launch = ec2::cell_launch_hook(
        router,
        [](std::string_view t) -> std::optional<std::pair<std::uint32_t, std::uint64_t>> {
            if (t == "k1.small") {
                return std::pair{1U, std::uint64_t{1}};
            }
            return std::nullopt;
        },
        [] { return k_now; });
    ec2::cell_dispatcher d(std::move(hooks), k_page_key);
    ec2::routed_call call;
    call._operation = "RunInstances";
    call._principal.account = "111122223333";
    call._params = e::params({{"InstanceType", "k1.small"}, {"MinCount", "1"}, {"MaxCount", "1"}});
    const auto r = d.route(call);
    BOOST_REQUIRE(r.has_value());
    BOOST_TEST(r->value() == "<cell>2</cell>");
    BOOST_TEST((asked == std::vector<ec2::cell_id>{1, 2}));
    asked.clear();
    call._params = e::params({{"InstanceType", "nope"}, {"MinCount", "1"}, {"MaxCount", "1"}});
    BOOST_TEST(d.route(call)->value() == "<cell>0</cell>");
    BOOST_TEST((asked == std::vector<ec2::cell_id>{0}));
}
