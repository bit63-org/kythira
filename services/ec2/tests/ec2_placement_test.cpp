// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Placement and the per-account footprint (`.kiro/specs/ec2-compatible-api/`
// task 7; Requirements 7.2, 7.9 and 7a): an account's instances fill
// distinct cells, then spines, then racks, then hosts, whether one call or
// many launched them; a full fleet still places what capacity allows;
// missing levels default; MinCount / MaxCount; the spread setting; and a
// footprint lost and rebuilt gives the same choices.

#define BOOST_TEST_MODULE ec2_placement_test
#include <boost/test/unit_test.hpp>

#include <kythira/ec2/ec2_placement.hpp>

#include <cstdint>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace ec2 = kythira::ec2;

namespace {

/// 2 cells x 2 spines x 2 racks x 2 hosts; server ids encode the path.
auto fleet(std::uint32_t cores = 64) -> std::vector<ec2::placement_candidate> {
    std::vector<ec2::placement_candidate> out;
    for (std::uint32_t cell = 1; cell <= 2; ++cell) {
        for (std::uint32_t spine = 1; spine <= 2; ++spine) {
            for (std::uint32_t rack = 1; rack <= 2; ++rack) {
                for (std::uint32_t host = 1; host <= 2; ++host) {
                    const std::uint32_t sp = (cell * 10) + spine;
                    const std::uint32_t rk = (sp * 10) + rack;
                    out.push_back({._server = (rk * 10ULL) + host,
                                   ._domain = {._cell = cell, ._spine = sp, ._rack = rk},
                                   ._free_cores = cores,
                                   ._free_pages_1g = 16,
                                   ._free_nics = 8});
                }
            }
        }
    }
    return out;
}

auto path_of(std::uint64_t server) -> ec2::domain_path {
    const auto rack = server / 10;
    const auto spine = rack / 10;
    const auto cell = spine / 10;
    return {._cell = cell, ._spine = spine, ._rack = rack, ._host = server};
}

auto request(std::uint32_t min, std::uint32_t max) -> ec2::placement_request {
    return {._account = "111122223333", ._min_count = min, ._max_count = max, ._vcpus = 2};
}

/// Checks that the first n placements are distinct at each level as far
/// as the fleet allows: 2 cells, 4 spines, 8 racks, 16 hosts.
auto check_spread(const std::vector<std::uint64_t>& servers) -> void {
    BOOST_REQUIRE(servers.size() == 16U);
    const auto distinct = [&](std::size_t n, auto level) {
        std::set<std::uint64_t> seen;
        for (std::size_t i = 0; i < n; ++i) {
            seen.insert(level(path_of(servers[i])));
        }
        return seen.size();
    };
    BOOST_TEST(distinct(2, [](const ec2::domain_path& p) { return p._cell; }) == 2U);
    BOOST_TEST(distinct(4, [](const ec2::domain_path& p) { return p._spine; }) == 4U);
    BOOST_TEST(distinct(8, [](const ec2::domain_path& p) { return p._rack; }) == 8U);
    BOOST_TEST(distinct(16, [](const ec2::domain_path& p) { return p._host; }) == 16U);
}

}  // namespace

BOOST_AUTO_TEST_CASE(missing_levels_default_to_the_level_below) {
    bool defaulted = false;
    const auto full = ec2::normalize({._cell = 3, ._spine = 4, ._rack = 5}, 9, &defaulted);
    BOOST_TEST(!defaulted);
    BOOST_TEST((full == ec2::domain_path{3, 4, 5, 9}));
    // No rack: a rack and a spine of its own.
    const auto bare = ec2::normalize({._cell = 0}, 9, &defaulted);
    BOOST_TEST(defaulted);
    BOOST_TEST(bare._cell == 0U);  // cell 0 is a real cell
    BOOST_TEST(bare._rack == (ec2::k_own_host_key | 9U));
    BOOST_TEST(bare._spine == (ec2::k_own_host_key | 9U));
    // A rack with no spine: a spine of its own, shared by the rack's hosts.
    const auto a = ec2::normalize({._rack = 5}, 1, &defaulted);
    const auto b = ec2::normalize({._rack = 5}, 2);
    BOOST_TEST(defaulted);
    BOOST_TEST(a._spine == b._spine);
    BOOST_TEST(a._spine != ec2::normalize({._rack = 6}, 3)._spine);
    BOOST_TEST(a._spine != 5U);
}

BOOST_AUTO_TEST_CASE(one_call_spreads_cells_then_spines_racks_and_hosts) {
    const auto c = ec2::choose(request(16, 16), fleet(), {}, ec2::spread_level::cell);
    BOOST_TEST(!c._insufficient);
    check_spread(c._servers);
    BOOST_TEST(c._defaulted_servers == 0U);
}

BOOST_AUTO_TEST_CASE(separate_calls_spread_as_one_does) {
    ec2::footprint_state_machine f;
    std::uint64_t index = 0;
    std::vector<std::uint64_t> placed;
    auto candidates = fleet();
    for (int call = 0; call < 16; ++call) {
        const auto c =
            ec2::choose(request(1, 1), candidates, f.of("111122223333"), ec2::spread_level::cell);
        BOOST_REQUIRE(c._servers.size() == 1U);
        placed.push_back(c._servers[0]);
        for (auto& cand : candidates) {
            if (cand._server == c._servers[0]) {
                cand._free_cores -= 2;
            }
        }
        (void)f.apply(ec2::encode_command(ec2::add_placement_command{"r" + std::to_string(call),
                                                                     "111122223333", c._paths[0]}),
                      ++index);
    }
    check_spread(placed);
    // Another account's instances do not count against this one.
    const auto other = ec2::choose({._account = "444455556666", ._vcpus = 2}, candidates,
                                   f.of("444455556666"), ec2::spread_level::cell);
    BOOST_TEST(other._servers.size() == 1U);
}

BOOST_AUTO_TEST_CASE(capacity_wins_over_spread) {
    // Only rack 111 has room: every instance goes there.
    auto candidates = fleet();
    for (auto& c : candidates) {
        if (c._domain._rack != 111U) {
            c._free_cores = 0;
        } else {
            c._free_nics = 64;
        }
    }
    const auto c = ec2::choose(request(10, 10), candidates, {}, ec2::spread_level::cell);
    BOOST_TEST(!c._insufficient);
    BOOST_TEST(c._servers.size() == 10U);
    for (const auto s : c._servers) {
        BOOST_TEST(s / 10 == 111U);
    }
    // 64 cores, 2 per instance: 32 per host, 64 in the rack.
    const auto all = ec2::choose(request(64, 100), candidates, {}, ec2::spread_level::cell);
    BOOST_TEST(all._servers.size() == 64U);
}

BOOST_AUTO_TEST_CASE(min_count_and_max_count_follow_ec2) {
    std::vector<ec2::placement_candidate> one{{._server = 1, ._free_cores = 10, ._free_nics = 8}};
    // 5 fit (2 cores each).
    const auto none = ec2::choose(request(6, 8), one, {}, ec2::spread_level::cell);
    BOOST_TEST(none._insufficient);
    BOOST_TEST(none._servers.empty());
    const auto some = ec2::choose(request(2, 8), one, {}, ec2::spread_level::cell);
    BOOST_TEST(!some._insufficient);
    BOOST_TEST(some._servers.size() == 5U);
    // NICs and pages are capacity too.
    auto nicless = one;
    nicless[0]._free_nics = 0;
    BOOST_TEST(ec2::choose(request(1, 1), nicless, {}, ec2::spread_level::cell)._insufficient);
    auto req = request(1, 1);
    req._pages_1g = 1;
    BOOST_TEST(ec2::choose(req, one, {}, ec2::spread_level::cell)._insufficient);
}

BOOST_AUTO_TEST_CASE(a_local_volume_pins_its_server) {
    auto req = request(1, 3);
    req._pinned_server = 1122;
    const auto c = ec2::choose(req, fleet(), {}, ec2::spread_level::cell);
    BOOST_TEST((c._servers == std::vector<std::uint64_t>{1122, 1122, 1122}));
}

BOOST_AUTO_TEST_CASE(servers_without_racks_spread_by_host) {
    std::vector<ec2::placement_candidate> bare;
    for (std::uint64_t s = 1; s <= 4; ++s) {
        bare.push_back({._server = s, ._free_cores = 64, ._free_nics = 8});
    }
    const auto c = ec2::choose(request(4, 4), bare, {}, ec2::spread_level::cell);
    BOOST_TEST(std::set<std::uint64_t>(c._servers.begin(), c._servers.end()).size() == 4U);
    BOOST_TEST(c._defaulted_servers == 4U);  // the operator metric
}

BOOST_AUTO_TEST_CASE(the_cluster_setting_narrows_or_turns_off_the_spread) {
    auto candidates = fleet();
    candidates[0]._free_cores = 100;  // server 1111 has the most room
    // host: only hosts count, so after one per host the most free cores
    // decide; nothing keeps cells apart.
    const auto host = ec2::choose(request(2, 2), candidates, {}, ec2::spread_level::host);
    BOOST_TEST(host._servers[0] == 1111U);
    BOOST_TEST(host._servers[1] != 1111U);
    // off: most free whole cores only.
    const auto off = ec2::choose(request(2, 2), candidates, {}, ec2::spread_level::off);
    BOOST_TEST((off._servers == std::vector<std::uint64_t>{1111, 1111}));
    // cell (default): the second goes to the other cell.
    const auto cell = ec2::choose(request(2, 2), candidates, {}, ec2::spread_level::cell);
    BOOST_TEST(path_of(cell._servers[0])._cell != path_of(cell._servers[1])._cell);
}

BOOST_AUTO_TEST_CASE(a_footprint_lost_and_rebuilt_gives_the_same_choices) {
    ec2::footprint_state_machine f;
    std::uint64_t index = 0;
    const auto add = [&](const std::string& id, std::uint64_t server) {
        return std::to_integer<int>(
            f.apply(ec2::encode_command(ec2::add_placement_command{id, "acct", path_of(server)}),
                    ++index)[0]);
    };
    const auto byte0 = [](const std::vector<std::byte>& r) { return std::to_integer<int>(r[0]); };
    BOOST_TEST(add("a", 1111) == 1);
    BOOST_TEST(add("a", 1111) == 0);  // a replayed delta counts once
    add("b", 1211);
    add("c", 2111);
    BOOST_TEST(byte0(f.apply(ec2::encode_command(ec2::remove_placement_command{"c"}), ++index)) ==
               1);
    BOOST_TEST(byte0(f.apply(ec2::encode_command(ec2::remove_placement_command{"c"}), ++index)) ==
               0);
    const auto before = ec2::choose(request(6, 6), fleet(), f.of("acct"), ec2::spread_level::cell);
    // Snapshots round trip.
    ec2::footprint_state_machine copy;
    copy.restore_from_snapshot(f.get_state(), index);
    BOOST_TEST((copy.of("acct") == f.of("acct")));
    // Lost: rebuilt from what the server groups' reservations say.
    ec2::footprint_state_machine rebuilt;
    (void)rebuilt.apply(ec2::encode_command(ec2::rebuild_account_command{
                            "acct", {{"a", path_of(1111)}, {"b", path_of(1211)}}}),
                        1);
    BOOST_TEST((rebuilt.of("acct") == f.of("acct")));
    const auto after =
        ec2::choose(request(6, 6), fleet(), rebuilt.of("acct"), ec2::spread_level::cell);
    BOOST_TEST((before._servers == after._servers));
    // The footprint already holds cell 1 twice: the next goes to cell 2.
    BOOST_TEST(path_of(after._servers[0])._cell == 2U);
    BOOST_TEST(byte0(f.apply({std::byte{9}}, ++index)) == 0xFF);
}
