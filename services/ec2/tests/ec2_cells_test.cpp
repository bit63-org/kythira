// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The cell model (`.kiro/specs/fleet-cells/` tasks 1 and 2, Requirements
// 1.1, 1.2, 1.5, 2.2-2.4): role sets, which groups are regional and which a
// cell's, cell-scoped group IDs that leave cell 0's unchanged, the cell
// directory (ranges, retries, overlaps, snapshots, a property test against
// a model), and a cell's ID supply with the regional layer down.

#define BOOST_TEST_MODULE ec2_cells_test
#include <boost/test/unit_test.hpp>

#include <kythira/ec2/ec2_cells.hpp>
#include <kythira/ec2/ec2_node_options.hpp>

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <random>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace ec2 = kythira::ec2;
using ec2::cell_directory_status;
using ec2::id_kind;

namespace {

auto run(ec2::cell_directory_state_machine& sm, const ec2::cell_directory_command& c,
         std::uint64_t index = 1) -> cell_directory_status {
    return ec2::decode_cell_directory_result(sm.apply(ec2::encode_command(c), index))._status;
}

auto range(id_kind k, std::uint64_t first, std::uint64_t end, ec2::cell_id cell)
    -> ec2::cell_directory_command {
    return ec2::record_range_command{{._kind = k, ._first = first, ._end = end, ._cell = cell}};
}

}  // namespace

// ---- role sets and scope ------------------------------------------------------

BOOST_AUTO_TEST_CASE(roles_parse_both_one_or_refuse) {
    BOOST_TEST((ec2::parse_ec2_roles("regional,cell") == ec2::ec2_roles{true, true}));
    BOOST_TEST((ec2::parse_ec2_roles("cell,regional") == ec2::ec2_roles{true, true}));
    BOOST_TEST((ec2::parse_ec2_roles("regional") == ec2::ec2_roles{true, false}));
    BOOST_TEST((ec2::parse_ec2_roles("cell") == ec2::ec2_roles{false, true}));
    for (const auto* bad :
         {"", "cell,cell", "regional,", ",cell", "data", "Cell", "cell;regional"}) {
        BOOST_TEST(!ec2::parse_ec2_roles(bad).has_value(), bad);
    }
    BOOST_TEST(ec2::ec2_roles{}.combined());
    BOOST_TEST(ec2::ec2_roles_name({true, false}) == "regional");
    BOOST_TEST(ec2::ec2_roles_name({false, true}) == "cell");
    BOOST_TEST(ec2::ec2_roles_name({true, true}) == "regional,cell");
}

// Requirement 2.1: the catalog, accounts and network groups are regional;
// Requirement 1.2: the server and volume groups are the cell's.
BOOST_AUTO_TEST_CASE(group_kinds_have_a_scope) {
    using ec2::group_scope;
    BOOST_TEST((ec2::scope_of_group_kind(1) == group_scope::regional));
    BOOST_TEST((ec2::scope_of_group_kind(2) == group_scope::regional));
    BOOST_TEST((ec2::scope_of_group_kind(3) == group_scope::regional));
    BOOST_TEST((ec2::scope_of_group_kind(4) == group_scope::cell));
    BOOST_TEST((ec2::scope_of_group_kind(5) == group_scope::cell));
    BOOST_TEST(!ec2::scope_of_group_kind(0).has_value());
    BOOST_TEST(!ec2::scope_of_group_kind(6).has_value());
    BOOST_TEST(ec2::cell_scoped(id_kind::instance));
    BOOST_TEST(ec2::cell_scoped(id_kind::volume));
    for (const auto k : {id_kind::snapshot, id_kind::image, id_kind::vpc, id_kind::subnet,
                         id_kind::network_interface, id_kind::route_table}) {
        BOOST_TEST(!ec2::cell_scoped(k));
    }
}

// Requirement 1.5: cell 0's groups keep the indexes they have today, so a
// deployment without cells keeps every group ID and Raft directory.
BOOST_AUTO_TEST_CASE(cell_zero_group_indexes_are_unchanged) {
    for (const std::uint64_t i : {1U, 2U, 77U, 0xFFFFFFU}) {
        BOOST_TEST(ec2::cell_group_index(ec2::k_default_cell, i) == i);
        BOOST_TEST(ec2::cell_of_group_index(i) == 0U);
    }
    const auto g = ec2::cell_group_index(7, 3);
    BOOST_TEST(g == ((std::uint64_t{7} << 24U) | 3U));
    BOOST_TEST(ec2::cell_of_group_index(g) == 7U);
    BOOST_TEST(ec2::index_within_cell(g) == 3U);
    const auto top = ec2::cell_group_index(ec2::k_max_cell, 1);
    BOOST_TEST(ec2::cell_of_group_index(top) == ec2::k_max_cell);
    // Fits under the data groups' 48-bit index.
    BOOST_TEST(top < (std::uint64_t{1} << 48U));
}

BOOST_AUTO_TEST_CASE(a_node_hosts_its_sets_groups) {
    const ec2::cell_placement one{};  // the one-cell default
    const ec2::cell_placement regional{._cell = 0, ._roles = {true, false}};
    const ec2::cell_placement cell3{._cell = 3, ._roles = {false, true}};
    for (const std::uint8_t k : {1, 2, 3}) {
        BOOST_TEST(ec2::hosts_group(one, k, 1));
        BOOST_TEST(ec2::hosts_group(regional, k, 1));
        BOOST_TEST(!ec2::hosts_group(cell3, k, 1));
    }
    for (const std::uint8_t k : {4, 5}) {
        BOOST_TEST(ec2::hosts_group(one, k, 1));
        BOOST_TEST(!ec2::hosts_group(one, k, ec2::cell_group_index(3, 1)));
        BOOST_TEST(!ec2::hosts_group(regional, k, 1));
        BOOST_TEST(ec2::hosts_group(cell3, k, ec2::cell_group_index(3, 1)));
        BOOST_TEST(ec2::hosts_group(cell3, k, ec2::cell_group_index(3, 9)));
        BOOST_TEST(!ec2::hosts_group(cell3, k, 1));
    }
    BOOST_TEST(!ec2::hosts_group(one, 9, 1));
}

// Requirement 1.1: a cell manages its own servers only; without a cell a
// node manages every server, as today.
BOOST_AUTO_TEST_CASE(a_cell_manages_its_own_servers) {
    BOOST_TEST(ec2::manages_server(std::nullopt, 0));
    BOOST_TEST(ec2::manages_server(std::nullopt, 12));
    BOOST_TEST(ec2::manages_server(4U, 4));
    BOOST_TEST(!ec2::manages_server(4U, 0));
    BOOST_TEST(!ec2::manages_server(0U, 4));
}

// ---- the cell directory ---------------------------------------------------------

BOOST_AUTO_TEST_CASE(ids_in_no_range_are_cell_zeros) {
    ec2::cell_directory_state_machine d;
    BOOST_TEST(d.cell_of(id_kind::instance, 1) == 0U);
    BOOST_TEST(d.cell_of(id_kind::volume, 999) == 0U);
    BOOST_TEST(d.cells() == std::vector<ec2::cell_id>{0});
    BOOST_TEST(d.has_cell(0));
}

BOOST_AUTO_TEST_CASE(ranges_route_ids_to_cells) {
    ec2::cell_directory_state_machine d;
    BOOST_TEST((run(d, ec2::register_cell_command{1, "use1-az1-c1"}) == cell_directory_status::ok));
    BOOST_TEST((run(d, ec2::register_cell_command{2, "use1-az1-c2"}) == cell_directory_status::ok));
    BOOST_TEST((run(d, range(id_kind::instance, 100, 200, 1)) == cell_directory_status::ok));
    BOOST_TEST((run(d, range(id_kind::instance, 200, 300, 2)) == cell_directory_status::ok));
    BOOST_TEST((run(d, range(id_kind::volume, 100, 150, 2)) == cell_directory_status::ok));
    BOOST_TEST(d.cell_of(id_kind::instance, 99) == 0U);
    BOOST_TEST(d.cell_of(id_kind::instance, 100) == 1U);
    BOOST_TEST(d.cell_of(id_kind::instance, 199) == 1U);
    BOOST_TEST(d.cell_of(id_kind::instance, 200) == 2U);
    BOOST_TEST(d.cell_of(id_kind::instance, 299) == 2U);
    BOOST_TEST(d.cell_of(id_kind::instance, 300) == 0U);
    // Each kind has its own ranges.
    BOOST_TEST(d.cell_of(id_kind::volume, 120) == 2U);
    BOOST_TEST(d.cell_of(id_kind::volume, 160) == 0U);
    BOOST_TEST(d.cell_of(id_kind::snapshot, 120) == 0U);
    BOOST_TEST((d.cells() == std::vector<ec2::cell_id>{0, 1, 2}));
    BOOST_TEST(d.cell_name(2) == "use1-az1-c2");
    BOOST_TEST(d.ranges(id_kind::instance).size() == 2U);
}

BOOST_AUTO_TEST_CASE(ranges_never_overlap_and_retries_change_nothing) {
    ec2::cell_directory_state_machine d;
    run(d, ec2::register_cell_command{1, "a"});
    run(d, ec2::register_cell_command{2, "b"});
    BOOST_TEST((run(d, range(id_kind::instance, 100, 200, 1)) == cell_directory_status::ok));
    // A retried proposal.
    BOOST_TEST((run(d, range(id_kind::instance, 100, 200, 1)) == cell_directory_status::ok));
    BOOST_TEST(d.ranges(id_kind::instance).size() == 1U);
    // Same start, another cell or end; inside; straddling either edge.
    for (const auto& [f, e, c] :
         std::vector<std::tuple<std::uint64_t, std::uint64_t, ec2::cell_id>>{{100, 200, 2},
                                                                             {100, 150, 1},
                                                                             {120, 130, 2},
                                                                             {50, 101, 2},
                                                                             {199, 250, 2},
                                                                             {50, 250, 1}}) {
        BOOST_TEST((run(d, range(id_kind::instance, f, e, c)) == cell_directory_status::overlap));
    }
    // Touching ranges are fine.
    BOOST_TEST((run(d, range(id_kind::instance, 50, 100, 2)) == cell_directory_status::ok));
    BOOST_TEST((run(d, range(id_kind::instance, 200, 210, 2)) == cell_directory_status::ok));
    BOOST_TEST(d.cell_of(id_kind::instance, 100) == 1U);
}

BOOST_AUTO_TEST_CASE(directory_refuses_what_it_cannot_record) {
    ec2::cell_directory_state_machine d;
    BOOST_TEST((run(d, range(id_kind::instance, 1, 10, 5)) == cell_directory_status::unknown_cell));
    BOOST_TEST((run(d, range(id_kind::instance, 10, 10, 0)) == cell_directory_status::invalid));
    BOOST_TEST((run(d, range(id_kind::instance, 0, 10, 0)) == cell_directory_status::invalid));
    BOOST_TEST((run(d, range(id_kind::vpc, 1, 10, 0)) == cell_directory_status::invalid));
    BOOST_TEST((run(d, range(id_kind::instance, 1, 10, 0)) == cell_directory_status::ok));
    BOOST_TEST((run(d, ec2::register_cell_command{ec2::k_max_cell + 1, "x"}) ==
                cell_directory_status::invalid));
    BOOST_TEST((run(d, ec2::register_cell_command{3, std::string(65, 'n')}) ==
                cell_directory_status::invalid));
    BOOST_TEST((run(d, ec2::register_cell_command{3, "c"}) == cell_directory_status::ok));
    BOOST_TEST((run(d, ec2::register_cell_command{3, "c"}) == cell_directory_status::ok));
    BOOST_TEST((run(d, ec2::register_cell_command{3, "other"}) == cell_directory_status::conflict));
    // Bytes that do not decode.
    const auto r = ec2::decode_cell_directory_result(d.apply({std::byte{9}}, 7));
    BOOST_TEST((r._status == cell_directory_status::invalid));
    BOOST_TEST(d.last_applied_index() == 7U);
}

BOOST_AUTO_TEST_CASE(commands_round_trip_and_refuse_trailing_bytes) {
    const ec2::cell_directory_command a = ec2::register_cell_command{42, "c42"};
    const ec2::cell_directory_command b = range(id_kind::volume, 5, 9, 42);
    const auto da = ec2::decode_cell_directory_command(ec2::encode_command(a));
    BOOST_TEST(std::get<ec2::register_cell_command>(da)._cell == 42U);
    BOOST_TEST(std::get<ec2::register_cell_command>(da)._name == "c42");
    const auto db = ec2::decode_cell_directory_command(ec2::encode_command(b));
    BOOST_TEST((std::get<ec2::record_range_command>(db)._range ==
                std::get<ec2::record_range_command>(b)._range));
    auto bytes = ec2::encode_command(b);
    bytes.push_back(std::byte{0});
    BOOST_CHECK_THROW((void)ec2::decode_cell_directory_command(bytes), ec2::ec2_codec_error);
}

BOOST_AUTO_TEST_CASE(snapshots_round_trip_and_refuse_bad_ranges) {
    ec2::cell_directory_state_machine d;
    run(d, ec2::register_cell_command{1, "a"});
    run(d, range(id_kind::instance, 10, 20, 1));
    run(d, range(id_kind::volume, 10, 20, 1), 9);
    ec2::cell_directory_state_machine r;
    r.restore_from_snapshot(d.get_state(), 9);
    BOOST_TEST(r.get_state() == d.get_state());
    BOOST_TEST(r.cell_of(id_kind::volume, 15) == 1U);
    BOOST_TEST(r.cell_name(1) == "a");
    BOOST_TEST(r.last_applied_index() == 9U);

    ec2::codec::writer w;
    w.u8(ec2::k_cell_directory_snapshot_version).u32(0).u32(1);
    w.u8(static_cast<std::uint8_t>(id_kind::vpc)).u64(1).u64(2).u32(0);
    BOOST_CHECK_THROW(r.restore_from_snapshot(w.take(), 10), ec2::ec2_codec_error);
    // A refused snapshot leaves the replica as it was.
    BOOST_TEST(r.cell_of(id_kind::volume, 15) == 1U);
    ec2::codec::writer huge;
    huge.u8(ec2::k_cell_directory_snapshot_version).u32(0xFFFFFFFFU);
    BOOST_CHECK_THROW(r.restore_from_snapshot(huge.take(), 10), ec2::ec2_codec_error);
}

// Every ID routes to the cell a model of granted ranges says, whatever
// order grants, retries and refused overlaps arrive in, and a replica
// restored from any snapshot answers alike.
BOOST_AUTO_TEST_CASE(directory_matches_a_model) {
    std::mt19937_64 rng(20261231);
    for (int round = 0; round < 50; ++round) {
        ec2::cell_directory_state_machine d;
        std::map<std::uint64_t, ec2::cell_id> model;  // id -> cell, for granted ids
        for (ec2::cell_id c = 1; c <= 4; ++c) {
            run(d, ec2::register_cell_command{c, "c" + std::to_string(c)});
        }
        for (int i = 0; i < 40; ++i) {
            const std::uint64_t first = 1 + (rng() % 400);
            const std::uint64_t end = first + 1 + (rng() % 30);
            const auto cell = static_cast<ec2::cell_id>(rng() % 5);
            bool clash = false;
            bool same = true;
            for (auto id = first; id < end; ++id) {
                if (model.contains(id)) {
                    clash = true;
                }
            }
            const auto st = run(d, range(id_kind::instance, first, end, cell));
            if (!clash) {
                BOOST_TEST((st == cell_directory_status::ok));
                for (auto id = first; id < end; ++id) {
                    model[id] = cell;
                }
            } else {
                // Only an exact retry of a recorded range is accepted.
                const auto ranges = d.ranges(id_kind::instance);
                same = std::any_of(ranges.begin(), ranges.end(), [&](const ec2::cell_range& r) {
                    return r._first == first && r._end == end && r._cell == cell;
                });
                BOOST_TEST(
                    (st == (same ? cell_directory_status::ok : cell_directory_status::overlap)));
            }
            if (rng() % 7 == 0) {
                ec2::cell_directory_state_machine restored;
                restored.restore_from_snapshot(d.get_state(), static_cast<std::uint64_t>(i));
                d = restored;
            }
        }
        for (std::uint64_t id = 1; id < 440; ++id) {
            const auto it = model.find(id);
            BOOST_TEST(d.cell_of(id_kind::instance, id) == (it == model.end() ? 0U : it->second));
        }
    }
}

// ---- a cell's ID supply -----------------------------------------------------------

// Requirement 2.2: a cell takes IDs from blocks granted in advance, and goes
// on taking them with the regional layer down until the cache is empty;
// Requirement 2.3: only then does it answer none.
BOOST_AUTO_TEST_CASE(a_cell_takes_ids_from_cached_blocks) {
    std::uint64_t next = 1;
    bool regional_up = true;
    std::vector<std::pair<id_kind, std::uint64_t>> grants;
    ec2::cell_id_supply s(
        7, {._block = 10, ._low_water = 4},
        [&](ec2::cell_id cell, id_kind k, std::uint64_t n) -> std::optional<ec2::id_block> {
            BOOST_TEST(cell == 7U);
            if (!regional_up) {
                return std::nullopt;
            }
            grants.emplace_back(k, n);
            ec2::id_block b{next, next + n};
            next += n;
            return b;
        });
    BOOST_TEST(s.refill(id_kind::instance));
    BOOST_TEST(s.remaining(id_kind::instance) == 10U);
    BOOST_TEST(s.remaining(id_kind::volume) == 0U);
    std::vector<std::uint64_t> taken;
    for (int i = 0; i < 8; ++i) {
        taken.push_back(*s.take(id_kind::instance));
    }
    // Below the low-water mark (3 left after 7), the 8th take refilled.
    BOOST_TEST(grants.size() == 2U);
    BOOST_TEST(s.remaining(id_kind::instance) == 12U);
    regional_up = false;
    for (int i = 0; i < 12; ++i) {
        const auto id = s.take(id_kind::instance);
        BOOST_REQUIRE(id.has_value());
        taken.push_back(*id);
    }
    BOOST_TEST(!s.take(id_kind::instance).has_value());
    BOOST_TEST(!s.refill(id_kind::instance));
    // Every ID once, in grant order.
    for (std::size_t i = 0; i < taken.size(); ++i) {
        BOOST_TEST(taken[i] == i + 1);
    }
    regional_up = true;
    BOOST_TEST(s.take(id_kind::instance).value() == 21U);
}

BOOST_AUTO_TEST_CASE(an_empty_grant_is_no_grant) {
    ec2::cell_id_supply s(1, {._block = 10, ._low_water = 4},
                          [](ec2::cell_id, id_kind, std::uint64_t) {
                              return std::optional<ec2::id_block>(ec2::id_block{5, 5});
                          });
    BOOST_TEST(!s.take(id_kind::volume).has_value());
    ec2::cell_id_supply none(1, {}, {});
    BOOST_TEST(!none.take(id_kind::volume).has_value());
}

// ---- ec2_node's options ----------------------------------------------------------

namespace {

auto options(std::map<std::string, std::string> vars)
    -> std::variant<ec2::ec2_node_options, std::string> {
    vars.emplace("EC2_STATIC_KEYS_FILE", "unused");
    vars.emplace("EC2_ALLOW_PLAINTEXT", "on");
    return ec2::ec2_node_options_from_env(
        [vars = std::move(vars)](std::string_view name) -> std::optional<std::string> {
            const auto it = vars.find(std::string(name));
            return it == vars.end() ? std::nullopt : std::optional<std::string>(it->second);
        });
}

auto refusal(std::map<std::string, std::string> vars) -> std::string {
    const auto r = options(std::move(vars));
    const auto* why = std::get_if<std::string>(&r);
    return why == nullptr ? std::string() : *why;
}

}  // namespace

// Requirement 1.5: no setting is the one-cell layout; EC2_CELL_ID names
// this node's cell.
BOOST_AUTO_TEST_CASE(node_options_name_the_cell) {
    const auto plain = std::get<ec2::ec2_node_options>(options({}));
    BOOST_TEST(!plain._cell.has_value());
    BOOST_TEST(plain._roles.combined());
    BOOST_TEST((plain.placement() == ec2::cell_placement{}));

    const auto seven = std::get<ec2::ec2_node_options>(
        options({{"EC2_CELL_ID", "7"}, {"KYTHIRA_EC2_ROLES", "cell,regional"}}));
    BOOST_TEST((seven._cell == std::optional<ec2::cell_id>{7}));
    BOOST_TEST(seven.placement()._cell == 7U);
    const auto top = std::get<ec2::ec2_node_options>(options({{"EC2_CELL_ID", "16777215"}}));
    BOOST_TEST((top._cell == std::optional<ec2::cell_id>{ec2::k_max_cell}));
}

BOOST_AUTO_TEST_CASE(node_options_refuse_bad_cells_and_split_roles) {
    for (const auto* bad : {"-1", "16777216", "x", "", "7 "}) {
        BOOST_TEST(refusal({{"EC2_CELL_ID", bad}}).find("EC2_CELL_ID") != std::string::npos, bad);
    }
    BOOST_TEST(refusal({{"KYTHIRA_EC2_ROLES", "bogus"}}).find("KYTHIRA_EC2_ROLES") !=
               std::string::npos);
    // Either set alone waits for the cells' internal listener.
    for (const auto* alone : {"regional", "cell"}) {
        BOOST_TEST(
            refusal({{"KYTHIRA_EC2_ROLES", alone}}).find("both role sets") != std::string::npos,
            alone);
    }
}
