// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The scale harness (`.kiro/specs/ec2-controller-scale/` task 1,
// Requirement 11): scenarios parse or are refused with the line at fault,
// processes' results slice and merge, JSON round-trips, and a small world
// measures what the design on main costs (a signature per member per VPC
// change, usage in the committed bytes, no brake on silence).

#define BOOST_TEST_MODULE ec2_scale_harness_test
#include <boost/test/unit_test.hpp>

#include <kythira/ec2/ec2_scale_harness.hpp>

#include <string>

namespace scale = kythira::ec2::scale;

namespace {

auto must_parse(std::string_view text) -> scale::scenario {
    auto s = scale::parse_scenario(text);
    const std::string why = s.has_value() ? std::string{} : s.error();
    BOOST_REQUIRE_MESSAGE(s.has_value(), why);
    return *s;
}

auto refused(std::string_view text) -> std::string {
    auto s = scale::parse_scenario(text);
    BOOST_REQUIRE(!s.has_value());
    return s.error();
}

auto metric(const scale::scale_result& r, const std::string& name) -> double {
    BOOST_REQUIRE_MESSAGE(r._metrics.contains(name), name);
    return r._metrics.at(name);
}

}  // namespace

BOOST_AUTO_TEST_CASE(scenario_reads_every_key) {
    const auto s = must_parse(R"(# a comment
name: "every key"
servers: 2000
processes: 4
servers_per_rack: 20
racks_per_spine: 8
servers_per_group: 250
duration_s: 12.5
tick_ms: 50
usage_interval_s: 5
lost_after_s: 30
silence_brake: true
vpc_mode: stream
usage_mode: stream
seed: 7
vpcs:
  - count: 3
    nics: 10   # trailing comment
  - count: 1
    nics: 4000
churn:
  launch_per_s: 20
  terminate_per_s: 10
  target: largest
events:
  - at_s: 1
    kind: fleet_restart
    duration_s: 2
  - kind: mass_silence
    at_s: 4
    fraction: 0.25
    duration_s: 20
)");
    BOOST_TEST(s._name == "every key");
    BOOST_TEST(s._servers == 2000U);
    BOOST_TEST(s._processes == 4U);
    BOOST_TEST(s._servers_per_rack == 20U);
    BOOST_TEST(s._racks_per_spine == 8U);
    BOOST_TEST(s._servers_per_group == 250U);
    BOOST_TEST(s._duration_ms == 12'500);
    BOOST_TEST(s._tick_ms == 50);
    BOOST_TEST(s._usage_interval_ms == 5'000);
    BOOST_TEST(s._lost_after_ms == 30'000);
    BOOST_TEST(s._silence_brake);
    BOOST_TEST(s._streams);
    BOOST_TEST(s._usage_stream);
    BOOST_TEST(s._seed == 7U);
    BOOST_REQUIRE_EQUAL(s._vpcs.size(), 2U);
    BOOST_TEST((s._vpcs[0] == scale::vpc_class{._count = 3, ._nics = 10}));
    BOOST_TEST((s._vpcs[1] == scale::vpc_class{._count = 1, ._nics = 4000}));
    BOOST_TEST(s._launch_per_s == 20.0);
    BOOST_TEST(s._terminate_per_s == 10.0);
    BOOST_TEST((s._target == scale::churn_target::largest));
    BOOST_REQUIRE_EQUAL(s._events.size(), 2U);
    BOOST_TEST((s._events[0] == scale::scenario_event{._at_ms = 1000,
                                                      ._kind = scale::event_kind::fleet_restart,
                                                      ._fraction = 1.0,
                                                      ._duration_ms = 2000}));
    BOOST_TEST((s._events[1] == scale::scenario_event{._at_ms = 4000,
                                                      ._kind = scale::event_kind::mass_silence,
                                                      ._fraction = 0.25,
                                                      ._duration_ms = 20'000}));
}

BOOST_AUTO_TEST_CASE(scenario_refuses_what_it_does_not_know) {
    BOOST_TEST(refused("servers: 10\nserverz: 4\n").find("line 2") != std::string::npos);
    BOOST_TEST(refused("servers: many\n").find("`servers` must be a number") != std::string::npos);
    BOOST_TEST(refused("servers: 0\n").find("line 1") != std::string::npos);
    BOOST_TEST(refused("vpcs:\n  - count: 1\n    size: 3\n").find("line 3") != std::string::npos);
    BOOST_TEST(refused("vpcs:\n    nics: 3\n").find("line 2") != std::string::npos);
    BOOST_TEST(refused("vpc_mode: copies\n").find("`vpc_mode`") != std::string::npos);
    BOOST_TEST(refused("usage_mode: kafka\n").find("`usage_mode`") != std::string::npos);
    BOOST_TEST(refused("churn:\n  target: busiest\n").find("`target`") != std::string::npos);
    BOOST_TEST(refused("events:\n  - kind: flood\n").find("`kind`") != std::string::npos);
    BOOST_TEST(refused("events:\n  - fraction: 2\n").find("at most 1") != std::string::npos);
    BOOST_TEST(refused("  servers: 3\n").find("indentation") != std::string::npos);
    BOOST_TEST(refused("servers 3\n").find("key: value") != std::string::npos);
    BOOST_TEST(refused("vpcs: 3\n").find("indented lines") != std::string::npos);
    BOOST_TEST(refused("servers: 2\nprocesses: 3\n").find("processes") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(slices_cover_the_scenario) {
    auto s = must_parse(
        "servers: 10\nprocesses: 3\nvpcs:\n  - count: 4\n    nics: 2\n"
        "churn:\n  launch_per_s: 9\n");
    std::uint32_t servers = 0;
    std::uint32_t vpcs = 0;
    double rate = 0;
    std::set<std::uint64_t> seeds;
    for (std::uint32_t i = 0; i < 3; ++i) {
        const auto p = scale::slice(s, i);
        BOOST_TEST(p._processes == 1U);
        servers += p._servers;
        for (const auto& c : p._vpcs) {
            vpcs += c._count;
            BOOST_TEST(c._nics == 2U);
        }
        rate += p._launch_per_s;
        seeds.insert(p._seed);
    }
    BOOST_TEST(servers == 10U);
    BOOST_TEST(vpcs == 4U);
    BOOST_TEST(rate == 9.0, boost::test_tools::tolerance(1e-9));
    BOOST_TEST(seeds.size() == 3U);  // every cell its own random stream
}

BOOST_AUTO_TEST_CASE(results_merge_and_round_trip) {
    scale::scale_result a{._scenario = "x",
                          ._metrics = {{"duration_s", 10},
                                       {"signatures", 100},
                                       {"signatures_per_s", 10},
                                       {"placement_p99_ms", 3},
                                       {"live_everywhere_max_ms", 40}}};
    scale::scale_result b{._scenario = "x",
                          ._metrics = {{"duration_s", 10},
                                       {"signatures", 50},
                                       {"signatures_per_s", 5},
                                       {"placement_p99_ms", 7},
                                       {"live_everywhere_max_ms", 20}}};
    const auto m = scale::merge({a, b});
    BOOST_TEST(metric(m, "signatures") == 150.0);
    BOOST_TEST(metric(m, "signatures_per_s") == 15.0);
    BOOST_TEST(metric(m, "placement_p99_ms") == 7.0);
    BOOST_TEST(metric(m, "live_everywhere_max_ms") == 40.0);
    BOOST_TEST(metric(m, "duration_s") == 10.0);

    const auto back = scale::from_json(scale::to_json(m));
    BOOST_REQUIRE(back.has_value());
    BOOST_TEST((*back == m));
    BOOST_TEST(!scale::from_json("{}").has_value());
    BOOST_TEST(!scale::from_json(R"({"scenario": "x", "metrics": {"a": nope}})").has_value());
}

BOOST_AUTO_TEST_CASE(percentiles_are_nearest_rank) {
    BOOST_TEST(scale::percentile({}, 0.99) == 0.0);
    BOOST_TEST(scale::percentile({5}, 0.5) == 5.0);
    std::vector<double> v;
    for (int i = 100; i >= 1; --i) {
        v.push_back(i);
    }
    BOOST_TEST(scale::percentile(v, 0.50) == 50.0);
    BOOST_TEST(scale::percentile(v, 0.99) == 99.0);
    BOOST_TEST(scale::percentile(v, 1.0) == 100.0);
}

// The design on main: a VPC change costs one signature (and one stored
// frame) per member server, every change goes live on every member, and
// usage is committed with the other reports.
// Task 3: the same VPC in stream mode signs once per change and commits a
// reference per member instead of two signed frames.
BOOST_AUTO_TEST_CASE(stream_mode_signs_once_per_change) {
    const std::string body = R"(servers: 30
servers_per_group: 10
duration_s: 5
vpcs:
  - count: 1
    nics: 12
churn:
  launch_per_s: 2
  terminate_per_s: 2
  target: largest
usage_interval_s: 0
)";
    const auto frames = scale::run_scenario(must_parse("name: f\n" + body));
    const auto streams = scale::run_scenario(must_parse("name: s\nvpc_mode: stream\n" + body));
    BOOST_TEST(metric(streams, "changes") == 20.0);
    BOOST_TEST(metric(streams, "changes_not_live") == 0.0);
    BOOST_TEST(metric(streams, "signatures_max_per_change") == 1.0);
    BOOST_TEST(metric(streams, "signatures") == metric(streams, "stream_cuts"));
    BOOST_TEST(metric(streams, "stream_references") > 0.0);
    BOOST_TEST(metric(streams, "signatures") * 5 < metric(frames, "signatures"));
    BOOST_TEST(metric(streams, "server_group_bytes") * 5 < metric(frames, "server_group_bytes"));
    BOOST_TEST(metric(streams, "link_bytes_to_helms") < metric(frames, "link_bytes_to_helms"));
    // Live within a window or two of the change.
    BOOST_TEST(metric(streams, "live_everywhere_max_ms") <= 300.0);
}

BOOST_AUTO_TEST_CASE(baseline_world_signs_per_member) {
    const auto s = must_parse(R"(name: small
servers: 30
servers_per_group: 10
duration_s: 5
vpcs:
  - count: 1
    nics: 12
churn:
  launch_per_s: 2
  terminate_per_s: 2
  target: largest
usage_interval_s: 1
)");
    const auto r = scale::run_scenario(s);
    BOOST_TEST(metric(r, "helm_encode_failures") == 0.0);
    BOOST_TEST(metric(r, "placements") == 10.0);
    BOOST_TEST(metric(r, "terminations") == 10.0);
    BOOST_TEST(metric(r, "changes") == 20.0);
    BOOST_TEST(metric(r, "changes_not_live") == 0.0);
    // Host spread puts every interface on its own server, so the VPC has
    // about 12 members and a change signs that many frames (a config and a
    // map are one signature each where the config changed, so at least
    // one per member).
    BOOST_TEST(metric(r, "signatures_max_per_change") >= 11.0);
    BOOST_TEST(metric(r, "signatures") >= 11.0 * 20.0);
    BOOST_TEST(metric(r, "usage_reports") == 30.0 * 5.0);
    BOOST_TEST(metric(r, "usage_committed_bytes") > 0.0);
    BOOST_TEST(metric(r, "usage_stream_records") == 0.0);
    BOOST_TEST(metric(r, "frame_store_bytes") == 0.0);
    BOOST_TEST(metric(r, "server_group_bytes") > metric(r, "network_group_bytes"));
    // A front end takes IDs in blocks, and the network group picks each
    // interface's MAC (task 6): no catalog write per launch.
    BOOST_TEST(metric(r, "catalog_writes") == 0.0);
    BOOST_TEST(metric(r, "silence_actions") == 0.0);

    // The same scenario and seed give the same counts.
    const auto again = scale::run_scenario(s);
    for (const auto& [name, v] : r._metrics) {
        if (name == "wall_s" || name.starts_with("placement_p")) {
            continue;
        }
        BOOST_TEST(again._metrics.at(name) == v, name);
    }
}

// No brake on silence on main: a mass silence longer than lost_after_s
// declares every silent server lost. A fleet restart reconnects everyone
// and declares nobody lost.
BOOST_AUTO_TEST_CASE(baseline_world_has_no_silence_brake) {
    const auto s = must_parse(R"(name: silence
servers: 40
servers_per_group: 20
duration_s: 12
usage_interval_s: 0
lost_after_s: 5
events:
  - at_s: 1
    kind: fleet_restart
    duration_s: 1
  - at_s: 3
    kind: mass_silence
    fraction: 0.25
    duration_s: 30
)");
    const auto r = scale::run_scenario(s);
    BOOST_TEST(metric(r, "reconnects") == 40.0);
    BOOST_TEST(metric(r, "silence_actions") == 10.0);
}

BOOST_AUTO_TEST_CASE(process_slices_add_up) {
    const auto s = must_parse(R"(name: sliced
servers: 40
processes: 2
servers_per_group: 10
duration_s: 3
vpcs:
  - count: 2
    nics: 6
churn:
  launch_per_s: 2
  terminate_per_s: 2
usage_interval_s: 1
)");
    std::vector<scale::scale_result> parts;
    for (std::uint32_t i = 0; i < 2; ++i) {
        parts.push_back(scale::run_scenario(scale::slice(s, i)));
    }
    const auto total = scale::merge(parts);
    BOOST_TEST(metric(total, "servers") == 40.0);
    BOOST_TEST(metric(total, "placements") == 6.0);
    BOOST_TEST(metric(total, "usage_reports") == 40.0 * 3.0);
    BOOST_TEST(metric(total, "usage_reports_per_s") == 40.0);
}

BOOST_AUTO_TEST_CASE(usage_stream_keeps_usage_out_of_raft) {
    const std::string body = R"(servers: 40
servers_per_group: 10
duration_s: 4
vpcs:
  - count: 1
    nics: 6
usage_interval_s: 1
)";
    const auto raft = scale::run_scenario(must_parse("name: r\n" + body));
    const auto stream = scale::run_scenario(must_parse("name: s\nusage_mode: stream\n" + body));
    BOOST_TEST(metric(raft, "usage_reports") == metric(stream, "usage_reports"));
    BOOST_TEST(metric(raft, "usage_committed_bytes") > 0.0);
    BOOST_TEST(metric(stream, "usage_committed_bytes") == 0.0);
    BOOST_TEST(metric(stream, "usage_stream_records") == metric(stream, "usage_reports"));
    BOOST_TEST(metric(stream, "server_group_bytes") < metric(raft, "server_group_bytes"));
    BOOST_TEST(metric(stream, "helm_encode_failures") == 0.0);
}

// Task 11 in the harness's mass-silence world: without the brake every silent server
// is declared lost; with it none is, and the cell entered mass silence.
BOOST_AUTO_TEST_CASE(harness_mass_silence_with_the_brake) {
    const std::string base = R"(name: silence
servers: 200
servers_per_group: 50
duration_s: 30
usage_interval_s: 0
lost_after_s: 10
events:
  - at_s: 2
    kind: mass_silence
    fraction: 0.1
    duration_s: 60
)";
    auto off = scale::parse_scenario(base);
    auto on = scale::parse_scenario(base + "silence_brake: true\n");
    BOOST_REQUIRE(off.has_value());
    BOOST_REQUIRE(on.has_value());
    const auto without = scale::run_scenario(*off);
    const auto with = scale::run_scenario(*on);
    BOOST_TEST(without._metrics.at("silence_actions") == 20.0);
    BOOST_TEST(with._metrics.at("silence_actions") == 0.0);
    BOOST_TEST(with._metrics.at("mass_silence_entered") == 1.0);
    BOOST_TEST(with._metrics.at("silence_refused") > 0.0);
}
