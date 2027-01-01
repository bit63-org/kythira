// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#define BOOST_TEST_MODULE otlp_cell_rollup_test
#include <boost/test/unit_test.hpp>

#include "os_faults.hpp"

#include <httplib.h>
#include <boost/json.hpp>

#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <utility>

// Per-cell telemetry (.kiro/specs/fleet-cells/ Requirement 10.1): two
// servers of cell 7 export to the cell's collector
// (docker/otel-collector/cell-collector-config.yaml), which keeps full
// detail for the cell's backend and forwards only rollups to the regional
// collector. Stock collectors throughout (docker/otlp-cell-rollup-compose.yml);
// this test plays the servers by POSTing OTLP/HTTP JSON, so the sums it
// expects are exact.

using namespace std::chrono_literals;
namespace json = boost::json;

namespace {

constexpr int k_cell_collector_port = 4391;
constexpr const char* k_cell_sink = "otlp-cell-rollup-cell-sink";
constexpr const char* k_region_sink = "otlp-cell-rollup-region-sink";
constexpr const char* k_export_path = "/data/otlp-export.jsonl";

auto compose_file() -> std::string {
    const char* env = std::getenv("KYTHIRA_OTLP_CELL_ROLLUP_COMPOSE_FILE");
    if ((env != nullptr) && (*env != 0)) {
        return env;
    }
    return "docker/otlp-cell-rollup-compose.yml";
}

auto str_attr(const std::string& k, const std::string& v) -> json::object {
    return {{"key", k}, {"value", json::object{{"stringValue", v}}}};
}

auto resource(const std::string& server) -> json::object {
    return {{"attributes", json::array{str_attr("service.name", "kythira-ec2"),
                                       str_attr("service.instance.id", server)}}};
}

auto now_ns() -> std::string {
    return std::to_string(std::chrono::duration_cast<std::chrono::nanoseconds>(
                              std::chrono::system_clock::now().time_since_epoch())
                              .count());
}

auto sum_metric(const std::string& name, const std::string& op, std::int64_t v) -> json::object {
    const auto t = now_ns();
    return {{"name", name},
            {"sum", json::object{{"aggregationTemporality", 1},
                                 {"isMonotonic", true},
                                 {"dataPoints", json::array{json::object{
                                                    {"attributes", json::array{str_attr("op", op)}},
                                                    {"startTimeUnixNano", t},
                                                    {"timeUnixNano", t},
                                                    {"asInt", std::to_string(v)}}}}}}};
}

/// One server's export: launches (same op on both servers), API calls
/// (a different op on each), a free-cores gauge and a latency histogram.
auto metrics_from(const std::string& server, std::int64_t launches, const std::string& call_op,
                  std::int64_t calls, std::int64_t free_cores) -> std::string {
    const auto t = now_ns();
    json::array metrics{
        sum_metric("ec2.launches", "RunInstances", launches),
        sum_metric("ec2.api_calls", call_op, calls),
        json::object{
            {"name", "ec2.free_cores"},
            {"gauge", json::object{{"dataPoints", json::array{json::object{
                                                      {"timeUnixNano", t},
                                                      {"asInt", std::to_string(free_cores)}}}}}}},
        json::object{{"name", "ec2.latency"},
                     {"histogram",
                      json::object{{"aggregationTemporality", 1},
                                   {"dataPoints", json::array{json::object{
                                                      {"startTimeUnixNano", t},
                                                      {"timeUnixNano", t},
                                                      {"count", "3"},
                                                      {"sum", 6.0},
                                                      {"bucketCounts", json::array{"1", "2"}},
                                                      {"explicitBounds", json::array{1.0}}}}}}}}};
    json::object body{
        {"resourceMetrics",
         json::array{json::object{
             {"resource", resource(server)},
             {"scopeMetrics", json::array{json::object{{"scope", json::object{{"name", "kythira"}}},
                                                       {"metrics", metrics}}}}}}}};
    return json::serialize(body);
}

auto logs_from(const std::string& server) -> std::string {
    const auto t = now_ns();
    auto record = [&](int severity, const std::string& text) {
        return json::object{{"timeUnixNano", t},
                            {"severityNumber", severity},
                            {"severityText", text},
                            {"body", json::object{{"stringValue", server + " " + text}}}};
    };
    json::object body{
        {"resourceLogs",
         json::array{json::object{
             {"resource", resource(server)},
             {"scopeLogs",
              json::array{json::object{
                  {"scope", json::object{{"name", "kythira"}}},
                  {"logRecords", json::array{record(13, "WARN"), record(17, "ERROR")}}}}}}}}};
    return json::serialize(body);
}

auto post(const std::string& path, const std::string& body) -> bool {
    httplib::Client cli("localhost", k_cell_collector_port);
    cli.set_connection_timeout(2);
    cli.set_read_timeout(5);
    auto res = cli.Post(path, body, "application/json");
    return res && res->status == 200;
}

auto wait_for_collector(std::chrono::milliseconds timeout) -> bool {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        // An empty export request is valid OTLP and changes nothing.
        if (post("/v1/metrics", R"({"resourceMetrics":[]})")) {
            return true;
        }
        std::this_thread::sleep_for(500ms);
    }
    return false;
}

// `<runtime> cp`, as otlp_collector_test.cpp does: the collector image is
// distroless, so there is nothing to exec.
auto read_sink(const std::string& container) -> std::string {
    const std::string host_copy = "/tmp/otlp-cell-rollup-" + container + ".jsonl";
    auto result = docker_chaos::os::real_exec(
        {docker_chaos::os::container_runtime(), "cp", container + ":" + k_export_path, host_copy});
    if (result.code != 0) {
        return {};
    }
    std::ifstream in(host_copy);
    std::stringstream content;
    content << in.rdbuf();
    return content.str();
}

auto attr_string(const json::value& attrs) -> std::string {
    std::map<std::string, std::string> kv;
    if (attrs.is_array()) {
        for (const auto& a : attrs.as_array()) {
            const auto& v = a.at("value").as_object();
            const auto* const it = v.begin();
            kv[std::string(a.at("key").as_string())] = it->value().is_string()
                                                           ? std::string(it->value().as_string())
                                                           : json::serialize(it->value());
        }
    }
    std::string out;
    for (const auto& [k, v] : kv) {
        out += k + "=" + v + ";";
    }
    return out;
}

/// What a sink received: resource attribute sets, metric values keyed by
/// "name|data point attributes" (a histogram's value is its count), and
/// log bodies.
struct received {
    std::set<std::string> resources;  ///< of metrics
    std::set<std::string> log_resources;
    std::map<std::string, std::int64_t> values;
    std::map<std::string, int> points;  ///< data points per key
    std::set<std::string> logs;
};

auto as_int(const json::value& v) -> std::int64_t {
    return v.is_string() ? std::stoll(std::string(v.as_string())) : v.to_number<std::int64_t>();
}

auto parse_sink(const std::string& text) -> received {
    received r;
    std::istringstream lines(text);
    std::string line;
    while (std::getline(lines, line)) {
        if (line.empty()) {
            continue;
        }
        const auto doc = json::parse(line).as_object();
        if (const auto* rms = doc.if_contains("resourceMetrics")) {
            for (const auto& rm : rms->as_array()) {
                r.resources.insert(attr_string(rm.at("resource").at("attributes")));
                for (const auto& sm : rm.at("scopeMetrics").as_array()) {
                    for (const auto& m : sm.at("metrics").as_array()) {
                        const auto& mo = m.as_object();
                        const std::string name(mo.at("name").as_string());
                        for (const char* kind : {"sum", "gauge", "histogram"}) {
                            const auto* data = mo.if_contains(kind);
                            if (data == nullptr) {
                                continue;
                            }
                            for (const auto& dp : data->at("dataPoints").as_array()) {
                                const auto& d = dp.as_object();
                                const auto* attrs = d.if_contains("attributes");
                                const auto key =
                                    name + "|" + (attrs != nullptr ? attr_string(*attrs) : "");
                                const auto* v = d.if_contains("asInt");
                                r.values[key] += as_int(v != nullptr ? *v : d.at("count"));
                                ++r.points[key];
                            }
                        }
                    }
                }
            }
        }
        if (const auto* rls = doc.if_contains("resourceLogs")) {
            for (const auto& rl : rls->as_array()) {
                r.log_resources.insert(attr_string(rl.at("resource").at("attributes")));
                for (const auto& sl : rl.at("scopeLogs").as_array()) {
                    for (const auto& lr : sl.at("logRecords").as_array()) {
                        r.logs.insert(std::string(lr.at("body").at("stringValue").as_string()));
                    }
                }
            }
        }
    }
    return r;
}

}  // namespace

struct CellRollupFixture {
    std::string file{compose_file()};

    CellRollupFixture() {
        docker_chaos::os::try_exec(docker_chaos::os::real_exec,
                                   docker_chaos::os::compose_down_cmd(file));
        docker_chaos::os::checked_exec(docker_chaos::os::real_exec,
                                       docker_chaos::os::compose_up_cmd(file));
        if (!wait_for_collector(60s)) {
            docker_chaos::os::try_exec(docker_chaos::os::real_exec,
                                       docker_chaos::os::compose_down_cmd(file));
            BOOST_FAIL("the cell collector did not accept OTLP within 60 s");
        }
    }

    ~CellRollupFixture() {
        try {
            docker_chaos::os::real_exec(docker_chaos::os::compose_down_cmd(file));
        } catch (...) {
        }
    }
};

BOOST_AUTO_TEST_SUITE(otlp_cell_rollup)

BOOST_FIXTURE_TEST_CASE(the_region_gets_per_cell_rollups_and_the_cell_keeps_detail,
                        CellRollupFixture, *boost::unit_test::timeout(150)) {
    // The compose file's rollup grain is an hour: keep both servers'
    // points on the same side of its boundary.
    const auto into_hour = std::chrono::system_clock::now().time_since_epoch() % 1h;
    if (into_hour > 1h - 10s) {
        std::this_thread::sleep_for(1h - into_hour + 1s);
    }
    BOOST_REQUIRE(post("/v1/metrics", metrics_from("server-1", 3, "DescribeInstances", 5, 10)));
    BOOST_REQUIRE(post("/v1/metrics", metrics_from("server-2", 4, "StopInstances", 2, 20)));
    BOOST_REQUIRE(post("/v1/logs", logs_from("server-1")));
    BOOST_REQUIRE(post("/v1/logs", logs_from("server-2")));

    // Both collectors batch for a couple of seconds (the compose file
    // shortens the 30 s default); wait until the region has both parts.
    received region;
    received cell;
    const auto deadline = std::chrono::steady_clock::now() + 60s;
    while (std::chrono::steady_clock::now() < deadline) {
        region = parse_sink(read_sink(k_region_sink));
        cell = parse_sink(read_sink(k_cell_sink));
        if (region.values.contains("ec2.free_cores|") && region.logs.size() >= 2 &&
            cell.logs.size() >= 4 && cell.values.contains("ec2.free_cores|")) {
            break;
        }
        std::this_thread::sleep_for(1s);
    }
    BOOST_TEST_MESSAGE("region sink:\n" << read_sink(k_region_sink).substr(0, 3000));

    // The region: one resource per service and cell, no server identity.
    BOOST_TEST(
        (region.resources == std::set<std::string>{"kythira.cell=7;service.name=kythira-ec2;"}));
    // Equal series summed across the servers, different ones kept apart.
    BOOST_TEST(region.values["ec2.launches|op=RunInstances;"] == 7);
    BOOST_TEST(region.points["ec2.launches|op=RunInstances;"] == 1);
    BOOST_TEST(region.values["ec2.api_calls|op=DescribeInstances;"] == 5);
    BOOST_TEST(region.values["ec2.api_calls|op=StopInstances;"] == 2);
    BOOST_TEST(region.values["ec2.free_cores|"] == 30);
    BOOST_TEST(region.values["ec2.latency|"] == 6);
    BOOST_TEST(region.points["ec2.latency|"] == 1);
    // Only errors go regional, still naming their server.
    BOOST_TEST((region.logs == std::set<std::string>{"server-1 ERROR", "server-2 ERROR"}));
    BOOST_TEST(region.log_resources.contains(
        "kythira.cell=7;service.instance.id=server-2;service.name=kythira-ec2;"));

    // The cell: every server's own data, marked with the cell.
    BOOST_TEST(cell.resources.contains(
        "kythira.cell=7;service.instance.id=server-1;service.name=kythira-ec2;"));
    BOOST_TEST(cell.resources.contains(
        "kythira.cell=7;service.instance.id=server-2;service.name=kythira-ec2;"));
    BOOST_TEST(cell.points["ec2.launches|op=RunInstances;"] == 2);
    BOOST_TEST(cell.values["ec2.launches|op=RunInstances;"] == 7);
    BOOST_TEST(cell.logs.size() == 4U);
    BOOST_TEST(cell.logs.contains("server-2 WARN"));
}

BOOST_AUTO_TEST_SUITE_END()
