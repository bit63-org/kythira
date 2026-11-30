// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file otlp_protobuf_test.cpp
/// @brief .kiro/specs/fleet-cells/ Requirement 10, design "Telemetry": the
///        OTLP/HTTP protobuf encoding of otlp_metrics and otlp_logger
///        records, the exporter choosing it by configuration, and the
///        per-exporter series budget.
///
/// The bodies are read back with a minimal protobuf reader below and
/// checked field by field against opentelemetry-proto v1's field numbers.
/// The byte-exact checks pin the wire format the encoders were verified
/// against with `protoc --decode` and the upstream .proto files.

#include "otlp_test_support.hpp"

#include <raft/otlp_logger.hpp>
#include <raft/otlp_metrics.hpp>
#include <raft/otlp_protobuf.hpp>

#include <bit>
#include <chrono>
#include <cstdint>
#include <iostream>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

using namespace std::chrono_literals;
using otlp_test_support::fast_test_config;
using otlp_test_support::make_recording_poster;
using otlp_test_support::recording_poster_state;
using otlp_test_support::test_resource;
using otlp_test_support::wait_for_calls;

namespace {

// ── A minimal protobuf reader for the checks ─────────────────────────────────

struct field {
    std::uint32_t number = 0;
    std::uint32_t wire_type = 0;
    std::uint64_t value = 0;  // varint or fixed64
    std::string bytes;        // length-delimited
};

auto read_varint(std::string_view& in, std::uint64_t& out) -> bool {
    out = 0;
    for (unsigned shift = 0; shift < 64 && !in.empty(); shift += 7) {
        const auto b = static_cast<std::uint8_t>(in.front());
        in.remove_prefix(1);
        out |= static_cast<std::uint64_t>(b & 0x7FU) << shift;
        if ((b & 0x80U) == 0) {
            return true;
        }
    }
    return false;
}

auto parse(std::string_view in) -> std::vector<field> {
    std::vector<field> out;
    while (!in.empty()) {
        std::uint64_t key = 0;
        if (!read_varint(in, key)) {
            throw std::runtime_error("bad key");
        }
        field f{.number = static_cast<std::uint32_t>(key >> 3U),
                .wire_type = static_cast<std::uint32_t>(key & 7U),
                .value = 0,
                .bytes = {}};
        if (f.wire_type == 0) {
            if (!read_varint(in, f.value)) {
                throw std::runtime_error("bad varint");
            }
        } else if (f.wire_type == 1) {
            if (in.size() < 8) {
                throw std::runtime_error("short fixed64");
            }
            for (unsigned i = 0; i < 8; ++i) {
                f.value |= static_cast<std::uint64_t>(static_cast<std::uint8_t>(in[i])) << (8U * i);
            }
            in.remove_prefix(8);
        } else if (f.wire_type == 2) {
            std::uint64_t len = 0;
            if (!read_varint(in, len) || in.size() < len) {
                throw std::runtime_error("bad length");
            }
            f.bytes = std::string(in.substr(0, len));
            in.remove_prefix(len);
        } else {
            throw std::runtime_error("unexpected wire type");
        }
        out.push_back(std::move(f));
    }
    return out;
}

auto all(const std::vector<field>& fs, std::uint32_t number) -> std::vector<field> {
    std::vector<field> out;
    for (const auto& f : fs) {
        if (f.number == number) {
            out.push_back(f);
        }
    }
    return out;
}

auto one(const std::vector<field>& fs, std::uint32_t number) -> field {
    auto v = all(fs, number);
    if (v.size() != 1) {
        throw std::runtime_error("field " + std::to_string(number) + " appears " +
                                 std::to_string(v.size()) + " times");
    }
    return v.front();
}

// KeyValue list -> map of string values.
auto attributes(const std::vector<field>& fs, std::uint32_t number)
    -> std::map<std::string, std::string> {
    std::map<std::string, std::string> out;
    for (const auto& kv : all(fs, number)) {
        auto parts = parse(kv.bytes);
        out[one(parts, 1).bytes] = one(parse(one(parts, 2).bytes), 1).bytes;
    }
    return out;
}

auto as_double(std::uint64_t v) -> double {
    return std::bit_cast<double>(v);
}

#define CHECK(cond)                                                   \
    do {                                                              \
        if (!(cond)) {                                                \
            std::cerr << "  x " << __LINE__ << ": " << #cond << "\n"; \
            return false;                                             \
        }                                                             \
    } while (false)

// The single ResourceX / ScopeX the encoders emit, and the resource's
// attributes. `items_field` is 2 for both Metric and LogRecord lists.
struct envelope {
    std::map<std::string, std::string> resource;
    std::vector<field> items;
};

auto open_request(const std::string& body) -> envelope {
    auto request = parse(body);
    auto resource_x = parse(one(request, 1).bytes);
    auto resource = parse(one(resource_x, 1).bytes);
    auto scope_x = parse(one(resource_x, 2).bytes);
    return {.resource = attributes(resource, 1), .items = all(scope_x, 2)};
}

// ── Tests ────────────────────────────────────────────────────────────────────

auto test_writer_basics() -> bool {
    std::cout << "Test: protobuf writer primitives\n";
    kythira::otlp_pb::writer w;
    w.uint64_field(1, 150);  // the protobuf spec's own example: 08 96 01
    CHECK(w.bytes() == std::string("\x08\x96\x01", 3));
    kythira::otlp_pb::writer f;
    f.fixed64_field(2, 1);
    CHECK(f.bytes() == std::string("\x11\x01\x00\x00\x00\x00\x00\x00\x00", 9));
    kythira::otlp_pb::writer s;
    s.bytes_field(2, "testing");  // 12 07 74 65 73 74 69 6e 67
    CHECK(s.bytes() == std::string("\x12\x07testing", 9));
    kythira::otlp_pb::writer big;
    big.uint64_field(1, ~std::uint64_t{0});
    CHECK(big.bytes().size() == 11U);  // tag + 10-byte varint
    return true;
}

auto test_resource_and_attribute_bytes_are_pinned() -> bool {
    std::cout << "Test: KeyValue bytes pinned\n";
    auto kv = kythira::otlp_pb::string_kv("a", "b");
    // KeyValue{key: "a", value: AnyValue{string_value: "b"}}
    CHECK(kv.bytes() == std::string("\x0a\x01"
                                    "a"
                                    "\x12\x03\x0a\x01"
                                    "b",
                                    8));
    return true;
}

auto sum_record() -> kythira::otlp_metric_record {
    kythira::otlp_metric_record r;
    r.name = "command_received";
    r.dimensions = {{"node_id", "1"}};
    r.shape = kythira::otlp_metric_shape::sum_delta;
    r.sum_count = 3;
    r.start_time_unix_nano = 1'000;
    r.time_unix_nano = 2'000;
    return r;
}

auto test_metrics_encoding() -> bool {
    std::cout << "Test: metrics request carries sum, histogram and gauge\n";
    auto histogram = sum_record();
    histogram.name = "rpc_latency";
    histogram.shape = kythira::otlp_metric_shape::histogram;
    histogram.histogram_sum_ms = 7.5;
    histogram.histogram_bounds_ms = {1, 10};
    histogram.histogram_bucket_counts = {0, 1, 0};
    auto gauge = sum_record();
    gauge.name = "queue_depth";
    gauge.shape = kythira::otlp_metric_shape::gauge;
    gauge.gauge_value = 42.25;
    gauge.start_time_unix_nano = 0;
    auto none = sum_record();
    none.shape = kythira::otlp_metric_shape::none;
    const std::vector records{sum_record(), histogram, gauge, none};

    auto resource = test_resource();
    const auto body = kythira::otlp_metrics_detail::encode_batch_protobuf(resource, records);
    auto env = open_request(body);
    CHECK(env.resource.at("service.name") == resource.service_name);
    CHECK(env.resource.at("service.instance.id") == resource.service_instance_id);
    CHECK(env.items.size() == 3U);  // `none` is skipped, as in JSON

    // Sum (Metric.sum = 7), delta, monotonic, as_int (sfixed64 = 6).
    auto m0 = parse(env.items[0].bytes);
    CHECK(one(m0, 1).bytes == "command_received");
    auto sum = parse(one(m0, 7).bytes);
    CHECK(one(sum, 2).value == 1U);  // AGGREGATION_TEMPORALITY_DELTA
    CHECK(one(sum, 3).value == 1U);  // is_monotonic
    auto p0 = parse(one(sum, 1).bytes);
    CHECK(one(p0, 2).wire_type == 1U);
    CHECK(one(p0, 2).value == 1'000U);
    CHECK(one(p0, 3).value == 2'000U);
    CHECK(one(p0, 6).wire_type == 1U);
    CHECK(one(p0, 6).value == 3U);
    CHECK(attributes(p0, 7).at("node_id") == "1");

    // Histogram (Metric.histogram = 9): count, sum, packed buckets and bounds.
    auto m1 = parse(env.items[1].bytes);
    CHECK(one(m1, 1).bytes == "rpc_latency");
    auto hist = parse(one(m1, 9).bytes);
    CHECK(one(hist, 2).value == 1U);
    auto p1 = parse(one(hist, 1).bytes);
    CHECK(one(p1, 4).value == 1U);
    CHECK(as_double(one(p1, 5).value) == 7.5);
    const auto buckets = one(p1, 6).bytes;
    CHECK(buckets.size() == 24U);
    CHECK(static_cast<std::uint8_t>(buckets[8]) == 1U);
    const auto bounds = one(p1, 7).bytes;
    CHECK(bounds.size() == 16U);
    std::uint64_t b1 = 0;
    for (unsigned i = 0; i < 8; ++i) {
        b1 |= static_cast<std::uint64_t>(static_cast<std::uint8_t>(bounds[8 + i])) << (8U * i);
    }
    CHECK(as_double(b1) == 10.0);
    CHECK(attributes(p1, 9).at("node_id") == "1");

    // Gauge (Metric.gauge = 5): as_double (4), no start time.
    auto m2 = parse(env.items[2].bytes);
    auto g = parse(one(m2, 5).bytes);
    auto p2 = parse(one(g, 1).bytes);
    CHECK(as_double(one(p2, 4).value) == 42.25);
    CHECK(all(p2, 2).empty());
    return true;
}

auto test_negative_sum_is_twos_complement() -> bool {
    std::cout << "Test: sfixed64 as_int keeps negative counts\n";
    auto r = sum_record();
    r.sum_count = -2;
    const std::vector records{r};
    auto env =
        open_request(kythira::otlp_metrics_detail::encode_batch_protobuf(test_resource(), records));
    auto p = parse(one(parse(one(parse(env.items[0].bytes), 7).bytes), 1).bytes);
    CHECK(static_cast<std::int64_t>(one(p, 6).value) == -2);
    return true;
}

auto test_logs_encoding() -> bool {
    std::cout << "Test: logs request carries LogRecords\n";
    kythira::otlp_log_record r{.time_unix_nano = 5'000,
                               .severity_number = 13,
                               .severity_text = "WARN",
                               .body = "disk slow",
                               .attributes = {{"device", "nvme0"}}};
    const std::vector records{r, r};
    auto env =
        open_request(kythira::otlp_logger_detail::encode_batch_protobuf(test_resource(), records));
    CHECK(env.items.size() == 2U);
    auto log = parse(env.items[0].bytes);
    CHECK(one(log, 1).wire_type == 1U);
    CHECK(one(log, 1).value == 5'000U);
    CHECK(one(log, 2).value == 13U);
    CHECK(one(log, 3).bytes == "WARN");
    CHECK(one(parse(one(log, 5).bytes), 1).bytes == "disk slow");
    CHECK(attributes(log, 6).at("device") == "nvme0");
    return true;
}

auto test_exporter_posts_protobuf_when_configured() -> bool {
    std::cout << "Test: encoding=protobuf posts application/x-protobuf\n";
    auto state = std::make_shared<recording_poster_state>();
    auto cfg = fast_test_config();
    cfg.encoding = kythira::otlp_encoding::protobuf;
    cfg.headers = {{"Authorization", "Bearer x"}};
    kythira::otlp_metrics metrics(cfg, test_resource(), make_recording_poster(state));
    metrics.set_metric_name("command_received");
    metrics.add_one();
    metrics.emit();
    CHECK(wait_for_calls(*state, 1, 2000ms));
    std::lock_guard<std::mutex> lock(state->mu);
    const auto& hdrs = state->headers.back();
    bool type = false;
    bool auth = false;
    for (const auto& [k, v] : hdrs) {
        type = type || (k == "Content-Type" && v == "application/x-protobuf");
        auth = auth || (k == "Authorization" && v == "Bearer x");
    }
    CHECK(type);
    CHECK(auth);
    auto env = open_request(state->bodies.back());
    CHECK(one(parse(env.items.at(0).bytes), 1).bytes == "command_received");
    return true;
}

auto test_exporter_defaults_to_json() -> bool {
    std::cout << "Test: default encoding stays JSON with no Content-Type header\n";
    auto state = std::make_shared<recording_poster_state>();
    kythira::otlp_logger logger(fast_test_config(), test_resource(), kythira::log_level::trace,
                                make_recording_poster(state));
    logger.info("hello");
    CHECK(wait_for_calls(*state, 1, 2000ms));
    std::lock_guard<std::mutex> lock(state->mu);
    for (const auto& [k, v] : state->headers.back()) {
        CHECK(!kythira::otlp_is_content_type_header(k));
    }
    CHECK(state->bodies.back().front() == '{');
    return true;
}

auto test_logger_posts_protobuf_when_configured() -> bool {
    std::cout << "Test: otlp_logger honours encoding=protobuf\n";
    auto state = std::make_shared<recording_poster_state>();
    auto cfg = fast_test_config();
    cfg.encoding = kythira::otlp_encoding::protobuf;
    kythira::otlp_logger logger(cfg, test_resource(), kythira::log_level::trace,
                                make_recording_poster(state));
    logger.warning("disk slow");
    CHECK(wait_for_calls(*state, 1, 2000ms));
    std::lock_guard<std::mutex> lock(state->mu);
    auto env = open_request(state->bodies.back());
    auto log = parse(env.items.at(0).bytes);
    CHECK(one(parse(one(log, 5).bytes), 1).bytes == "disk slow");
    return true;
}

auto test_series_budget() -> bool {
    std::cout << "Test: series beyond max_series are dropped and counted\n";
    auto state = std::make_shared<recording_poster_state>();
    auto cfg = fast_test_config();
    cfg.max_series = 2;
    cfg.max_queue_size = 64;
    kythira::otlp_metrics metrics(cfg, test_resource(), make_recording_poster(state));
    const auto record = [&](std::string_view name, std::string_view dim) {
        metrics.set_metric_name(name);
        metrics.add_dimension("node_id", dim);
        metrics.add_value(1.0);
        metrics.emit();
    };
    record("a", "1");
    record("a", "2");
    record("a", "3");  // third series: over budget
    record("b", "1");  // also over
    record("a", "1");  // admitted series keep flowing
    record("a", "2");
    CHECK(metrics.over_budget_record_count() == 2U);
    CHECK(wait_for_calls(*state, 4, 2000ms));
    std::lock_guard<std::mutex> lock(state->mu);
    CHECK(state->bodies.size() == 4U);
    return true;
}

auto test_content_type_header_match() -> bool {
    std::cout << "Test: Content-Type header names match case-insensitively\n";
    CHECK(kythira::otlp_is_content_type_header("Content-Type"));
    CHECK(kythira::otlp_is_content_type_header("content-type"));
    CHECK(kythira::otlp_is_content_type_header("CONTENT-TYPE"));
    CHECK(!kythira::otlp_is_content_type_header("Content-Length"));
    CHECK(!kythira::otlp_is_content_type_header("Content-Typ"));
    return true;
}

}  // namespace

auto main() -> int {
    int failed = 0;
    for (auto* test : {&test_writer_basics, &test_resource_and_attribute_bytes_are_pinned,
                       &test_metrics_encoding, &test_negative_sum_is_twos_complement,
                       &test_logs_encoding, &test_exporter_posts_protobuf_when_configured,
                       &test_exporter_defaults_to_json, &test_logger_posts_protobuf_when_configured,
                       &test_series_budget, &test_content_type_header_match}) {
        try {
            if (!test()) {
                ++failed;
            }
        } catch (const std::exception& e) {
            std::cerr << "  x threw: " << e.what() << "\n";
            ++failed;
        }
    }
    std::cout << (failed == 0 ? "All tests passed\n" : "FAILED\n");
    return failed == 0 ? 0 : 1;
}
