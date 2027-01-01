// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// Traces across the Kinesis layers (.kiro/specs/kinesis-independent-layers/
/// task 17, Requirement 14.2): the W3C traceparent a call between layers
/// carries, spans nesting on a thread and continuing a caller's trace, no
/// work at all with tracing off, and the OTLP/JSON a collector receives.

#define BOOST_TEST_MODULE kinesis_tracing_test
#include <boost/test/unit_test.hpp>

#include <kythira/kinesis/kinesis_gateway.hpp>

#include <raft/otlp_traces.hpp>
#include <raft/trace_context.hpp>

#include <boost/json.hpp>

#include <mutex>
#include <string>
#include <vector>

namespace tracing = kythira::tracing;

namespace {

/// Installs a sink that keeps every span, and removes it after.
struct capture {
    std::mutex mu;
    std::vector<tracing::span_record> spans;
    capture() {
        tracing::set_span_sink([this](tracing::span_record s) {
            const std::scoped_lock lock(mu);
            spans.push_back(std::move(s));
        });
    }
    ~capture() { tracing::set_span_sink({}); }
    capture(const capture&) = delete;
    auto operator=(const capture&) -> capture& = delete;
};

}  // namespace

BOOST_AUTO_TEST_CASE(a_traceparent_round_trips_and_a_bad_one_is_refused) {
    const auto c =
        tracing::parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01");
    BOOST_REQUIRE(c.has_value());
    BOOST_TEST(c->trace_id == "4bf92f3577b34da6a3ce929d0e0e4736");
    BOOST_TEST(c->span_id == "00f067aa0ba902b7");
    BOOST_TEST(c->sampled);
    BOOST_TEST(tracing::to_traceparent(*c) ==
               "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01");
    for (const char* bad : {"", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7",
                            "01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
                            "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
                            "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
                            "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01"}) {
        BOOST_TEST(!tracing::parse_traceparent(bad).has_value(), bad);
    }
}

BOOST_AUTO_TEST_CASE(with_tracing_off_a_span_does_nothing) {
    tracing::set_span_sink({});
    {
        tracing::scoped_span s("x", tracing::span_kind::server);
        BOOST_TEST(!s.recording());
        BOOST_TEST(tracing::current_traceparent().empty());
    }
    BOOST_TEST(!tracing::current_context().has_value());
}

BOOST_AUTO_TEST_CASE(spans_nest_and_continue_the_callers_trace) {
    capture cap;
    std::string outgoing;
    {
        // The gateway's span, a child of the client's.
        const auto client =
            tracing::parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01");
        tracing::scoped_span gw("Kinesis.PutRecord", tracing::span_kind::server, client);
        gw.set_attribute("kythira.layer", "gateway");
        {
            // The front end's execute span: current span's child.
            tracing::scoped_span fe("Kinesis.PutRecord execute", tracing::span_kind::internal);
            outgoing = tracing::current_traceparent();
            BOOST_TEST(outgoing.find(fe.span_id()) != std::string::npos);
        }
        // Back in the gateway's span.
        BOOST_TEST(tracing::current_traceparent().find(gw.span_id()) != std::string::npos);
    }
    BOOST_TEST(!tracing::current_context().has_value());
    {
        // The data node, in another process: its span is the child of the
        // header the front end sent.
        tracing::scoped_span dn("kinesis.data_api propose", tracing::span_kind::server,
                                tracing::parse_traceparent(outgoing));
        dn.set_error("data-layer status 503");
    }
    BOOST_REQUIRE_EQUAL(cap.spans.size(), 3U);
    const auto& fe = cap.spans[0];
    const auto& gw = cap.spans[1];
    const auto& dn = cap.spans[2];
    BOOST_TEST(gw.trace_id == "4bf92f3577b34da6a3ce929d0e0e4736");
    BOOST_TEST(gw.parent_span_id == "00f067aa0ba902b7");
    BOOST_TEST(fe.trace_id == gw.trace_id);
    BOOST_TEST(fe.parent_span_id == gw.span_id);
    BOOST_TEST(dn.trace_id == gw.trace_id);
    BOOST_TEST(dn.parent_span_id == fe.span_id);
    BOOST_TEST(dn.error);
    BOOST_TEST(gw.end_unix_nanos >= fe.end_unix_nanos);
    BOOST_TEST(fe.start_unix_nanos >= gw.start_unix_nanos);

    // A call with no traceparent starts a trace of its own.
    {
        tracing::scoped_span root("Kinesis.ListStreams", tracing::span_kind::server);
        BOOST_TEST(root.recording());
    }
    BOOST_TEST(cap.spans.back().parent_span_id.empty());
    BOOST_TEST(cap.spans.back().trace_id.size() == 32U);
    BOOST_TEST(cap.spans.back().trace_id != gw.trace_id);
}

BOOST_AUTO_TEST_CASE(the_gateway_names_the_span_after_the_operation) {
    using kythira::kinesis::gateway_detail::span_name;
    BOOST_TEST(span_name("Kinesis_20131202.PutRecord") == "Kinesis.PutRecord");
    BOOST_TEST(span_name("") == "Kinesis");
    BOOST_TEST(span_name("Kinesis_20131202.") == "Kinesis");
}

BOOST_AUTO_TEST_CASE(spans_are_exported_as_otlp_json_to_v1_traces) {
    std::mutex mu;
    std::vector<std::pair<std::string, std::string>> posts;
    kythira::otlp_export_config cfg;
    cfg.endpoint_base_url = "http://collector:4318";
    cfg.flush_interval = std::chrono::milliseconds{20};
    kythira::otlp_resource res;
    res.service_name = "kythira-kinesis";
    res.service_instance_id = "7";
    {
        auto sink = tracing::make_otlp_span_sink(
            cfg, res,
            [&](std::string_view, std::string_view path, const auto&, std::string_view body,
                std::chrono::milliseconds) {
                const std::scoped_lock lock(mu);
                posts.emplace_back(std::string(path), std::string(body));
                return kythira::http_post_result{.ok = true, .status = 200};
            });
        tracing::span_record s;
        s.trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
        s.span_id = "00f067aa0ba902b7";
        s.parent_span_id = "1111111111111111";
        s.name = "Kinesis.PutRecord";
        s.kind = tracing::span_kind::server;
        s.start_unix_nanos = 1000;
        s.end_unix_nanos = 2000;
        s.attributes = {{"kythira.layer", "gateway"}};
        sink(s);
    }  // the last copy goes: the exporter sends what it holds
    const std::scoped_lock lock(mu);
    BOOST_REQUIRE_EQUAL(posts.size(), 1U);
    BOOST_TEST(posts[0].first == "/v1/traces");
    const auto j = boost::json::parse(posts[0].second).as_object();
    const auto& rs = j.at("resourceSpans").as_array().at(0).as_object();
    const auto& span =
        rs.at("scopeSpans").as_array().at(0).as_object().at("spans").as_array().at(0).as_object();
    BOOST_TEST(span.at("traceId").as_string() == "4bf92f3577b34da6a3ce929d0e0e4736");
    BOOST_TEST(span.at("parentSpanId").as_string() == "1111111111111111");
    BOOST_TEST(span.at("kind").as_int64() == 2);
    BOOST_TEST(span.at("startTimeUnixNano").as_string() == "1000");
    BOOST_TEST(span.at("status").as_object().at("code").as_int64() == 1);
    BOOST_TEST(boost::json::serialize(rs.at("resource")).find("kythira-kinesis") !=
               std::string::npos);
}
