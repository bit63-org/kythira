// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file otlp_traces.hpp
/// @brief The span sink that exports over OTLP/HTTP JSON to `/v1/traces`
///        (trace_context.hpp), on the batching exporter the OTLP logs and
///        metrics use (otlp_exporter.hpp): a span is queued on the request
///        thread and sent from the exporter's own.

#include <raft/otlp_exporter.hpp>
#include <raft/trace_context.hpp>

#include <boost/json.hpp>

#include <memory>
#include <span>
#include <string>
#include <utility>

namespace kythira::tracing {

inline constexpr std::string_view k_otlp_traces_path = "/v1/traces";

[[nodiscard]] inline auto span_to_json(const span_record& s) -> boost::json::object {
    boost::json::object o{
        {"traceId", s.trace_id},
        {"spanId", s.span_id},
        {"name", s.name},
        {"kind", static_cast<int>(s.kind)},
        {"startTimeUnixNano", std::to_string(s.start_unix_nanos)},
        {"endTimeUnixNano", std::to_string(s.end_unix_nanos)},
        {"attributes", otlp_attributes_array(s.attributes)},
    };
    if (!s.parent_span_id.empty()) {
        o["parentSpanId"] = s.parent_span_id;
    }
    // STATUS_CODE_OK is 1, STATUS_CODE_ERROR 2.
    boost::json::object status{{"code", s.error ? 2 : 1}};
    if (!s.status_message.empty()) {
        status["message"] = s.status_message;
    }
    o["status"] = std::move(status);
    return o;
}

/// One ExportTraceServiceRequest, OTLP/JSON.
[[nodiscard]] inline auto encode_spans(const otlp_resource& resource,
                                       std::span<const span_record> spans) -> boost::json::object {
    boost::json::array out;
    out.reserve(spans.size());
    for (const auto& s : spans) {
        out.push_back(span_to_json(s));
    }
    return boost::json::object{
        {"resourceSpans",
         boost::json::array{boost::json::object{
             {"resource", resource.to_json()},
             {"scopeSpans", boost::json::array{boost::json::object{
                                {"scope", boost::json::object{{"name", "kythira"}}},
                                {"spans", std::move(out)}}}}}}}};
}

/// A sink that sends to `config.endpoint_base_url` + `/v1/traces`. The
/// exporter lives as long as any copy of the sink.
[[nodiscard]] inline auto make_otlp_span_sink(otlp_export_config config, otlp_resource resource,
                                              http_poster_fn poster = real_http_poster())
    -> span_sink {
    // JSON only: the protobuf encoders cover logs and metrics.
    config.encoding = otlp_encoding::json;
    auto exporter = std::make_shared<otlp_http_batch_exporter<span_record>>(
        std::move(config), std::move(resource), std::string(k_otlp_traces_path),
        otlp_encode_fn<span_record>{[](const otlp_resource& r, std::span<const span_record> s) {
            return encode_spans(r, s);
        }},
        std::move(poster));
    return [exporter](span_record s) { exporter->push(std::move(s)); };
}

}  // namespace kythira::tracing
