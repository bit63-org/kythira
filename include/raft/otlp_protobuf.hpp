// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file otlp_protobuf.hpp
/// @brief The protobuf wire writer behind OTLP/HTTP protobuf encoding
///        (`application/x-protobuf`), used by `otlp_metrics` and
///        `otlp_logger` beside their JSON encoders. See
///        .kiro/specs/fleet-cells/ Requirement 10 and design "Telemetry".
///
/// OTLP/JSON spells every 64-bit integer as a decimal string and every
/// field name in full; at fleet scale (helm and boards exporting every 30 s
/// to per-cell collectors) the binary encoding is several times smaller and
/// cheaper to produce and parse. The collector accepts either on the same
/// port, chosen by Content-Type.
///
/// This writes the protobuf wire format directly for the handful of OTLP
/// messages kythira emits, instead of linking generated code: the encoders
/// are pure functions of the records, need no protobuf runtime (so they work
/// in builds without `KYTHIRA_HAS_PROTOBUF`), and the field numbers below
/// are the stable ones from opentelemetry-proto v1
/// (opentelemetry/proto/{collector,common,resource,metrics,logs}/v1).
/// tests/otlp_protobuf_test.cpp pins the bytes; they were checked once with
/// `protoc --decode` against the upstream .proto files.

#include <raft/otlp_exporter.hpp>

#include <bit>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira {

inline constexpr std::string_view otlp_protobuf_content_type = otlp_protobuf_content_type_value;

namespace otlp_pb {

// Wire types (protobuf encoding spec).
inline constexpr std::uint32_t wire_varint = 0;
inline constexpr std::uint32_t wire_fixed64 = 1;
inline constexpr std::uint32_t wire_len = 2;

/// Appends protobuf fields to a byte string. Submessages are built in their
/// own writer and appended with `message()`, which prefixes their length.
class writer {
public:
    auto varint(std::uint64_t v) -> void {
        while (v >= 0x80U) {
            _out.push_back(static_cast<char>((v & 0x7FU) | 0x80U));
            v >>= 7U;
        }
        _out.push_back(static_cast<char>(v));
    }

    auto tag(std::uint32_t field, std::uint32_t wire_type) -> void {
        varint((static_cast<std::uint64_t>(field) << 3U) | wire_type);
    }

    auto raw_fixed64(std::uint64_t v) -> void {
        for (unsigned i = 0; i < 8; ++i) {
            _out.push_back(static_cast<char>((v >> (8U * i)) & 0xFFU));
        }
    }

    auto uint64_field(std::uint32_t field, std::uint64_t v) -> void {
        tag(field, wire_varint);
        varint(v);
    }

    auto fixed64_field(std::uint32_t field, std::uint64_t v) -> void {
        tag(field, wire_fixed64);
        raw_fixed64(v);
    }

    auto double_field(std::uint32_t field, double v) -> void {
        fixed64_field(field, std::bit_cast<std::uint64_t>(v));
    }

    auto bytes_field(std::uint32_t field, std::string_view v) -> void {
        tag(field, wire_len);
        varint(v.size());
        _out.append(v);
    }

    auto message(std::uint32_t field, const writer& sub) -> void { bytes_field(field, sub._out); }

    // Packed repeated fixed64 / double (proto3 packs scalars by default).
    auto packed_fixed64(std::uint32_t field, std::span<const std::uint64_t> values) -> void {
        writer body;
        for (auto v : values) {
            body.raw_fixed64(v);
        }
        message(field, body);
    }

    auto packed_double(std::uint32_t field, std::span<const double> values) -> void {
        writer body;
        for (auto v : values) {
            body.raw_fixed64(std::bit_cast<std::uint64_t>(v));
        }
        message(field, body);
    }

    [[nodiscard]] auto bytes() const& -> const std::string& { return _out; }
    [[nodiscard]] auto bytes() && -> std::string { return std::move(_out); }

private:
    std::string _out;
};

// ── opentelemetry.proto.common.v1 / resource.v1 ──────────────────────────────

// AnyValue { string string_value = 1; }
// KeyValue { string key = 1; AnyValue value = 2; }
inline auto string_kv(std::string_view key, std::string_view value) -> writer {
    writer any;
    any.bytes_field(1, value);
    writer kv;
    kv.bytes_field(1, key);
    kv.message(2, any);
    return kv;
}

inline auto put_attributes(writer& w, std::uint32_t field,
                           const std::vector<std::pair<std::string, std::string>>& attributes)
    -> void {
    for (const auto& [key, value] : attributes) {
        w.message(field, string_kv(key, value));
    }
}

// Resource { repeated KeyValue attributes = 1; }, in the same order as
// otlp_resource::to_json().
inline auto resource(const otlp_resource& r) -> writer {
    writer w;
    w.message(1, string_kv("service.name", r.service_name));
    w.message(1, string_kv("service.instance.id", r.service_instance_id));
    if (r.service_namespace) {
        w.message(1, string_kv("service.namespace", *r.service_namespace));
    }
    put_attributes(w, 1, r.extra_attributes);
    return w;
}

// AggregationTemporality
inline constexpr std::uint64_t aggregation_temporality_delta = 1;

}  // namespace otlp_pb

}  // namespace kythira
