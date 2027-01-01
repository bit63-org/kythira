// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file trace_context.hpp
/// @brief Distributed trace spans across a service's layers: the W3C
///        `traceparent` header, the span a thread is working in, and the
///        span records a service hands to an exporter
///        (.kiro/specs/kinesis-independent-layers/ task 17,
///        Requirement 14.2).
///
/// A service sets one process-wide sink (`set_span_sink`) when tracing is
/// configured; `otlp_traces.hpp` makes one that sends OTLP/HTTP. Every
/// `scoped_span` then becomes this thread's current span for its scope,
/// and a call to another node made meanwhile sends
/// `current_traceparent()`, so the next layer's span is its child. With no
/// sink a `scoped_span` does nothing: no ids, no clock reads, no header.
///
/// Nothing here opens a socket or needs cpp-httplib, so a service's request
/// path can use it in every build.

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <random>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::tracing {

/// The header (W3C Trace Context) a call to another node carries.
inline constexpr std::string_view k_traceparent_header = "traceparent";

/// A trace id (32 lowercase hex) and the span id (16) within it.
struct trace_context {
    std::string trace_id;
    std::string span_id;
    bool sampled = true;
};

namespace detail {

[[nodiscard]] inline auto is_lower_hex_digit(char c) -> bool {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
}

[[nodiscard]] inline auto is_lower_hex(std::string_view s) -> bool {
    return std::all_of(s.begin(), s.end(), is_lower_hex_digit);
}

[[nodiscard]] inline auto all_zero(std::string_view s) -> bool {
    return s.find_first_not_of('0') == std::string_view::npos;
}

[[nodiscard]] inline auto random_hex(std::size_t digits) -> std::string {
    thread_local std::mt19937_64 gen{
        std::random_device{}() ^
        static_cast<std::uint64_t>(std::chrono::steady_clock::now().time_since_epoch().count())};
    static constexpr std::array<char, 16> k_hex = {'0', '1', '2', '3', '4', '5', '6', '7',
                                                   '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'};
    std::string out;
    out.reserve(digits);
    while (out.size() < digits) {
        auto v = gen();
        for (int i = 0; i < 16 && out.size() < digits; ++i) {
            out.push_back(k_hex[v & 0xfU]);
            v >>= 4U;
        }
    }
    if (all_zero(out)) {
        out.back() = '1';  // an all-zero id is invalid
    }
    return out;
}

inline auto current() -> std::optional<trace_context>& {
    thread_local std::optional<trace_context> ctx;
    return ctx;
}

}  // namespace detail

/// `00-<trace>-<span>-<flags>`, or nullopt for anything else (a bad
/// header starts a new trace rather than failing the call).
[[nodiscard]] inline auto parse_traceparent(std::string_view v) -> std::optional<trace_context> {
    if (v.size() != 55 || v[2] != '-' || v[35] != '-' || v[52] != '-') {
        return std::nullopt;
    }
    const auto version = v.substr(0, 2);
    const auto trace = v.substr(3, 32);
    const auto span = v.substr(36, 16);
    const auto flags = v.substr(53, 2);
    if (version != "00" || !detail::is_lower_hex(trace) || !detail::is_lower_hex(span) ||
        !detail::is_lower_hex(flags) || detail::all_zero(trace) || detail::all_zero(span)) {
        return std::nullopt;
    }
    const auto f = static_cast<unsigned>(std::stoul(std::string(flags), nullptr, 16));
    return trace_context{std::string(trace), std::string(span), (f & 1U) != 0};
}

[[nodiscard]] inline auto to_traceparent(const trace_context& c) -> std::string {
    return "00-" + c.trace_id + "-" + c.span_id + (c.sampled ? "-01" : "-00");
}

/// OpenTelemetry's span kinds, by their OTLP numbers.
enum class span_kind : std::uint8_t {
    internal = 1,
    server = 2,
    client = 3
};

/// One finished span.
struct span_record {
    std::string trace_id;
    std::string span_id;
    std::string parent_span_id;  ///< empty for a trace's root
    std::string name;
    span_kind kind = span_kind::internal;
    std::uint64_t start_unix_nanos = 0;
    std::uint64_t end_unix_nanos = 0;
    std::vector<std::pair<std::string, std::string>> attributes;
    bool error = false;
    std::string status_message;
};

using span_sink = std::function<void(span_record)>;

namespace detail {

struct sink_holder {
    std::mutex mu;
    std::shared_ptr<const span_sink> sink;
};

inline auto sink_slot() -> sink_holder& {
    static sink_holder slot;
    return slot;
}

[[nodiscard]] inline auto load_sink() -> std::shared_ptr<const span_sink> {
    auto& h = sink_slot();
    const std::scoped_lock lock(h.mu);
    return h.sink;
}

[[nodiscard]] inline auto unix_nanos() -> std::uint64_t {
    return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
                                          std::chrono::system_clock::now().time_since_epoch())
                                          .count());
}

}  // namespace detail

/// Installs (or, with an empty function, removes) the process's sink.
inline void set_span_sink(span_sink sink) {
    std::shared_ptr<const span_sink> next =
        sink ? std::make_shared<const span_sink>(std::move(sink)) : nullptr;
    auto& h = detail::sink_slot();
    const std::scoped_lock lock(h.mu);
    h.sink = std::move(next);
}

[[nodiscard]] inline auto tracing_on() -> bool {
    return detail::load_sink() != nullptr;
}

/// The span this thread works in, if any.
[[nodiscard]] inline auto current_context() -> const std::optional<trace_context>& {
    return detail::current();
}

/// The header value for a call made now, or empty outside any span.
[[nodiscard]] inline auto current_traceparent() -> std::string {
    const auto& c = detail::current();
    return c ? to_traceparent(*c) : std::string();
}

/// A span for the scope's length: this thread's current one meanwhile (the
/// one before is put back), recorded to the sink when it ends. Its parent
/// is `parent` when given (a caller's traceparent), else the thread's
/// current span; without either it starts a trace.
class scoped_span {
public:
    scoped_span(std::string name, span_kind kind,
                std::optional<trace_context> parent = std::nullopt)
        : _sink(detail::load_sink()) {
        if (!_sink) {
            return;
        }
        if (!parent) {
            parent = detail::current();
        }
        _record.name = std::move(name);
        _record.kind = kind;
        _record.start_unix_nanos = detail::unix_nanos();
        if (parent) {
            _record.trace_id = parent->trace_id;
            _record.parent_span_id = parent->span_id;
        } else {
            _record.trace_id = detail::random_hex(32);
        }
        _record.span_id = detail::random_hex(16);
        _previous = std::exchange(detail::current(),
                                  trace_context{_record.trace_id, _record.span_id, true});
    }

    ~scoped_span() {
        if (!_sink) {
            return;
        }
        detail::current() = std::move(_previous);
        _record.end_unix_nanos = detail::unix_nanos();
        try {
            (*_sink)(std::move(_record));
        } catch (...) {  // NOLINT(bugprone-empty-catch): a span never fails a call
        }
    }

    scoped_span(const scoped_span&) = delete;
    auto operator=(const scoped_span&) -> scoped_span& = delete;
    scoped_span(scoped_span&&) = delete;
    auto operator=(scoped_span&&) -> scoped_span& = delete;

    [[nodiscard]] auto recording() const -> bool { return _sink != nullptr; }

    void set_attribute(std::string key, std::string value) {
        if (_sink) {
            _record.attributes.emplace_back(std::move(key), std::move(value));
        }
    }

    void set_error(std::string message) {
        if (_sink) {
            _record.error = true;
            _record.status_message = std::move(message);
        }
    }

    [[nodiscard]] auto trace_id() const -> const std::string& { return _record.trace_id; }
    [[nodiscard]] auto span_id() const -> const std::string& { return _record.span_id; }

private:
    std::shared_ptr<const span_sink> _sink;
    span_record _record;
    std::optional<trace_context> _previous;
};

}  // namespace kythira::tracing
