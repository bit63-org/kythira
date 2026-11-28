// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0
#pragma once

/// @file kinesis_request_id.hpp
/// @brief The client request id carried across layers
///        (.kiro/specs/kinesis-independent-layers/ task 17,
///        Requirement 14.2).
///
/// The gateway mints a request id for every call (the `x-amzn-RequestId`
/// the client sees) and hands it to the front end inside the
/// authenticated call. The front end executes the call on one thread, so
/// `scoped_request_id` makes the id that thread's current one for the
/// call's length; every data-layer call made meanwhile sends it in
/// `x-kythira-request-id`, and the data node makes it current again while
/// it serves the call. A log line on any layer can then name the request
/// it belongs to with `current_request_id()`.
///
/// A thread-local rather than a parameter: the data-layer interface
/// (`data_access`) is shared with the co-located path, which needs no id,
/// and threading a context through every query would touch every caller
/// for a value only logs read.

#include <cstddef>
#include <string>
#include <string_view>
#include <utility>

namespace kythira::kinesis {

/// The header a data-layer call carries the request id in.
inline constexpr std::string_view k_request_id_header = "x-kythira-request-id";

/// The longest id taken from a peer; anything longer is cut.
inline constexpr std::size_t k_request_id_max = 128;

namespace request_id_detail {

inline auto current() -> std::string& {
    thread_local std::string id;
    return id;
}

}  // namespace request_id_detail

/// The request this thread is working for, or empty.
[[nodiscard]] inline auto current_request_id() -> const std::string& {
    return request_id_detail::current();
}

/// An id kept to printable ASCII without spaces and cut to
/// `k_request_id_max`: sent, so it is always a valid header value; taken
/// from another node, so a peer's header cannot forge log lines.
[[nodiscard]] inline auto sanitized_request_id(std::string_view raw) -> std::string {
    std::string out;
    for (const char c : raw.substr(0, k_request_id_max)) {
        if (c > ' ' && c < 0x7f) {
            out.push_back(c);
        }
    }
    return out;
}

/// Makes `id` this thread's current request for the scope's length, and
/// puts back the one before (scopes nest: a call made while serving one).
class scoped_request_id {
public:
    explicit scoped_request_id(std::string id)
        : _previous(std::exchange(request_id_detail::current(), std::move(id))) {}
    ~scoped_request_id() { request_id_detail::current() = std::move(_previous); }
    scoped_request_id(const scoped_request_id&) = delete;
    auto operator=(const scoped_request_id&) -> scoped_request_id& = delete;
    scoped_request_id(scoped_request_id&&) = delete;
    auto operator=(scoped_request_id&&) -> scoped_request_id& = delete;

private:
    std::string _previous;
};

/// `message` with ` [request <id>]` appended when this thread works for a
/// request.
[[nodiscard]] inline auto with_request_id(std::string message) -> std::string {
    if (const auto& id = current_request_id(); !id.empty()) {
        message += " [request " + id + "]";
    }
    return message;
}

}  // namespace kythira::kinesis
