// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file wipe_json.hpp
/// @brief A wipe report's JSON form and its encoder, apart from the
///        registry (task 12c).
///
/// The wipe image sends what `wipe_wire.hpp` decodes; the image's init
/// includes nothing of Raft (as `discovery_report.hpp` keeps the
/// discovery report apart), so the shared parts live here.

#include <kythira/metal/discovery_report.hpp>
#include <kythira/metal/wipe_report.hpp>

#include <boost/json.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace kythira::metal {

/// The largest wipe report the boot surface and the data layer read: 256
/// drives with their longest serials and details fit well inside it.
inline constexpr std::size_t max_wipe_body = std::size_t{256} << 10U;

/// A report and the wipe step it finishes.
struct wipe_submission {
    std::uint64_t host_id = 0;
    std::uint64_t seq = 0;
    bytes token;
    wipe_report report;

    friend auto operator==(const wipe_submission&, const wipe_submission&) -> bool = default;
};

namespace wipe_detail {

/// `text` as bytes when it is exactly `size` bytes of hex, else nothing.
[[nodiscard]] inline auto unhex(std::string_view text, std::size_t size) -> std::optional<bytes> {
    if (text.size() != size * 2) {
        return std::nullopt;
    }
    const auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') {
            return c - '0';
        }
        if (c >= 'a' && c <= 'f') {
            return c - 'a' + 10;
        }
        if (c >= 'A' && c <= 'F') {
            return c - 'A' + 10;
        }
        return -1;
    };
    bytes out(size);
    for (std::size_t i = 0; i < size; ++i) {
        const int hi = nibble(text[2 * i]);
        const int lo = nibble(text[(2 * i) + 1]);
        if (hi < 0 || lo < 0) {
            return std::nullopt;
        }
        out[i] = static_cast<std::uint8_t>((hi << 4) | lo);
    }
    return out;
}

}  // namespace wipe_detail

[[nodiscard]] inline auto encode_wipe_json(const wipe_submission& s) -> std::string {
    namespace json = boost::json;
    json::array drives;
    for (const auto& d : s.report.drives) {
        drives.push_back(json::object{{"Serial", d.serial},
                                      {"KeyDestroyed", d.key_destroyed},
                                      {"Method", to_string(d.method)},
                                      {"Sanitized", d.sanitized},
                                      {"Detail", d.detail}});
    }
    return json::serialize(json::object{{"HostId", s.host_id},
                                        {"Seq", s.seq},
                                        {"Token", discovery_detail::hex(s.token)},
                                        {"TpmCleared", s.report.tpm_cleared},
                                        {"Drives", std::move(drives)}});
}

}  // namespace kythira::metal
