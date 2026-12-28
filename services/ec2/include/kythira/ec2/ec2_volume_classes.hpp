// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_volume_classes.hpp
/// @brief Which block backend serves each volume class
///        (`.kiro/specs/khold-block-service/` task 21, Requirement 18.3).
///
/// The operator chooses each class's backend: `hold` (antikythera's hold,
/// through the volume master) or `khold`. The default stays `hold` for
/// both classes until khold reaches parity (Requirement 19). ec2_node reads
/// it from `EC2_VOLUME_BACKENDS`, `class=backend,...`, with classes
/// `general` (gp2, gp3) and `provisioned` (io1, io2):
///
///     EC2_VOLUME_BACKENDS=general=khold,provisioned=hold
///
/// ec2_volume_router.hpp routes the volume service's calls by it.

#include <cstdint>
#include <optional>
#include <string_view>

namespace kythira::ec2 {

enum class volume_backend_kind : std::uint8_t {
    hold = 0,
    khold = 1,
};

[[nodiscard]] constexpr auto volume_backend_name(volume_backend_kind k) noexcept
    -> std::string_view {
    return k == volume_backend_kind::khold ? "khold" : "hold";
}

/// Each class's backend.
struct volume_backend_classes {
    volume_backend_kind _general = volume_backend_kind::hold;
    volume_backend_kind _provisioned = volume_backend_kind::hold;

    [[nodiscard]] constexpr auto of(bool provisioned) const noexcept -> volume_backend_kind {
        return provisioned ? _provisioned : _general;
    }
    [[nodiscard]] constexpr auto uses(volume_backend_kind k) const noexcept -> bool {
        return _general == k || _provisioned == k;
    }
    friend constexpr auto operator==(const volume_backend_classes&, const volume_backend_classes&)
        -> bool = default;
};

/// `class=backend,...`; a class not named keeps `hold`. Nothing when
/// malformed, or a class is unknown or named twice.
[[nodiscard]] inline auto parse_volume_backends(std::string_view v)
    -> std::optional<volume_backend_classes> {
    volume_backend_classes out;
    bool general = false;
    bool provisioned = false;
    while (!v.empty()) {
        const auto comma = v.find(',');
        const auto item = v.substr(0, comma);
        const auto eq = item.find('=');
        if (eq == std::string_view::npos) {
            return std::nullopt;
        }
        const auto cls = item.substr(0, eq);
        const auto name = item.substr(eq + 1);
        volume_backend_kind kind{};
        if (name == "hold") {
            kind = volume_backend_kind::hold;
        } else if (name == "khold") {
            kind = volume_backend_kind::khold;
        } else {
            return std::nullopt;
        }
        if (cls == "general" && !general) {
            general = true;
            out._general = kind;
        } else if (cls == "provisioned" && !provisioned) {
            provisioned = true;
            out._provisioned = kind;
        } else {
            return std::nullopt;
        }
        v = comma == std::string_view::npos ? std::string_view() : v.substr(comma + 1);
        if (comma != std::string_view::npos && v.empty()) {
            return std::nullopt;  // a trailing comma
        }
    }
    return out;
}

}  // namespace kythira::ec2
