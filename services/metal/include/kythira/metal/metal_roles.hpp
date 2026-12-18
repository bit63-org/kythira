// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file metal_roles.hpp
/// @brief The metal module's layers on one node: `KYTHIRA_METAL_ROLES`, what
///        each set may run, and the start-time check
///        (.kiro/specs/metal-host-lifecycle/ task 1, Requirements 15.1,
///        15.2 and 15.4).
///
/// A node runs a non-empty subset of four roles:
///
/// | Metal role  | runs                                                       |
/// |-------------|------------------------------------------------------------|
/// | `gateway`   | HTTPS framing, limits and SigV4 for the admin API          |
/// | `front_end` | the `metal:` action table, validation, client tokens       |
/// | `data`      | the host registry's Raft groups and the leader workers     |
/// | `boot`      | the LAN-side boot layer: proxyDHCP, TFTP, boot HTTPS, power |
///
/// Unset, a node runs all four (Requirement 15.1).
///
/// The set is a `kythira::layers::role_set`, so layer identities and
/// `/healthz` carry it like every other service's. The shared core has four
/// role bits; `gateway`, `front_end` and `data` are the shared ones, and
/// `boot` takes the fourth bit, which other services call `segments`, since
/// metal has no segment layer. A boot node's certificate therefore reads
/// `kythira://metal/<cluster>/<node>?roles=segments`, and
/// `metal_role_names` prints it back as `boot` for operators.

#include <raft/layer_roles.hpp>

#include <array>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>

namespace kythira::metal {

using kythira::layers::role;
using kythira::layers::role_set;

/// The shared role bit each metal role uses.
inline constexpr role gateway_role = role::gateway;
inline constexpr role front_end_role = role::front_end;
inline constexpr role data_role = role::data;
inline constexpr role boot_role = role::segments;

/// The service name in a metal node's layer identity.
inline constexpr std::string_view metal_layer_service = "metal";

/// The environment variable that names a node's roles.
inline constexpr std::string_view metal_roles_variable = "KYTHIRA_METAL_ROLES";

/// Metal roles in the order they print.
inline constexpr std::array<role, 4> every_metal_role = {gateway_role, front_end_role, data_role,
                                                         boot_role};

/// Every metal role: what a co-located node runs.
[[nodiscard]] constexpr auto all_metal_roles() noexcept -> role_set {
    return role_set{gateway_role, front_end_role, data_role, boot_role};
}

/// The metal name of a shared role bit.
[[nodiscard]] constexpr auto metal_role_name(role r) noexcept -> std::string_view {
    switch (r) {
        case role::gateway:
            return "gateway";
        case role::front_end:
            return "front_end";
        case role::data:
            return "data";
        case role::segments:
            return "boot";
        case role::delivery:   // SNS's alone; this service has no delivery layer
        case role::migration:  // Redis's alone
            return "";
    }
    return "";
}

/// "gateway,front_end,data,boot" order, metal names; empty for the empty set.
[[nodiscard]] inline auto metal_role_names(role_set roles) -> std::string {
    std::string out;
    for (const auto r : every_metal_role) {
        if (roles.has(r)) {
            if (!out.empty()) {
                out.push_back(',');
            }
            out.append(metal_role_name(r));
        }
    }
    return out;
}

/// Parses `KYTHIRA_METAL_ROLES`: `,`-separated metal role names, blanks
/// ignored. Throws `std::invalid_argument` naming an unknown or repeated
/// role, an empty element, or a value that names none.
[[nodiscard]] inline auto parse_metal_roles(std::string_view text) -> role_set {
    role_set out;
    std::string name;
    const auto take = [&] {
        if (name.empty()) {
            throw std::invalid_argument(
                "KYTHIRA_METAL_ROLES has an empty element (expected gateway, front_end, data or "
                "boot)");
        }
        std::optional<role> r;
        for (const auto candidate : every_metal_role) {
            if (metal_role_name(candidate) == name) {
                r = candidate;
            }
        }
        if (!r) {
            throw std::invalid_argument("KYTHIRA_METAL_ROLES: unknown role \"" + name +
                                        "\" (expected gateway, front_end, data or boot)");
        }
        if (out.has(*r)) {
            throw std::invalid_argument("KYTHIRA_METAL_ROLES: role \"" + name +
                                        "\" is listed twice");
        }
        out.add(*r);
        name.clear();
    };
    bool any = false;
    for (const char ch : text) {
        if (ch == ' ' || ch == '\t') {
            continue;
        }
        any = true;
        if (ch == ',') {
            take();
        } else {
            name.push_back(ch);
        }
    }
    if (!any) {
        throw std::invalid_argument(
            "KYTHIRA_METAL_ROLES is set but names no role (gateway, front_end, data, boot; unset "
            "runs all four)");
    }
    take();
    return out;
}

/// The node's roles from the variable's value: every role when unset
/// (`nullptr`), else `parse_metal_roles`.
[[nodiscard]] inline auto metal_roles_from_env(const char* value) -> role_set {
    return value == nullptr ? all_metal_roles() : parse_metal_roles(value);
}

/// What each layer may run on a node with `roles`. The module asks these
/// rather than testing bits, so the rules live here.
struct metal_role_plan {
    role_set roles = all_metal_roles();

    [[nodiscard]] constexpr auto runs_gateway() const noexcept -> bool {
        return roles.has(gateway_role);
    }
    [[nodiscard]] constexpr auto runs_front_end() const noexcept -> bool {
        return roles.has(front_end_role);
    }
    [[nodiscard]] constexpr auto runs_data() const noexcept -> bool { return roles.has(data_role); }
    /// proxyDHCP, TFTP, the boot HTTPS surface and the power drivers
    /// (Requirement 15.2). A boot node holds no registry state.
    [[nodiscard]] constexpr auto runs_boot() const noexcept -> bool { return roles.has(boot_role); }
    /// The gateway hands authenticated calls to front ends on other nodes.
    [[nodiscard]] constexpr auto relays_to_front_ends() const noexcept -> bool {
        return runs_gateway() && !runs_front_end();
    }
    /// The front end reads and proposes through data members elsewhere.
    [[nodiscard]] constexpr auto uses_remote_data() const noexcept -> bool {
        return runs_front_end() && !runs_data();
    }
    /// The boot layer dials the data layer out over mTLS from the LAN, as
    /// it always does when no data replica is local (design "Overview").
    [[nodiscard]] constexpr auto boot_dials_data() const noexcept -> bool {
        return runs_boot() && !runs_data();
    }
    [[nodiscard]] constexpr auto co_located() const noexcept -> bool {
        return roles == all_metal_roles();
    }
};

/// The settings the start-time check looks at, filled from the node's
/// configuration.
struct metal_role_inputs {
    role_set roles = all_metal_roles();
    /// Front-end nodes a gateway-only node relays to.
    bool has_front_end_backends = false;
    /// Data-layer members a front end or boot node without the data role
    /// reaches.
    bool has_data_urls = false;
    /// A peer listener with client certificates: what layers on different
    /// hosts talk over.
    bool has_peer_tls = false;
};

/// Why `in.roles` cannot run with these settings, or `nullopt`. The node
/// stops at start with the text.
[[nodiscard]] inline auto check_metal_roles(const metal_role_inputs& in)
    -> std::optional<std::string> {
    if (in.roles.empty()) {
        return std::string("KYTHIRA_METAL_ROLES names no role");
    }
    const metal_role_plan plan{in.roles};
    const auto named = "KYTHIRA_METAL_ROLES=" + metal_role_names(in.roles) + ": ";
    if (plan.co_located()) {
        return std::nullopt;
    }
    if (plan.relays_to_front_ends() && !in.has_front_end_backends) {
        return named +
               "a gateway without the front_end role relays to front ends; list them in "
               "KYTHIRA_METAL_FRONT_END_URLS";
    }
    if ((plan.uses_remote_data() || plan.boot_dials_data()) && !in.has_data_urls) {
        return named +
               "a front end or boot node without the data role reaches the data members; list "
               "them in KYTHIRA_METAL_DATA_URLS";
    }
    if (!in.has_peer_tls) {
        return named +
               "layers on different hosts talk over mutual TLS; configure the peer "
               "certificate (KYTHIRA_METAL_PEER_CERT, _KEY and _CA)";
    }
    return std::nullopt;
}

}  // namespace kythira::metal
