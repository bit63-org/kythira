// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_node_options.hpp
/// @brief `ec2_node`'s settings, read from the environment
///        (`.kiro/specs/ec2-compatible-api/` task 4, Requirement 2.4).
///
/// Until the data layer is hosted (task 4's remainder and later), ec2_node
/// serves what needs no replicated state: DescribeRegions,
/// DescribeAvailabilityZones and DescribeInstanceTypes from the region and
/// the instance-type catalog, behind the full front end (SigV4 through
/// static keys, the query codec, authorization, `DryRun`); every other
/// modelled operation answers `UnsupportedOperation`.
///
/// | Variable | Default | Meaning |
/// |---|---|---|
/// | `EC2_LISTEN` | `0.0.0.0:9443` | `host:port` to listen on (`[v6]:port`) |
/// | `EC2_TLS_CERT`, `EC2_TLS_KEY` | | PEM chain and key; required unless plaintext |
/// | `EC2_ALLOW_PLAINTEXT` | off | serve HTTP (tests and local tools only) |
/// | `EC2_STATIC_KEYS_FILE` | required | access keys (`raft/static_keys_file.hpp`) |
/// | `EC2_REGION` | `us-east-1` | the region served and signed for |
/// | `EC2_PARTITION` | `aws` | the ARN partition |
/// | `EC2_ENDPOINT` | `localhost:<port>` | the host DescribeRegions reports |
/// | `EC2_ZONES` | `<region>a=<region>-az1` | `name=id,...` |
/// | `EC2_INSTANCE_TYPES_FILE` | Kythira's default types | the catalog (`ec2_region.hpp`) |
/// | `EC2_MAX_BODY_BYTES` | 1 MiB | the largest request body |
/// | `EC2_VOLUME_BACKENDS` | `hold` for both classes | `class=backend,...` (ec2_volume_classes.hpp)
/// |
/// | `KYTHIRA_EC2_ROLES` | `regional,cell` | the role sets (ec2_cells.hpp); both, for now |
/// | `EC2_CELL_ID` | unset: every server | this node's cell, 0 to 16777215 |
///
/// `KYTHIRA_EC2_ROLES` takes `regional`, `cell` or both, but a node runs
/// both for now: a regional-only or cell-only node needs the cells'
/// internal listener for routed calls (fleet-cells task 2), which is not
/// built, so either alone is refused rather than started half working.
/// `EC2_CELL_ID` makes RegisterServer refuse servers of other cells
/// (Requirement 1.5).

#include <kythira/ec2/ec2_cells.hpp>
#include <kythira/ec2/ec2_region.hpp>
#include <kythira/ec2/ec2_volume_classes.hpp>

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace kythira::ec2 {

struct ec2_node_options {
    std::string _listen_host = "0.0.0.0";
    std::uint16_t _listen_port = 9443;
    std::string _tls_cert_path;
    std::string _tls_key_path;
    bool _allow_plaintext = false;
    std::string _static_keys_file;
    std::string _region = "us-east-1";
    std::string _partition = "aws";
    /// Empty: `localhost:<port>` once the listener's port is known.
    std::string _endpoint;
    std::vector<availability_zone> _zones;
    std::string _instance_types_file;
    std::uint64_t _max_body_bytes = std::uint64_t{1024} * 1024;
    /// Each volume class's block backend (khold-block-service task 21).
    volume_backend_classes _volume_backends;
    /// The role sets this node runs (fleet-cells task 2).
    ec2_roles _roles;
    /// This node's cell (fleet-cells task 1); unset is the one-cell layout,
    /// cell 0 managing every server.
    std::optional<cell_id> _cell;

    /// Where this node sits.
    [[nodiscard]] auto placement() const -> cell_placement {
        return {._cell = _cell.value_or(k_default_cell), ._roles = _roles};
    }
};

/// Reads one variable; nullopt when unset.
using ec2_env = std::function<std::optional<std::string>(std::string_view)>;

namespace node_options_detail {

[[nodiscard]] inline auto parse_u64(std::string_view s) -> std::optional<std::uint64_t> {
    if (s.empty() || s.size() > 19) {
        return std::nullopt;
    }
    std::uint64_t v = 0;
    for (const char c : s) {
        if (c < '0' || c > '9') {
            return std::nullopt;
        }
        v = v * 10 + static_cast<std::uint64_t>(c - '0');
    }
    return v;
}

[[nodiscard]] inline auto parse_flag(std::string_view s) -> std::optional<bool> {
    if (s == "1" || s == "true" || s == "on" || s == "yes") {
        return true;
    }
    if (s.empty() || s == "0" || s == "false" || s == "off" || s == "no") {
        return false;
    }
    return std::nullopt;
}

/// `host:port`, with an IPv6 host in brackets; nullopt when malformed.
[[nodiscard]] inline auto parse_host_port(std::string_view v)
    -> std::optional<std::pair<std::string, std::uint16_t>> {
    const auto colon = v.rfind(':');
    if (colon == std::string_view::npos || colon == 0) {
        return std::nullopt;
    }
    const auto port = parse_u64(v.substr(colon + 1));
    if (!port || *port > 65535) {
        return std::nullopt;
    }
    std::string host(v.substr(0, colon));
    if (host.size() > 2 && host.front() == '[' && host.back() == ']') {
        host = host.substr(1, host.size() - 2);
    }
    return std::pair{std::move(host), static_cast<std::uint16_t>(*port)};
}

/// A region or zone name: lower-case letters, digits and dashes, starting
/// with a letter, at most 64 characters.
[[nodiscard]] inline auto is_name(std::string_view v) -> bool {
    return !v.empty() && v.size() <= 64 && v.front() >= 'a' && v.front() <= 'z' &&
           v.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789-") == std::string_view::npos;
}

/// `name=id,...`; nullopt when malformed or a name or ID repeats.
[[nodiscard]] inline auto parse_zones(std::string_view v)
    -> std::optional<std::vector<availability_zone>> {
    std::vector<availability_zone> out;
    while (!v.empty()) {
        const auto comma = v.find(',');
        const auto item = v.substr(0, comma);
        const auto eq = item.find('=');
        if (eq == std::string_view::npos || !is_name(item.substr(0, eq)) ||
            !is_name(item.substr(eq + 1))) {
            return std::nullopt;
        }
        availability_zone z{std::string(item.substr(0, eq)), std::string(item.substr(eq + 1))};
        for (const auto& seen : out) {
            if (seen._name == z._name || seen._id == z._id) {
                return std::nullopt;
            }
        }
        out.push_back(std::move(z));
        v = comma == std::string_view::npos ? std::string_view() : v.substr(comma + 1);
    }
    if (out.empty()) {
        return std::nullopt;
    }
    return out;
}

}  // namespace node_options_detail

/// The options, or the refusal to print.
[[nodiscard]] inline auto ec2_node_options_from_env(const ec2_env& env)
    -> std::variant<ec2_node_options, std::string> {
    using namespace node_options_detail;
    ec2_node_options o;
    if (const auto v = env("EC2_LISTEN")) {
        const auto hp = parse_host_port(*v);
        if (!hp) {
            return std::string("EC2_LISTEN must be host:port, got '" + *v + "'");
        }
        o._listen_host = hp->first;
        o._listen_port = hp->second;
    }
    if (const auto v = env("EC2_ALLOW_PLAINTEXT")) {
        const auto f = parse_flag(*v);
        if (!f) {
            return std::string("EC2_ALLOW_PLAINTEXT must be on or off");
        }
        o._allow_plaintext = *f;
    }
    o._tls_cert_path = env("EC2_TLS_CERT").value_or("");
    o._tls_key_path = env("EC2_TLS_KEY").value_or("");
    if (!o._allow_plaintext && (o._tls_cert_path.empty() || o._tls_key_path.empty())) {
        return std::string(
            "EC2_TLS_CERT and EC2_TLS_KEY are required unless EC2_ALLOW_PLAINTEXT=on");
    }
    o._static_keys_file = env("EC2_STATIC_KEYS_FILE").value_or("");
    if (o._static_keys_file.empty()) {
        return std::string("EC2_STATIC_KEYS_FILE is required");
    }
    o._region = env("EC2_REGION").value_or(o._region);
    if (!is_name(o._region)) {
        return std::string("EC2_REGION must be a region name like us-east-1");
    }
    o._partition = env("EC2_PARTITION").value_or(o._partition);
    if (!is_name(o._partition)) {
        return std::string("EC2_PARTITION must be a partition name like aws");
    }
    o._endpoint = env("EC2_ENDPOINT").value_or("");
    if (o._endpoint.find_first_of("/ ") != std::string::npos) {
        return std::string("EC2_ENDPOINT must be a host name (and port), not a URL");
    }
    if (const auto v = env("EC2_ZONES")) {
        auto zones = parse_zones(*v);
        if (!zones) {
            return std::string("EC2_ZONES must be name=id,... with distinct names and IDs");
        }
        o._zones = std::move(*zones);
    } else {
        o._zones = {{o._region + "a", o._region + "-az1"}};
    }
    o._instance_types_file = env("EC2_INSTANCE_TYPES_FILE").value_or("");
    if (const auto v = env("EC2_MAX_BODY_BYTES")) {
        const auto n = parse_u64(*v);
        if (!n || *n < 1024) {
            return std::string("EC2_MAX_BODY_BYTES must be a number of bytes, at least 1024");
        }
        o._max_body_bytes = *n;
    }
    if (const auto v = env("EC2_VOLUME_BACKENDS")) {
        const auto classes = parse_volume_backends(*v);
        if (!classes) {
            return std::string(
                "EC2_VOLUME_BACKENDS must be class=backend,... with classes general and "
                "provisioned and backends hold and khold, got '" +
                *v + "'");
        }
        o._volume_backends = *classes;
    }
    if (const auto v = env("KYTHIRA_EC2_ROLES")) {
        const auto roles = parse_ec2_roles(*v);
        if (!roles) {
            return std::string(
                "KYTHIRA_EC2_ROLES must name regional, cell or both (comma-separated), got '" + *v +
                "'");
        }
        if (!roles->combined()) {
            return std::string("KYTHIRA_EC2_ROLES=" + *v +
                               ": a node runs both role sets (regional,cell) until the cells' "
                               "internal listener exists");
        }
        o._roles = *roles;
    }
    if (const auto v = env("EC2_CELL_ID")) {
        const auto n = parse_u64(*v);
        if (!n || *n > k_max_cell) {
            return std::string("EC2_CELL_ID must be a cell number from 0 to " +
                               std::to_string(k_max_cell) + ", got '" + *v + "'");
        }
        o._cell = static_cast<cell_id>(*n);
    }
    return o;
}

}  // namespace kythira::ec2
