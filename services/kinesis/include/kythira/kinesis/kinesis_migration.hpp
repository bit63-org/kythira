// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0
#pragma once

/// @file kinesis_migration.hpp
/// @brief The live migration admin calls' wire forms
///        (.kiro/specs/kinesis-independent-layers/ task 13, Requirements
///        11.3-11.5).
///
/// A data node serves these under `/_kythira/kinesis/v1/admin/`, signed
/// with the forwarding secret like every route between nodes
/// (`admin_signed_text`). Bodies are JSON:
///
/// - `POST evacuate` `{"node":"1","targets":[{"id":"4","raft":"http://...",
///   "gateway":"host:port"}],"replicas":3,"fan_out":true}`: move every
///   replica `node` holds to the targets. Each data node runs the job on
///   the groups it leads; with `fan_out` the node that takes the call
///   passes it on to every peer it knows. A target's Raft URL and gateway
///   address are how the cluster reaches a node its settings do not list.
/// - `GET evacuate`: this node's view, `{"node":..,"done":bool,"led":[...]}`.
/// - `POST evacuate/cancel`.
/// - `POST release`: the evacuee's own call once every group is done: it
///   may now restart without the `data` role (a node holding replicas
///   refuses to, unless told to discard them).
/// - `GET descriptor?group=N`: the group's descriptor with the membership
///   its Raft replica runs under, for a target's lazy replica creation.
/// - `POST store-move` `{"to":"volume","segment_node":"s1"}` or
///   `{"to":"local"}`; `GET store-move` reports the last one.

#include <raft/host_node_id.hpp>
#include <raft/replica_migration_wire.hpp>
#include <raft/shard_types.hpp>

#include <boost/json.hpp>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace kythira::kinesis {

inline constexpr std::string_view k_admin_path_prefix = "/_kythira/kinesis/v1/admin/";

/// What an admin call's signature covers: the method, the path with its
/// query, and the body, so a signed call cannot be replayed as another.
[[nodiscard]] inline auto admin_signed_text(std::string_view method, std::string_view target,
                                            std::string_view body) -> std::string {
    std::string out;
    out.reserve(method.size() + target.size() + body.size() + 2);
    out.append(method).append("\n").append(target).append("\n").append(body);
    return out;
}

// The service-independent wire forms live in core, shared with DynamoDB's
// migration calls.
using kythira::replica_migration::evacuation_request;
using kythira::replica_migration::migration_target;
using kythira::replica_migration::parse_evacuation_request;
using kythira::replica_migration::serialize;
namespace migration_detail = kythira::replica_migration::detail;

using kythira::replica_migration::parse_store_move_request;
using kythira::replica_migration::store_move_request;

using kythira::replica_migration::descriptor_json;
using kythira::replica_migration::parse_descriptor_json;

/// The Raft group directories under `<data_dir>/raft`: the replicas a node
/// holds on disk.
[[nodiscard]] inline auto held_replica_dirs(const std::filesystem::path& data_dir)
    -> std::vector<std::filesystem::path> {
    std::vector<std::filesystem::path> out;
    std::error_code ec;
    const auto raft = data_dir / "raft";
    if (data_dir.empty() || !std::filesystem::is_directory(raft, ec)) {
        return out;
    }
    for (const auto& e : std::filesystem::directory_iterator(raft, ec)) {
        if (e.is_directory(ec) && !e.path().filename().string().empty() &&
            e.path().filename().string().find_first_not_of("0123456789") == std::string::npos) {
            out.push_back(e.path());
        }
    }
    return out;
}

/// The marker `POST release` writes once every replica has moved off.
[[nodiscard]] inline auto released_marker(const std::filesystem::path& data_dir)
    -> std::filesystem::path {
    return data_dir / "raft" / "EVACUATED";
}

/// The marker a start without the data role leaves after deleting the
/// replicas: the node left the groups it founded, so it joins (takes
/// replicas only from an evacuation) when it is a data node again, even
/// though KINESIS_VOTERS still names it.
[[nodiscard]] inline auto left_marker(const std::filesystem::path& data_dir)
    -> std::filesystem::path {
    return data_dir / "kinesis-left-groups";
}

}  // namespace kythira::kinesis
