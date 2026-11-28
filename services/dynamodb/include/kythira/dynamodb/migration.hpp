// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0
#pragma once

/// @file migration.hpp
/// @brief DynamoDB's live migration operations
///        (.kiro/specs/dynamodb-independent-layers/ task 7, Requirements
///        11.1 and 11.2): the admin routes' prefix, and what a node's data
///        directory says about the replicas it holds.
///
/// A data node serves the migration calls under
/// `POST /_kythira/dynamodb/v1/admin/<op>`, each signed with the forward
/// secret over its path and body (`handoff::signed_by_secret`), like the
/// drain route. The calls and their bodies are core's
/// (`raft/replica_migration_wire.hpp`), shared with Kinesis:
///
/// - `evacuate`: move every replica a node holds to the targets, fanned
///   out to every data node unless `"fan_out":false`.
/// - `evacuate/status` (`{"scope":"node"}` for this node's view alone),
///   `evacuate/cancel`.
/// - `release`: the evacuee's own call once no group counts on it; it may
///   then restart without the `data` role.
/// - `descriptor` (`{"group":N}`): a group's descriptor with the
///   membership its replica runs under, for a joining node's lazy replica
///   creation.
///
/// Every call is a POST because the forward channel's signature covers a
/// body; Kinesis's GETs carry the same views.
///
/// A node that starts without the `data` role while its data directory
/// holds Raft replicas would silently abandon them, so it refuses
/// (`check_held_replicas`) unless an evacuation released it or
/// `KYTHIRA_DYNAMODB_DISCARD_REPLICAS=1` says to delete them. Deleting
/// them leaves `left_marker`: the node has left the groups it founded, so
/// when it is a data node again it joins (takes replicas only from an
/// evacuation) instead of creating its old groups empty under their
/// founding membership. The split id range reservation (`group-ids`,
/// `id-range`) stays, since ranges are never reused.

#include <kythira/dynamodb/gateway.hpp>

#include <raft/layer_roles.hpp>

#include <cstddef>
#include <filesystem>
#include <fstream>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace kythira::dynamodb::migration {

inline constexpr std::string_view k_admin_prefix = k_migration_admin_prefix;

/// The Raft group directories under `<data_dir>/raft`: the replicas a
/// RocksDB node holds on disk.
[[nodiscard]] inline auto held_replica_dirs(const std::filesystem::path& data_dir)
    -> std::vector<std::filesystem::path> {
    std::vector<std::filesystem::path> out;
    std::error_code ec;
    const auto raft = data_dir / "raft";
    if (data_dir.empty() || !std::filesystem::is_directory(raft, ec)) {
        return out;
    }
    for (const auto& e : std::filesystem::directory_iterator(raft, ec)) {
        const auto name = e.path().filename().string();
        if (e.is_directory(ec) && !name.empty() &&
            name.find_first_not_of("0123456789") == std::string::npos) {
            out.push_back(e.path());
        }
    }
    return out;
}

/// What `POST release` writes once every replica has moved off.
[[nodiscard]] inline auto released_marker(const std::filesystem::path& data_dir)
    -> std::filesystem::path {
    return data_dir / "dynamodb-released";
}

/// What a start without the data role leaves after deleting the replicas.
[[nodiscard]] inline auto left_marker(const std::filesystem::path& data_dir)
    -> std::filesystem::path {
    return data_dir / "dynamodb-left-groups";
}

/// Where a node keeps the targets evacuations named (nodes its settings do
/// not list), so it still reaches them after a restart.
[[nodiscard]] inline auto learned_peers_path(const std::filesystem::path& data_dir)
    -> std::filesystem::path {
    return data_dir / "dynamodb-peers.json";
}

/// Where a data node without the `segments` role keeps the change log
/// volume record the catalog moved it to (task 6), so a restart opens the
/// new volume.
[[nodiscard]] inline auto volume_assignment_path(const std::filesystem::path& data_dir)
    -> std::filesystem::path {
    return data_dir / "dynamodb-volume.json";
}

/// Where a joining node keeps the split id range it claimed.
[[nodiscard]] inline auto id_range_path(const std::filesystem::path& data_dir)
    -> std::filesystem::path {
    return data_dir / "id-range";
}

/// Whether this node joins its cluster rather than founding its groups: it
/// is outside the founding voters, or it left the groups it founded.
[[nodiscard]] inline auto joining(const gateway_config& cfg) -> bool {
    if (cfg.cluster.outside_voters()) {
        return true;
    }
    std::error_code ec;
    return !cfg.data_dir.empty() &&
           std::filesystem::exists(left_marker(std::filesystem::path(cfg.data_dir)), ec);
}

/// What a node with the data role leaves of an earlier release: nothing, so
/// a later start without the role refuses again until the next evacuation
/// of this node is released.
inline void forget_release(const gateway_config& cfg) {
    if (cfg.data_dir.empty()) {
        return;
    }
    std::error_code ec;
    std::filesystem::remove(released_marker(std::filesystem::path(cfg.data_dir)), ec);
}

/// A node without the data role refuses to start while its data directory
/// holds replicas (Requirement 11.1, Kinesis 11.3); after a release, or
/// with `discard_replicas`, it deletes them and starts. The refusal's text,
/// or none. A node with the data role gets none and forgets any release.
[[nodiscard]] inline auto check_held_replicas(const gateway_config& cfg)
    -> std::optional<std::string> {
    if (cfg.data_dir.empty()) {
        return std::nullopt;
    }
    if (cfg.roles.has(kythira::layers::role::data)) {
        forget_release(cfg);
        return std::nullopt;
    }
    const std::filesystem::path dir(cfg.data_dir);
    std::error_code ec;
    const auto held = held_replica_dirs(dir);
    const bool layout = std::filesystem::exists(dir / "layout.json", ec);
    const bool released = std::filesystem::exists(released_marker(dir), ec);
    // A released node that keeps nothing on disk (the memory engine) still
    // left its groups: it records that below, so it joins when it is a data
    // node again.
    if (held.empty() && !layout && !released) {
        return std::nullopt;
    }
    if (!released && !cfg.cluster.discard_replicas) {
        return "KYTHIRA_DYNAMODB_ROLES=" + cfg.roles.to_string() + " has no data role, but " +
               dir.string() + " holds " + std::to_string(held.size()) +
               " Raft replica(s). Evacuate this node first (POST " + std::string(k_admin_prefix) +
               "evacuate, then release), or set KYTHIRA_DYNAMODB_DISCARD_REPLICAS=1 to delete them";
    }
    // The replicas and everything that only means something with them. The
    // id range reservation stays: ranges are never reused.
    for (const auto* sub :
         {"raft", "engine", "snapshots", "change-log", "layout.json", "dynamodb-volume.json"}) {
        std::filesystem::remove_all(dir / sub, ec);
        if (ec) {
            return "cannot delete " + (dir / sub).string() + ": " + ec.message();
        }
    }
    std::filesystem::remove(released_marker(dir), ec);
    std::ofstream(left_marker(dir), std::ios::trunc)
        << "this node's replicas were deleted after it left its groups\n";
    return std::nullopt;
}

}  // namespace kythira::dynamodb::migration
