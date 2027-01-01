// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0
#pragma once

/// @file kinesis_layer_rules.hpp
/// @brief Which layer may call each of Kinesis's internal routes
///        (.kiro/specs/kinesis-independent-layers/ task 3, Requirement 7.2).
///
/// With `KINESIS_LAYER_CLUSTER` set, every node presents a certificate
/// naming its layer identity (`kythira://kinesis/<cluster>/<node id>?
/// roles=...`) and checks its callers' against these rules with core's
/// `layers::route_guard`. The identity is the gate on every route below:
/// the front-end and data-layer APIs take it in place of the forward
/// secret's signature, and the routes between data nodes (forwarded writes,
/// transactions, admin calls, segment fetches, volume calls) still check
/// the signature on top of it. A node holding the secret but the wrong
/// role (a gateway calling the data-layer API, a front end proposing on a
/// data node's forward route) is refused.

#include <kythira/kinesis/kinesis_authenticated_call.hpp>
#include <kythira/kinesis/kinesis_data_api.hpp>
#include <kythira/kinesis/kinesis_forward.hpp>
#include <kythira/kinesis/kinesis_membership.hpp>
#include <kythira/kinesis/kinesis_migration.hpp>

#include <raft/layer_identity.hpp>
#include <raft/layer_roles.hpp>

#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace kythira::kinesis {

/// The service name in a Kinesis layer identity.
inline constexpr std::string_view k_layer_service = "kinesis";

/// The internal routes and who may call them:
/// - the front-end API (`/_kythira/kinesis/fe/v1/`): gateways hand it
///   authenticated calls;
/// - the data-layer API (`/_kythira/kinesis/v2/`): front ends, and data
///   nodes (a co-located front end is a data node too);
/// - forwarded writes, cross-group transactions and the admin calls: data
///   nodes, between themselves (the `--admin` client presents its own
///   node's identity);
/// - segment fetches: data nodes and front ends;
/// - the volume API: data nodes, of their segment nodes;
/// - the layer membership group's members route: any layer.
///
/// `/healthz`, `/metrics`, the drain call and the public API are not
/// internal routes: no rule names them, and the guard passes them.
[[nodiscard]] inline auto layer_route_rules(std::string_view segment_path,
                                            std::string_view volume_path)
    -> std::vector<layers::route_rule> {
    using layers::role;
    using layers::role_set;
    return {
        {std::string(front_end_api::k_prefix), role_set{role::gateway}},
        {std::string(data_api::k_prefix), role_set{role::front_end, role::data}},
        {std::string(forward::k_path), role_set{role::data}},
        {std::string(forward::k_txn_path), role_set{role::data}},
        {std::string(k_admin_path_prefix), role_set{role::data}},
        {std::string(segment_path), role_set{role::data, role::front_end}},
        {std::string(volume_path), role_set{role::data}},
        // Every layer announces itself to the membership group (task 11).
        {std::string(membership::k_prefix), role_set::all()},
    };
}

/// Why this node's own certificate cannot serve as its layer identity, or
/// nullopt when it can: the leaf names exactly one identity of Kinesis in
/// `cluster`, for this node id, holding every role the node runs. Checked
/// at start, so a node handed the wrong certificate says so instead of
/// being refused by every peer.
[[nodiscard]] inline auto own_identity_fault(const std::string& chain_pem, std::string_view cluster,
                                             std::string_view node_id, layers::role_set roles)
    -> std::optional<std::string> {
    const auto id = layers::identity_of_certificate(chain_pem, k_layer_service, cluster);
    if (!id) {
        return "KINESIS_TLS_CERT names no layer identity kythira://" +
               std::string(k_layer_service) + "/" + std::string(cluster) + "/...";
    }
    if (id->node_id != node_id) {
        return "KINESIS_TLS_CERT's layer identity is node " + id->node_id + ", not " +
               std::string(node_id);
    }
    if (!id->roles.contains(roles)) {
        return "KINESIS_TLS_CERT's layer identity holds roles " + id->roles.to_string() +
               ", not all of KINESIS_ROLES=" + roles.to_string();
    }
    return std::nullopt;
}

/// Whether a Raft peer's certificate may speak for data node `node_id`
/// (task 3, Requirement 7.1's second half): it names exactly one Kinesis
/// identity in `cluster`, for that node, holding the `data` role, and
/// `revoked` (when set) does not list it. The Raft listener asks it of the
/// sender every request names (`set_peer_binding`), and the Raft client of
/// the node it dialled (`set_peer_check`), so a gateway or front end
/// certificate chained to the same CA is no Raft member, and no data node
/// can vote or append as another.
[[nodiscard]] inline auto raft_peer_allowed(X509* cert, std::string_view cluster,
                                            std::string_view node_id,
                                            const std::function<bool(X509*)>& revoked = {})
    -> bool {
    if (cert == nullptr) {
        return false;
    }
    const auto id =
        layers::find_identity(layers::certificate_uri_sans(cert), k_layer_service, cluster);
    if (!id || id->node_id != node_id || !id->roles.has(layers::role::data)) {
        return false;
    }
    return !revoked || !revoked(cert);
}

}  // namespace kythira::kinesis
