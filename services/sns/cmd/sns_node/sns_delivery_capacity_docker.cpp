// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// make_delivery_capacity_loop with the Docker quorum manager
// (sns_delivery_capacity_factory.hpp).

#include "sns_delivery_capacity_factory.hpp"

#include <raft/docker_quorum_manager.hpp>
#include <raft/host_node_id.hpp>

#include <stdexcept>
#include <utility>

namespace kythira::sns_node {

auto make_delivery_capacity_loop(const sns::delivery_capacity_options& opt,
                                 const std::string& placement_group,
                                 std::chrono::milliseconds stale_after,
                                 sns::delivery_member_list list, log_level level)
    -> std::unique_ptr<sns::delivery_capacity_loop_base> {
    if (!opt._enabled) {
        return nullptr;
    }
    using policy_type =
        layers::layer_capacity_policy<std::uint64_t, std::string, kythira::host_node_id>;
    const policy_type policy{sns::capacity_detail::policy_config(opt)};
    if (const auto errors = policy.get_validation_errors(); !errors.empty()) {
        throw std::invalid_argument("KYTHIRA_SNS_CAPACITY: " + errors.front());
    }
    docker_quorum_manager_config d;
    d.daemon_url = opt._docker_url;
    d.image = opt._docker_image;
    d.network_name = opt._docker_network;
    d.cluster_name = opt._docker_cluster;
    d.node_port = opt._node_port;
    d.group_id = placement_group.empty() ? "default" : placement_group;
    d.target_count = opt._min_members;
    d.extra_env = opt._join_env;
    using manager_type = docker_quorum_manager<kythira::host_node_id, std::string>;
    return std::make_unique<sns::delivery_capacity_loop<manager_type>>(
        manager_type{std::move(d)}, opt, stale_after, std::move(list), level);
}

}  // namespace kythira::sns_node
