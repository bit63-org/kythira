// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file kinesis_layer_capacity_docker.cpp
/// @brief `make_layer_capacity_runner` with the Docker quorum manager, in a
///        unit of its own so the controller is compiled once per binary.

#include "kinesis_layer_capacity.hpp"

#include <raft/docker_quorum_manager.hpp>
#include <raft/layer_capacity_loop.hpp>

#include <cstdint>
#include <string>
#include <utility>

namespace kythira::kinesis_node {

namespace {

template<typename QuorumMgr> class runner final : public layer_capacity_runner {
public:
    runner(QuorumMgr manager, const node_options& opt, layers::role_set layer,
           std::chrono::milliseconds stale_after, membership_group& group)
        : _loop(std::move(manager), opt._capacity._loop, layer, stale_after, group,
                opt._log_level) {}

    void start() override { _loop.start(); }
    void stop() override { _loop.stop(); }

private:
    layers::layer_capacity_loop<QuorumMgr> _loop;
};

}  // namespace

auto make_layer_capacity_runner(const node_options& opt, membership_group& group)
    -> std::unique_ptr<layer_capacity_runner> {
    const auto& c = opt._capacity;
    if (c._layer.empty()) {
        return nullptr;
    }
    docker_quorum_manager_config d;
    d.daemon_url = c._docker_url;
    d.image = c._docker_image;
    d.network_name = c._docker_network;
    d.cluster_name = c._docker_cluster;
    d.node_port = c._node_port;
    d.group_id = opt._placement_group;
    d.target_count = c._loop.min_members;
    d.extra_env = c._join_env;
    // Numeric ids whatever KYTHIRA_NODE_ID_KIND is. A text-id manager names
    // each container at random and takes the name as the node id, while a
    // member announces its KYTHIRA_NODE_ID: the controller then matched no
    // report to any container it counts, saw a stale inventory and never
    // scaled (the capacity container case failed that way on CI's
    // default, text, build). With numeric ids a container is
    // kythira-<cluster>-<n> labelled kythira.node_id=<n> and started with
    // KYTHIRA_NODE_ID=<n>, a decimal that both kinds accept, so its member
    // id and its machine id are the same text.
    using manager_type = docker_quorum_manager<std::uint64_t, std::string>;
    const auto layer = c._layer == "gateway" ? layers::role_set{layers::role::gateway}
                                             : layers::role_set{layers::role::front_end};
    // The members' own mark for one that stopped reporting
    // (kinesis::membership::member_round).
    const auto stale_after = std::chrono::milliseconds{3 * opt._membership_interval.count() + 2000};
    return std::make_unique<runner<manager_type>>(manager_type{std::move(d)}, opt, layer,
                                                  stale_after, group);
}

}  // namespace kythira::kinesis_node
