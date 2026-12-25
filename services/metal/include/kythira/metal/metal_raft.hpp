// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file metal_raft.hpp
/// @brief The host registry as a Raft group on a multi-raft host
///        (.kiro/specs/metal-host-lifecycle/ task 4b, Requirements 1.5 and
///        5.1).
///
/// - **The group.** The registry is one group (design.md, "State and
///   layout"), the module's local group 1: `1` on a stand-alone metal_node,
///   `13 << 56 | 1` in kythira_node, so a member's data directory moves
///   between the two unchanged apart from the group's directory name.
/// - **The state machine.** `registry_state_machine`, which moves as one
///   byte buffer; it never splits, merges or hibernates.
/// - **`raft_registry`.** `registry_access` over the group's node on this
///   member: proposals go through the log and answer once applied; reads
///   run only on a leader that has applied an entry of its own term, so no
///   read misses a write a previous leader acknowledged.
///
/// Declarations only: the translation unit that builds a host on these
/// types includes raft/multi_raft_impl.hpp, as a composition root
/// (boundary-allow.txt).

#include <kythira/metal/metal_api.hpp>
#include <kythira/metal/registry.hpp>

#include <raft/binary_file_persistence.hpp>
#include <raft/console_logger.hpp>
#include <raft/future_default.hpp>
#include <raft/host_node_id.hpp>
#include <raft/json_serializer.hpp>
#include <raft/membership.hpp>
#include <raft/metrics.hpp>
#include <raft/multi_raft.hpp>
#include <raft/multi_raft_transport_handles.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <functional>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace kythira::metal {

/// The registry group's id in the module's own numbering.
inline constexpr std::uint64_t registry_local_group = 1;

/// The registry's multi_raft types over a transport client `Client` and
/// the listener view `Server` its group receives on.
template<typename Client, typename Server> struct metal_host_types {
    using future_type = kythira::future_default<std::vector<std::byte>>;
    using promise_type = kythira::promise_default<std::vector<std::byte>>;
    using try_type = kythira::try_default<std::vector<std::byte>>;

    using node_id_type = kythira::host_node_id;
    using term_id_type = std::uint64_t;
    using log_index_type = std::uint64_t;
    using group_id_type = std::uint64_t;

    using serialized_data_type = std::vector<std::byte>;
    /// Not used by the host: the wire is the transport's.
    using serializer_type = kythira::json_rpc_serializer<std::vector<std::byte>>;

    using network_client_type = kythira::transport_client_handle<Client, node_id_type>;
    using network_server_type = Server;

    using persistence_engine_type =
        kythira::binary_file_persistence_engine<node_id_type, term_id_type, log_index_type>;
    using logger_type = kythira::console_logger;
    using metrics_type = kythira::noop_metrics;
    using membership_manager_type = kythira::default_membership_manager<node_id_type>;
    using state_machine_type = registry_state_machine<log_index_type>;

    using configuration_type = kythira::raft_configuration;

    using log_entry_type = kythira::log_entry<term_id_type, log_index_type>;
    using cluster_configuration_type = kythira::cluster_configuration<node_id_type>;
    using snapshot_type = kythira::snapshot<node_id_type, term_id_type, log_index_type>;

    using request_vote_request_type =
        kythira::request_vote_request<node_id_type, term_id_type, log_index_type, group_id_type>;
    using request_vote_response_type = kythira::request_vote_response<term_id_type, group_id_type>;
    using append_entries_request_type =
        kythira::append_entries_request<node_id_type, term_id_type, log_index_type, log_entry_type,
                                        group_id_type>;
    using append_entries_response_type =
        kythira::append_entries_response<term_id_type, log_index_type, group_id_type>;
    using install_snapshot_request_type =
        kythira::install_snapshot_request<node_id_type, term_id_type, log_index_type,
                                          group_id_type>;
    using install_snapshot_response_type =
        kythira::install_snapshot_response<term_id_type, group_id_type>;
};

/// Raft timing for the registry group.
struct metal_raft_timing {
    std::chrono::milliseconds election_timeout_min{500};
    std::chrono::milliseconds election_timeout_max{1000};
    std::chrono::milliseconds heartbeat_interval{100};
    std::chrono::milliseconds rpc_timeout{1000};
};

/// The multi_raft settings of a registry member: one group, never split,
/// merged or hibernating, its Raft files under `data_dir`/raft/<group>.
template<typename Types>
[[nodiscard]] auto metal_raft_config(const kythira::host_node_id& self,
                                     typename Types::network_client_type client,
                                     typename Types::network_server_type server,
                                     const std::filesystem::path& data_dir,
                                     const metal_raft_timing& timing, log_level level)
    -> kythira::multi_raft_config<Types, std::string, std::uint64_t> {
    const auto raft_dir = data_dir / "raft";
    std::filesystem::create_directories(raft_dir);
    kythira::multi_raft_config<Types, std::string, std::uint64_t> rc{
        .node_id = self,
        .network_client = std::move(client),
        .network_server = std::move(server),
        .store_factory =
            [raft_dir](const std::uint64_t& group) {
                return typename Types::persistence_engine_type{raft_dir / std::to_string(group)};
            },
    };
    rc.state_machine_factory = [](const std::uint64_t&) {
        return typename Types::state_machine_type{};
    };
    rc.automatic_split_merge_enabled = false;
    rc.hibernation = kythira::hibernation_mode::off;
    rc.logger = kythira::console_logger{level};
    rc.logger_factory = [level](const std::uint64_t&) { return kythira::console_logger{level}; };
    rc.config._election_timeout_min = timing.election_timeout_min;
    rc.config._election_timeout_max = timing.election_timeout_max;
    rc.config._heartbeat_interval = timing.heartbeat_interval;
    rc.config._rpc_timeout = timing.rpc_timeout;
    return rc;
}

/// The registry group's descriptor: every key, voted by `voters`.
[[nodiscard]] inline auto registry_group_descriptor(
    std::uint64_t group, std::vector<kythira::host_node_id> voters,
    std::vector<kythira::host_node_id> learners = {})
    -> kythira::shard_descriptor<std::uint64_t, std::string, kythira::host_node_id> {
    return {
        ._group_id = group,
        ._range = kythira::shard_range<std::string>{._start = std::nullopt, ._end = std::nullopt},
        ._epoch = kythira::shard_epoch{},
        ._voters = std::move(voters),
        ._learners = std::move(learners)};
}

/// `registry_access` over this member's node of the registry group.
template<typename GroupNode> class raft_registry final : public registry_access {
public:
    raft_registry(GroupNode& node, std::chrono::milliseconds propose_timeout)
        : _node(node), _timeout(propose_timeout) {}

    /// Nothing when this member does not lead, the group lost its quorum or
    /// the entry did not apply in time; the entry may still commit later,
    /// which is why every caller's command is idempotent (a client token,
    /// an expected version or a step's seq).
    [[nodiscard]] auto propose(const registry_command& command)
        -> std::optional<registry_result> override {
        try {
            const auto bytes = _node.submit_command(encode_command(command), _timeout).get();
            return decode_result(bytes);
        } catch (const std::exception&) {
            return std::nullopt;
        }
    }

    /// False unless this member leads and has applied an entry of its term.
    [[nodiscard]] auto read(const std::function<void(const registry_state_machine<>&)>& f)
        -> bool override {
        return _node
            .with_leader_state_machine([&](const registry_state_machine<>& sm) {
                f(sm);
                return true;
            })
            .value_or(false);
    }

    [[nodiscard]] auto leads() const -> bool { return _node.is_leader(); }
    [[nodiscard]] auto leader() const -> std::optional<kythira::host_node_id> {
        return _node.is_leader() ? std::optional(_node.get_node_id()) : _node.known_leader();
    }

private:
    GroupNode& _node;
    std::chrono::milliseconds _timeout;
};

/// `registry_membership` over this member's node of the registry group
/// (task 14a): learner first, promoted once caught up, and a leader that
/// is asked to remove itself hands leadership to a caught-up voter first.
/// Each call waits at most `wait` for the change to commit and otherwise
/// answers 503, so a client retries with the same request; every call is
/// idempotent because it is judged against the current configuration.
template<typename GroupNode> class raft_membership final : public registry_membership {
public:
    explicit raft_membership(GroupNode& node,
                             std::chrono::milliseconds wait = std::chrono::seconds(20))
        : _node(node), _wait(wait) {}

    [[nodiscard]] auto describe() -> std::optional<view> override {
        if (!_node.is_leader()) {
            return std::nullopt;
        }
        const auto cfg = _node.current_configuration();
        view v;
        v.leader = kythira::host_node_id_text(_node.get_node_id());
        v.commit_index = static_cast<std::uint64_t>(_node.last_applied_index());
        v.changing = cfg.is_joint_consensus();
        const auto add = [&](const auto& id, bool voter) {
            registry_member_view m{.node_id = kythira::host_node_id_text(id), .voter = voter};
            if (id != _node.get_node_id()) {
                if (const auto at = _node.match_index_of(id)) {
                    m.match_index = static_cast<std::uint64_t>(*at);
                }
            }
            v.members.push_back(std::move(m));
        };
        for (const auto& id : cfg.nodes()) {
            add(id, true);
        }
        for (const auto& id : cfg.learners()) {
            add(id, false);
        }
        return v;
    }

    [[nodiscard]] auto add_voter(std::string_view text) -> std::optional<failure> override {
        const auto id = kythira::parse_host_peer_node_id(text);
        if (!id) {
            return failure{.status = 409, .message = "NodeId: " + id.error()};
        }
        if (auto f = leading()) {
            return f;
        }
        const auto cfg = _node.current_configuration();
        if (contains(cfg.nodes(), *id)) {
            return std::nullopt;  // already a voter
        }
        if (cfg.is_joint_consensus()) {
            return failure{.message = "a configuration change is still committing; retry"};
        }
        if (!contains(cfg.learners(), *id)) {
            if (auto f = settle(_node.add_learner(*id), "adding " + std::string(text))) {
                return f;
            }
        }
        // Promoted only once it holds everything applied so far, so the
        // quorum never counts a voter that cannot answer yet.
        const auto end = std::chrono::steady_clock::now() + _wait;
        const auto target = _node.last_applied_index();
        while (true) {
            const auto at = _node.match_index_of(*id);
            if (at && *at >= target) {
                break;
            }
            if (std::chrono::steady_clock::now() >= end) {
                return failure{.message = std::string(text) +
                                          " is a learner still catching up (at entry " +
                                          std::to_string(at ? static_cast<std::uint64_t>(*at) : 0) +
                                          " of " + std::to_string(target) + "); retry"};
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        return settle(_node.promote_to_voter(*id), "promoting " + std::string(text));
    }

    [[nodiscard]] auto remove_voter(std::string_view text) -> std::optional<failure> override {
        const auto id = kythira::parse_host_peer_node_id(text);
        if (!id) {
            return failure{.status = 409, .message = "NodeId: " + id.error()};
        }
        if (auto f = leading()) {
            return f;
        }
        const auto cfg = _node.current_configuration();
        const bool voter = contains(cfg.nodes(), *id);
        if (!voter && !contains(cfg.learners(), *id)) {
            return std::nullopt;  // not a member
        }
        if (cfg.is_joint_consensus()) {
            return failure{.message = "a configuration change is still committing; retry"};
        }
        if (voter && cfg.nodes().size() == 1) {
            return failure{.status = 409, .message = "the registry's last voter stays"};
        }
        if (*id == _node.get_node_id()) {
            // Hand leadership to the most caught-up other voter; the caller
            // retries, and the new leader removes this member.
            std::optional<kythira::host_node_id> to;
            std::uint64_t best = 0;
            for (const auto& n : cfg.nodes()) {
                const auto at = n == *id ? std::nullopt : _node.match_index_of(n);
                if (at && (!to || static_cast<std::uint64_t>(*at) > best)) {
                    to = n;
                    best = static_cast<std::uint64_t>(*at);
                }
            }
            if (!to) {
                return failure{.message = "no other voter has caught up to take the lead; retry"};
            }
            (void)settle(_node.transfer_leadership(*to, _wait), "handing over");
            return failure{.message = "leadership moved to " + kythira::host_node_id_text(*to) +
                                      " so that this member can leave; retry"};
        }
        return settle(voter ? _node.remove_server(*id) : _node.remove_learner(*id),
                      "removing " + std::string(text));
    }

private:
    template<typename Ids, typename Id>
    [[nodiscard]] static auto contains(const Ids& ids, const Id& id) -> bool {
        return std::find(ids.begin(), ids.end(), id) != ids.end();
    }

    [[nodiscard]] auto leading() const -> std::optional<failure> {
        if (!_node.is_leader()) {
            return failure{.message = "this member no longer leads the registry; retry"};
        }
        return std::nullopt;
    }

    template<typename Future>
    [[nodiscard]] auto settle(Future f, const std::string& what) -> std::optional<failure> {
        // Polled rather than `wait`ed: a timed wait pulls Boost.Chrono into
        // every metal_node build for this one call.
        const auto end = std::chrono::steady_clock::now() + _wait;
        while (!f.isReady()) {
            if (std::chrono::steady_clock::now() >= end) {
                return failure{.message = what + " has not committed yet; retry"};
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
        try {
            std::move(f).get();
        } catch (const std::exception& e) {
            return failure{.message = what + " failed: " + e.what() + "; retry"};
        }
        return std::nullopt;
    }

    GroupNode& _node;
    std::chrono::milliseconds _wait;
};

}  // namespace kythira::metal
