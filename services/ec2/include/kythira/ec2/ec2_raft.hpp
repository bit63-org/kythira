// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_raft.hpp
/// @brief The data groups (ec2_data_groups.hpp) on a multi-raft host
///        (`.kiro/specs/ec2-compatible-api/` task 12a-1).
///
/// - **The host.** Every group runs `data_state_machine`, made for the
///   group's kind from its ID, and moves as one byte buffer in Raft
///   snapshots. Groups never split, merge or hibernate yet; each owns the
///   key range of its kind (`k_kind_range`), so the host's routing map has
///   no overlap and a kind's partitions can later share its range.
/// - **`raft_data_group`.** `data_group` over one group's node on this
///   member. A member that leads proposes in place. One that does not
///   forwards the command to the leader (`forward_fn`, ec2_forward.hpp),
///   then waits until its own replica has applied the leader's answer's
///   index, so whatever reads back a write on this member sees it. Reads
///   take this member's replica as it stands: EC2's describes are
///   eventually consistent (AWS documents that a resource just created may
///   not be described yet), and a member's replica is never behind what
///   it answered itself.
///
/// Declarations only: the translation unit that builds a host on these
/// types includes raft/multi_raft_impl.hpp, as a composition root
/// (boundary-allow.txt).
///
/// Built only under `KYTHIRA_EC2_FLEET`.

#include <kythira/ec2/ec2_data_groups.hpp>
#include <kythira/ec2/ec2_forward.hpp>

#include <raft/binary_file_persistence.hpp>
#include <raft/console_logger.hpp>
#include <raft/future_default.hpp>
#include <raft/host_node_id.hpp>
#include <raft/json_serializer.hpp>
#include <raft/membership.hpp>
#include <raft/metrics.hpp>
#include <raft/multi_raft.hpp>
#include <raft/multi_raft_transport_handles.hpp>

#include <atomic>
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

namespace kythira::ec2 {

/// The data layer's multi_raft types over a transport client `Client` and
/// the listener view `Server` its groups receive on.
template<typename Client, typename Server> struct ec2_host_types {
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
    using state_machine_type = data_state_machine;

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

/// Raft timing for the data groups.
struct ec2_raft_timing {
    std::chrono::milliseconds election_timeout_min{500};
    std::chrono::milliseconds election_timeout_max{1000};
    std::chrono::milliseconds heartbeat_interval{100};
    std::chrono::milliseconds rpc_timeout{1000};
};

/// The module's local group ID in the host's numbering: what
/// `group_space::to_host` does to it, passed in so this header needs no
/// node.
using to_host_fn = std::function<std::uint64_t(std::uint64_t)>;

/// The multi_raft settings of a data member: groups that never split,
/// merge or hibernate, each made for its kind, their Raft files under
/// `data_dir`/raft/<host group id>.
template<typename Types>
[[nodiscard]] auto ec2_raft_config(const kythira::host_node_id& self,
                                   typename Types::network_client_type client,
                                   typename Types::network_server_type server,
                                   const std::filesystem::path& data_dir,
                                   const ec2_raft_timing& timing, log_level level,
                                   std::function<group_kind(std::uint64_t)> kind_of_host_group)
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
    rc.state_machine_factory = [kind = std::move(kind_of_host_group)](const std::uint64_t& group) {
        return data_state_machine(kind(group));
    };
    rc.automatic_split_merge_enabled = false;
    rc.hibernation = kythira::hibernation_mode::off;
    rc.logger = kythira::console_logger{level};
    rc.logger_factory = [level](const std::uint64_t&) { return kythira::console_logger{level}; };
    rc.config._election_timeout_min = timing.election_timeout_min;
    rc.config._election_timeout_max = timing.election_timeout_max;
    rc.config._heartbeat_interval = timing.heartbeat_interval;
    rc.config._rpc_timeout = timing.rpc_timeout;
    // The volume master grants hold leases only while its member holds the
    // leader lease (task 12a-3c): a deposed leader that has not heard yet
    // grants nothing, and the next one waits out every lease from its
    // takeover.
    rc.config._read_lease = true;
    return rc;
}

/// A kind's key range: the kind's byte up to the next kind's. Partitions of
/// a kind (later) divide it.
[[nodiscard]] inline auto kind_range(group_kind k) -> kythira::shard_range<std::string> {
    const auto b = static_cast<char>(k);
    return {._start = std::string(1, b), ._end = std::string(1, static_cast<char>(b + 1))};
}

/// A group's descriptor: `range` (its kind's, as the host spells keys),
/// voted by `voters`.
[[nodiscard]] inline auto data_group_descriptor(std::uint64_t host_group,
                                                kythira::shard_range<std::string> range,
                                                std::vector<kythira::host_node_id> voters)
    -> kythira::shard_descriptor<std::uint64_t, std::string, kythira::host_node_id> {
    return {._group_id = host_group,
            ._range = std::move(range),
            ._epoch = kythira::shard_epoch{},
            ._voters = std::move(voters),
            ._learners = {}};
}

/// Sends a command to the member `leader` (its node ID text) for the
/// module's local group `group`; the leader's answer, or nothing when the
/// call failed or the leader refused it (503).
using forward_fn = std::function<std::optional<forward::committed>(
    const std::string& leader, std::uint64_t group, const std::vector<std::byte>& command)>;

/// `data_group` over this member's node of one group.
template<typename GroupNode> class raft_data_group final : public data_group {
public:
    /// @param local_group the group's ID in the module's numbering, which
    ///        is what a forwarded command names.
    raft_data_group(GroupNode& node, std::uint64_t local_group, std::chrono::milliseconds timeout,
                    forward_fn forward)
        : _node(node), _group(local_group), _timeout(timeout), _forward(std::move(forward)) {}

    auto propose(const std::vector<std::byte>& command)
        -> std::optional<std::vector<std::byte>> override {
        if (_node.is_leader()) {
            return propose_here(command);
        }
        const auto leader = _node.known_leader();
        if (!leader || !_forward) {
            return std::nullopt;
        }
        auto answer = _forward(kythira::host_node_id_text(*leader), _group, command);
        if (!answer) {
            return std::nullopt;
        }
        _forwarded.fetch_add(1, std::memory_order_relaxed);
        // Read-your-writes on this member: wait for the leader's index.
        const auto end = std::chrono::steady_clock::now() + _timeout;
        while (static_cast<std::uint64_t>(_node.last_applied_index()) < answer->_applied_index) {
            if (std::chrono::steady_clock::now() >= end) {
                // Committed, but not here yet: the caller's answer is right,
                // a read on this member right after may not see it.
                _lagging.fetch_add(1, std::memory_order_relaxed);
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        return std::move(answer->_result);
    }

    auto read(const std::function<void(const data_state_machine&)>& f) const -> void override {
        _node.with_state_machine([&](const data_state_machine& sm) { f(sm); });
    }

    /// A forwarded command, proposed here: the result and this member's
    /// applied index once it applied, or nothing when this member does not
    /// lead or the command did not commit in time.
    [[nodiscard]] auto propose_forwarded(const std::vector<std::byte>& command)
        -> std::optional<forward::committed> {
        if (!_node.is_leader()) {
            return std::nullopt;
        }
        auto result = propose_here(command);
        if (!result) {
            return std::nullopt;
        }
        return forward::committed{
            ._applied_index = static_cast<std::uint64_t>(_node.last_applied_index()),
            ._result = std::move(*result)};
    }

    [[nodiscard]] auto leads() const -> bool { return _node.is_leader(); }
    /// Leads and holds the leader lease now: a majority promised not to
    /// elect anyone else for the rest of it.
    [[nodiscard]] auto holds_lease() const -> bool { return _node.holds_read_lease(); }
    [[nodiscard]] auto leader() const -> std::optional<kythira::host_node_id> {
        return _node.is_leader() ? std::optional(_node.get_node_id()) : _node.known_leader();
    }
    [[nodiscard]] auto applied() const -> std::uint64_t {
        return static_cast<std::uint64_t>(_node.last_applied_index());
    }
    [[nodiscard]] auto forwarded() const -> std::uint64_t {
        return _forwarded.load(std::memory_order_relaxed);
    }
    [[nodiscard]] auto lagging() const -> std::uint64_t {
        return _lagging.load(std::memory_order_relaxed);
    }
    [[nodiscard]] auto node() -> GroupNode& { return _node; }

private:
    auto propose_here(const std::vector<std::byte>& command)
        -> std::optional<std::vector<std::byte>> {
        try {
            return _node.submit_command(command, _timeout).get();
        } catch (const std::exception&) {
            return std::nullopt;
        }
    }

    GroupNode& _node;
    std::uint64_t _group;
    std::chrono::milliseconds _timeout;
    forward_fn _forward;
    std::atomic<std::uint64_t> _forwarded{0};
    std::atomic<std::uint64_t> _lagging{0};
};

}  // namespace kythira::ec2
