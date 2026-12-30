// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// One khold end of a mirror migration for the migration sims
// (khold_mirror_sim_test, task 18; khold_backend_migration_sim_test, task
// 20): a stripe group of three members (two data replicas and the
// witness) on its own simulated network, each member serving the real
// Gateway over a RaftLocalGroup, with the layout the controller wants it
// to hold proposed through its leader. Callbacks from Raft and gateway
// threads go through an Inbox that the driving thread runs.

#include "khold_sim.hpp"

#include <array>
#include <chrono>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <utility>

namespace khold_sim {

inline constexpr std::array<std::uint64_t, 3> present{1, 2, 3};
inline constexpr auto attempt_timeout = 400ms;

// Callbacks from Raft and gateway threads; the driving thread runs them.
struct Inbox {
    std::mutex mu;
    std::deque<std::function<void()>> work;
    bool closed{false};
    auto post(std::function<void()> fn) -> void {
        const std::lock_guard lock{mu};
        if (!closed) {
            work.push_back(std::move(fn));
        }
    }
    auto close() -> void {
        std::deque<std::function<void()>> dropped;
        const std::lock_guard lock{mu};
        closed = true;
        dropped.swap(work);
    }
    auto run() -> void {
        std::deque<std::function<void()>> now;
        {
            const std::lock_guard lock{mu};
            now.swap(work);
        }
        for (auto& fn : now) {
            fn();
        }
    }
};

// One end: a stripe group's members, their gateways, and the layout the
// controller wants it to hold.
class Side {
public:
    explicit Side(std::shared_ptr<Inbox> in) : inbox{std::move(in)}, cluster{sim_config} {
        cluster.sim.set_multi_hop(false);
        for (const auto id : present) {
            rebuild(id);
        }
    }

    std::shared_ptr<Inbox> inbox;  // first: rebuild() hands it out
    krg::cluster cluster;
    struct Member {
        std::unique_ptr<kh::Gateway> gateway;
        std::shared_ptr<kh::RaftLocalGroup<krg::node_t>> local;
        std::uint64_t incarnation{0};
    };
    std::array<Member, krg::max_members> members{};
    proto::VolumeLayout layout;
    bool due{false};
    clock_type::time_point retry{};
    bool controller_up{true};

    auto node(std::uint64_t id) -> krg::node_t* { return cluster.nodes[id - 1].get(); }
    auto group(std::uint64_t id) -> kh::StripeGroup* { return cluster.members[id - 1].group.get(); }
    [[nodiscard]] auto leader_id() -> std::uint64_t {
        auto* l = cluster.leader();
        return l == nullptr ? 0 : l->get_node_id();
    }

    auto rebuild(std::uint64_t id) -> void {
        auto& m = members[id - 1];
        m.gateway.reset();
        m.local.reset();
        ++m.incarnation;
        auto* n = node(id);
        auto g = cluster.members[id - 1].group;
        if (n == nullptr || g == nullptr) {
            return;
        }
        kh::RaftLocalGroupOptions o;
        o.attempt_timeout = std::chrono::duration_cast<std::chrono::milliseconds>(attempt_timeout);
        m.local = std::make_shared<kh::RaftLocalGroup<krg::node_t>>(
            *n, g, [in = inbox](std::function<void()> fn) { in->post(std::move(fn)); },
            [this, id](kh::BlockRange r, const std::function<void(kh::PeerCopyResult)>& done) {
                done(peer_copy(id, r));
            },
            o);
        m.gateway = std::make_unique<kh::Gateway>();
        m.gateway->add_group(m.local);
    }

    auto restart(std::uint64_t id) -> void {
        members[id - 1].gateway.reset();
        members[id - 1].local.reset();
        cluster.restart(id);
        rebuild(id);
    }

    auto peer_copy(std::uint64_t id, kh::BlockRange r) -> kh::PeerCopyResult {
        for (const std::uint64_t peer : {std::uint64_t{1}, std::uint64_t{2}}) {
            if (peer != id && group(peer) != nullptr &&
                cluster.log_tail(peer) == cluster.log_tail(id)) {
                auto c = group(peer)->copy_out_checked(r);
                if (c.command) {
                    return c;
                }
            }
        }
        return {std::nullopt, false};
    }

    auto set_layout(proto::VolumeLayout next) -> void {
        layout = std::move(next);
        due = true;
    }

    auto tick() -> void {
        cluster.tick();
        propose();
        if (auto* l = cluster.leader(); l != nullptr) {
            const auto id = l->get_node_id();
            if (auto& m = members[id - 1]; m.local) {
                for (const auto o : present) {
                    if (o != id && group(o) != nullptr) {
                        m.local->report_member_suspect(o, group(o)->suspect());
                    }
                }
            }
        }
        for (auto& m : members) {
            if (m.gateway) {
                m.gateway->tick();
            }
        }
    }

    // The controller's layout reaches the leader, which proposes it.
    auto propose() -> void {
        auto* l = cluster.leader();
        const auto now = clock_type::now();
        if (!due || !controller_up || l == nullptr || now < retry) {
            return;
        }
        if (group(l->get_node_id())->layout_epoch() >= layout.epoch) {
            due = false;
            return;
        }
        kh::GroupCommand c;
        c.kind = kh::CommandKind::layout;
        c.payload = khold_test::frame(layout);
        l->submit_command(kh::encode_command(c), 1000ms)
            .thenValue([](auto&&) {})
            .thenError([](const std::exception_ptr&) {})
            .detach();
        retry = now + 300ms;
    }

    // The group committed `epoch` (its leader applied it).
    [[nodiscard]] auto committed(std::uint64_t epoch) -> bool {
        const auto id = leader_id();
        return id != 0 && group(id)->layout_epoch() >= epoch;
    }

    // One leader that has reconciled, both data replicas level, nothing
    // suspect.
    [[nodiscard]] auto settled() -> bool {
        const auto id = leader_id();
        if (id == 0 || !members[id - 1].local || !members[id - 1].local->settled()) {
            return false;
        }
        return group(1)->suspect().empty() && group(2)->suspect().empty() &&
               cluster.log_tail(1) == cluster.log_tail(2) &&
               group(1)->apply_mark() == group(2)->apply_mark();
    }
};

}  // namespace khold_sim
