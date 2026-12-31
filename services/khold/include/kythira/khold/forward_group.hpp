// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// A stripe group seen from a gateway-only node (.kiro/specs/
// khold-block-service/ task 14; design "Gateway and the co-located path";
// Requirements 14.3 and 14.4).
//
// In a split layout initiators open sessions to the gateways the layout
// names, and a gateway forwards each part to the group's leader over an
// internal hold v2 session that it opens with role `gateway` (the leader
// admits it because the layout names this server as a gateway). The
// gateway holds no durable state and no Raft membership: ForwardGroup
// is a LocalGroup whose serve() sends the part on and hands back the
// leader's answer, so the Gateway's admission, per-attachment QoS and
// fair queueing apply to forwarded parts exactly as to local ones.
//
// Leaders are found through a route cache: the last server that answered
// for the group, replaced when a member answers `not_leader` with a
// REDIRECT naming another data member of the group in this gateway's
// layout (never anyone else), and moved on to the next data member when
// a session fails or a member answers without naming a leader. A part
// tries at most `attempts` times within `deadline`; when it runs out it
// answers `not_leader` with no leader, which the initiator treats as
// "retry shortly" and as proof that nothing was applied. A write whose
// part went out and got no answer (a lost session) may have committed
// all the same, so once that happened it gives up with `io_suspended`
// instead: the initiator's "may have taken effect, resend" answer.
//
// Threading: like every LocalGroup, everything runs on the driving
// thread. The Forward transport's callbacks may come from any thread;
// they are posted back through `post`.

#include "kythira/khold/khold_proto.hpp"
#include "kythira/khold/local_group.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <deque>
#include <expected>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace kythira::khold {

// What a leader (or a member that is not) answered to a forwarded part.
struct ForwardAnswer {
    proto::HoldV2Header header;  // status, term, epoch as the member sent them
    std::optional<proto::HoldV2Redirect> redirect;
    std::vector<std::byte> data;  // reads
    std::vector<std::uint32_t> crcs;
};
using ForwardResult = std::expected<ForwardAnswer, std::string>;
using ForwardDone = std::function<void(ForwardResult)>;

// Sends `part` to member `to` of `layout`'s volume over an internal
// gateway session (opened, with HELLO at the layout's epoch, as needed).
// `done` runs exactly once, on any thread; an error means the session
// failed and the part may or may not have been served.
using Forward = std::function<void(const proto::LayoutMember& to, const proto::VolumeLayout& layout,
                                   const Part& part, ForwardDone done)>;

// Which server led each group when it last answered; shared by a
// gateway's ForwardGroups.
class RouteCache {
public:
    [[nodiscard]] auto leader(std::uint64_t group) const -> std::uint64_t {
        const auto it = _leaders.find(group);
        return it == _leaders.end() ? 0 : it->second;
    }
    auto learn(std::uint64_t group, std::uint64_t server) -> void { _leaders[group] = server; }
    auto forget(std::uint64_t group, std::uint64_t server) -> void {
        if (const auto it = _leaders.find(group); it != _leaders.end() && it->second == server) {
            _leaders.erase(it);
        }
    }
    [[nodiscard]] auto size() const noexcept -> std::size_t { return _leaders.size(); }

private:
    std::map<std::uint64_t, std::uint64_t> _leaders;
};

struct ForwardOptions {
    std::size_t attempts{6};
    std::chrono::milliseconds deadline{std::chrono::milliseconds{2000}};
    // Before trying again after an answer that named no leader.
    std::chrono::milliseconds retry{std::chrono::milliseconds{50}};
};

struct ForwardStats {
    std::uint64_t forwarded{0};
    std::uint64_t redirects{0};
    std::uint64_t failovers{0};  // a session failed or a member named no leader
    std::uint64_t gave_up{0};
};

class ForwardGroup final : public LocalGroup, public std::enable_shared_from_this<ForwardGroup> {
public:
    using clock = std::chrono::steady_clock;

    ForwardGroup(std::uint64_t group_id, proto::VolumeLayout layout, Forward forward, Post post,
                 std::shared_ptr<RouteCache> routes, std::shared_ptr<ForwardStats> stats,
                 ForwardOptions options = {})
        : _id{group_id},
          _layout{std::move(layout)},
          _forward{std::move(forward)},
          _post{std::move(post)},
          _routes{std::move(routes)},
          _stats{std::move(stats)},
          _options{options} {}

    // A newer layout of the volume (members may have changed).
    auto set_layout(proto::VolumeLayout l) -> void { _layout = std::move(l); }

    [[nodiscard]] auto group_id() const -> std::uint64_t override { return _id; }
    [[nodiscard]] auto layout() const -> std::optional<proto::VolumeLayout> override {
        return _layout;
    }
    // A gateway serves every group of its volumes; a leader it cannot
    // find shows as a `not_leader` answer naming nobody.
    [[nodiscard]] auto leadership() const -> Leadership override {
        return {.leading = true, .term = _term, .leader_server = 0};
    }

    auto serve(Part part, PartDone done) -> void override {
        ++_stats->forwarded;
        auto job = std::make_shared<Job>(
            Job{std::move(part), std::move(done), 0, clock::now() + _options.deadline, 0});
        attempt(job);
    }

    auto tick() -> void override {
        const auto now = clock::now();
        while (!_waiting.empty() && _waiting.front().first <= now) {
            auto job = std::move(_waiting.front().second);
            _waiting.pop_front();
            attempt(job);
        }
    }

private:
    struct Job {
        Part part;
        PartDone done;
        std::size_t tries{0};
        clock::time_point deadline;
        std::uint64_t to{0};  // the member this try went to
        // A try of this (mutating) part went out and its answer was lost:
        // a leader may have logged it.
        bool maybe_applied{false};
    };

    [[nodiscard]] auto data_members() const -> std::vector<const proto::LayoutMember*> {
        std::vector<const proto::LayoutMember*> out;
        const auto g = std::ranges::find(_layout.groups, _id, &proto::StripeGroup::group_id);
        if (g == _layout.groups.end()) {
            return out;
        }
        for (const auto& m : g->members) {
            if (m.kind == proto::MemberKind::data) {
                out.push_back(&m);
            }
        }
        return out;
    }

    // The cached leader if it is still a data member, else the data member
    // after the one tried last (round robin), else the first.
    [[nodiscard]] auto pick(std::uint64_t after) const -> const proto::LayoutMember* {
        const auto members = data_members();
        if (members.empty()) {
            return nullptr;
        }
        if (const auto cached = _routes->leader(_id); cached != 0) {
            for (const auto* m : members) {
                if (m->server_id == cached) {
                    return m;
                }
            }
        }
        for (const auto* m : members) {
            if (m->server_id > after) {
                return m;
            }
        }
        return members.front();
    }

    auto give_up(const std::shared_ptr<Job>& job, proto::HoldV2Status status) -> void {
        ++_stats->gave_up;
        if (job->maybe_applied) {
            status = proto::HoldV2Status::io_suspended;
        }
        job->done(PartResult{.status = status, .term = _term, .data = {}, .crcs = {}});
    }

    auto attempt(const std::shared_ptr<Job>& job) -> void {
        if (job->tries >= _options.attempts || clock::now() >= job->deadline) {
            give_up(job, proto::HoldV2Status::not_leader);
            return;
        }
        const auto* to = pick(job->to);
        if (to == nullptr) {
            give_up(job, proto::HoldV2Status::unknown_group);
            return;
        }
        ++job->tries;
        job->to = to->server_id;
        // `done` runs exactly once by the Forward contract; a link that
        // broke it would run a second answer through answered(), learn a
        // route from it and complete the part twice. Only the first counts.
        _forward(
            *to, _layout, job->part,
            [weak = weak_from_this(), post = _post, job,
             once = std::make_shared<std::atomic<bool>>(false)](ForwardResult r) mutable {
                if (once->exchange(true)) {
                    return;
                }
                post([weak, job, r = std::move(r)]() mutable {
                    if (auto self = weak.lock()) {
                        self->answered(job, std::move(r));
                    } else {
                        // The gateway dropped the group while the
                        // try was out: a write may have applied.
                        const auto mutating = job->part.header.opcode != proto::HoldV2Opcode::read;
                        job->done(PartResult{.status = mutating ? proto::HoldV2Status::io_suspended
                                                                : proto::HoldV2Status::not_leader,
                                             .term = 0,
                                             .data = {},
                                             .crcs = {}});
                    }
                });
            });
    }

    auto later(const std::shared_ptr<Job>& job) -> void {
        _waiting.emplace_back(clock::now() + _options.retry, job);
    }

    auto answered(const std::shared_ptr<Job>& job, ForwardResult r) -> void {
        using S = proto::HoldV2Status;
        if (!r) {
            if (job->part.header.opcode != proto::HoldV2Opcode::read) {
                job->maybe_applied = true;
            }
            ++_stats->failovers;
            _routes->forget(_id, job->to);
            attempt(job);  // pick() moves past job->to
            return;
        }
        const auto status = r->header.status;
        _term = std::max(_term, r->header.term);
        if (status == S::not_leader || status == S::unknown_group) {
            _routes->forget(_id, job->to);
            const auto members = data_members();
            if (r->redirect && r->redirect->leader_server != 0 &&
                r->redirect->leader_server != job->to &&
                std::ranges::any_of(members, [&](const proto::LayoutMember* m) {
                    return m->server_id == r->redirect->leader_server;
                })) {
                ++_stats->redirects;
                _routes->learn(_id, r->redirect->leader_server);
                attempt(job);
                return;
            }
            ++_stats->failovers;
            later(job);  // an election may be under way
            return;
        }
        _routes->learn(_id, job->to);
        if (status == S::ok && job->part.header.opcode == proto::HoldV2Opcode::read &&
            (r->crcs.size() != job->part.header.blocks ||
             r->data.size() != std::size_t{job->part.header.blocks} * _layout.block_size)) {
            // A read answer must carry every block and its CRC to be
            // passed on; anything else is the member's (or the link's)
            // fault, never data to hand an initiator.
            job->done(
                PartResult{.status = S::io_error, .term = r->header.term, .data = {}, .crcs = {}});
            return;
        }
        job->done(PartResult{.status = status,
                             .term = r->header.term,
                             .data = std::move(r->data),
                             .crcs = std::move(r->crcs)});
    }

    std::uint64_t _id;
    proto::VolumeLayout _layout;
    Forward _forward;
    Post _post;
    std::shared_ptr<RouteCache> _routes;
    std::shared_ptr<ForwardStats> _stats;
    ForwardOptions _options;
    std::uint64_t _term{0};
    std::deque<std::pair<clock::time_point, std::shared_ptr<Job>>> _waiting;
};

}  // namespace kythira::khold
