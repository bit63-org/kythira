// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0
#pragma once

// Moving a store replica between nodes (.kiro/specs/hsm-independent-layers/
// task 6, Requirements 9.1 and 9.3): how the store layer is split off onto
// store-only nodes and folded back while the HSM serves.
//
// `store_move_step` looks at one group's membership on its leader and takes
// the next of the ordinary Raft steps that move `from`'s replica to `to`:
//
//   1. add `to` as a learner (it catches up through the snapshot path, which
//      carries only ciphertext: a store node needs no key to hold it);
//   2. promote it once it has acknowledged an entry and is within `max_lag`
//      entries of the leader's log (a learner at match 0 has proven nothing,
//      however short the log: a catalog of a dozen entries is shorter than
//      the default lag);
//   3. if `from` leads, hand leadership to `to`;
//   4. remove `from` (a voter, or a learner left by an earlier move).
//
// Each call takes at most one step, so the same call carries a move forward
// from wherever it stands: after a crash, a lost leader or an operator's
// retry. Moving `to` back to `from` reverses it from any midway point. The
// catalog and every token group are moved one after another
// (basic_hsm_host::move_store), each by its own leader; the catalog first,
// so a joining node learns the tokens and creates their groups before it
// is added to them.
//
// Nothing here touches the vault: a move changes who keeps the ciphertext,
// never who can open it. Crypto membership moves only through the crypto
// member list and a rekey (hsm_admin.hpp).

#include <algorithm>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::hsm {

/// What one step did.
enum class move_step : std::uint8_t {
    /// `from` holds no replica and `to` votes: the group has moved.
    done,
    /// A membership change was started; step again.
    progressed,
    /// `to` is catching up, or a change is in flight; step again later.
    waiting,
    /// This node does not lead the group; step on the leader.
    not_leader,
    /// The move cannot be made (the reason says why).
    refused,
};

[[nodiscard]] constexpr auto to_string(move_step k) noexcept -> std::string_view {
    switch (k) {
        case move_step::done:
            return "done";
        case move_step::progressed:
            return "progressed";
        case move_step::waiting:
            return "waiting";
        case move_step::not_leader:
            return "not_leader";
        case move_step::refused:
            return "refused";
    }
    return "refused";
}

[[nodiscard]] inline auto move_step_from(std::string_view s) -> std::optional<move_step> {
    for (const auto k : {move_step::done, move_step::progressed, move_step::waiting,
                         move_step::not_leader, move_step::refused}) {
        if (to_string(k) == s) {
            return k;
        }
    }
    return std::nullopt;
}

struct move_result {
    move_step kind = move_step::refused;
    /// What was done or why not, for the operator.
    std::string what;
    /// With not_leader: the leader this node knows of, as text.
    std::string leader;
};

/// The peer wire form: "step\nleader\nwhat" (node ids and steps never
/// hold a newline; what is the rest).
[[nodiscard]] inline auto encode_move_result(const move_result& r) -> std::string {
    std::string out(to_string(r.kind));
    out += '\n';
    out += r.leader;
    out += '\n';
    out += r.what;
    return out;
}

[[nodiscard]] inline auto decode_move_result(std::string_view text) -> std::optional<move_result> {
    const auto a = text.find('\n');
    if (a == std::string_view::npos) {
        return std::nullopt;
    }
    const auto b = text.find('\n', a + 1);
    if (b == std::string_view::npos) {
        return std::nullopt;
    }
    const auto kind = move_step_from(text.substr(0, a));
    if (!kind) {
        return std::nullopt;
    }
    return move_result{*kind, std::string(text.substr(b + 1)),
                       std::string(text.substr(a + 1, b - a - 1))};
}

/// A move request's peer wire form: "from\nto".
[[nodiscard]] inline auto encode_move_request(std::string_view from, std::string_view to)
    -> std::string {
    return std::string(from) + "\n" + std::string(to);
}

[[nodiscard]] inline auto decode_move_request(std::string_view text)
    -> std::optional<std::pair<std::string, std::string>> {
    const auto nl = text.find('\n');
    if (nl == std::string_view::npos || nl == 0 || nl + 1 == text.size() ||
        text.find('\n', nl + 1) != std::string_view::npos) {
        return std::nullopt;
    }
    return std::pair{std::string(text.substr(0, nl)), std::string(text.substr(nl + 1))};
}

/// What the leader of one group can see and do about its membership.
template<typename NodeId> struct membership_ops {
    std::function<bool()> is_leader;
    std::function<NodeId()> self;
    /// True while a configuration change is still in transit.
    std::function<bool()> changing;
    /// The voters and the learners, as the leader's log has them.
    std::function<std::pair<std::vector<NodeId>, std::vector<NodeId>>()> members;
    /// How far `node` has replicated (nothing: not tracked yet).
    std::function<std::optional<std::uint64_t>(const NodeId&)> match_index;
    std::function<std::uint64_t()> last_index;
    std::function<void(const NodeId&)> add_learner;
    std::function<void(const NodeId&)> promote;
    std::function<void(const NodeId&)> remove_voter;
    std::function<void(const NodeId&)> remove_learner;
    std::function<void(const NodeId&)> transfer_to;
};

/// The next step of moving `from`'s replica to `to` (see the file comment).
/// `describe` names a node in the answer.
template<typename NodeId>
[[nodiscard]] auto store_move_step(const membership_ops<NodeId>& ops, const NodeId& from,
                                   const NodeId& to, std::uint64_t max_lag,
                                   const std::function<std::string(const NodeId&)>& describe)
    -> move_result {
    if (from == to) {
        return {move_step::refused, "cannot move a replica to the node it is on", {}};
    }
    if (!ops.is_leader()) {
        return {move_step::not_leader, "this node does not lead the group", {}};
    }
    if (ops.changing && ops.changing()) {
        return {move_step::waiting, "a membership change is in progress", {}};
    }
    const auto [voters, learners] = ops.members();
    const auto in = [](const std::vector<NodeId>& v, const NodeId& n) {
        return std::find(v.begin(), v.end(), n) != v.end();
    };
    const bool from_votes = in(voters, from);
    const bool from_learns = in(learners, from);
    if (in(learners, to)) {
        const auto m = ops.match_index(to);
        const auto last = ops.last_index();
        if (!m || *m == 0 || (last > *m && last - *m > max_lag)) {
            return {move_step::waiting,
                    describe(to) + " is catching up (" + std::to_string(m.value_or(0)) + " of " +
                        std::to_string(last) + ")",
                    {}};
        }
        ops.promote(to);
        return {move_step::progressed, "promoting " + describe(to) + " to voter", {}};
    }
    if (!in(voters, to)) {
        if (!from_votes && !from_learns) {
            return {move_step::refused, describe(from) + " holds no replica of the group", {}};
        }
        ops.add_learner(to);
        return {move_step::progressed, "adding " + describe(to) + " as a learner", {}};
    }
    if (from_votes) {
        if (from == ops.self()) {
            ops.transfer_to(to);
            return {move_step::progressed,
                    "handing leadership from " + describe(from) + " to " + describe(to),
                    {}};
        }
        ops.remove_voter(from);
        return {move_step::progressed, "removing " + describe(from), {}};
    }
    if (from_learns) {
        ops.remove_learner(from);
        return {move_step::progressed, "removing learner " + describe(from), {}};
    }
    return {move_step::done, describe(from) + " moved to " + describe(to), {}};
}

}  // namespace kythira::hsm
