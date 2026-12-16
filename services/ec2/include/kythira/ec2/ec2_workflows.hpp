// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_workflows.hpp
/// @brief Workflows as committed sagas: the workflow record, its state
///        machine and the leader-side worker
///        (`.kiro/specs/ec2-compatible-api/` task 7, design "Workflows are
///        committed sagas", Requirements 7.1 and 16.4).
///
/// ### The record
///
/// A workflow lives in the group of its primary resource (an instance for
/// a launch): its kind, its parameters, its steps by name, and for each
/// step whether it is done and with what result. The phase is `running`
/// until every step is done (`succeeded`), or until a step fails; then it
/// is `compensating`, and the steps that ran (the failed one included:
/// its side effect may have happened before the failure was seen) are
/// compensated in reverse until it is `failed`. Every transition is a
/// committed command, so a new leader picks the workflow up where it
/// stood.
///
/// ### Exactly one result per step (Requirement 16.4)
///
/// `complete_step` for a step already done is accepted only with the same
/// result; a different one is refused (`conflict`). A replayed answer (the
/// proposal timed out after it committed) is harmless; a second execution
/// that came out differently can never overwrite the first. Step side
/// effects are idempotent by construction (commands by origin, which
/// gives the same sequence number back; reservations by ID; frames by
/// version), so a worker on a new leader re-runs the step it was on and
/// gets the same result.
///
/// ### The worker
///
/// `workflow_worker` runs on the group's leader. For each workflow not
/// finished it asks the workflow's definition to run (or compensate) the
/// current step: `done` (with a result) commits the step, `failed`
/// commits the failure and starts compensation, `waiting` (an outcome not
/// reported yet, a proposal with no answer) does nothing until the next
/// pass. Cross-group steps (a reservation in a server group) are proposed
/// to the other group keyed by the workflow ID, so a re-run is the same
/// proposal; ec2_node runs them through the multi-raft transaction client
/// once it hosts the groups.
///
/// Builds on every toolchain.

#include <kythira/ec2/ec2_codec.hpp>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <variant>
#include <vector>

namespace kythira::ec2 {

enum class workflow_phase : std::uint8_t {
    running = 1,
    compensating = 2,
    succeeded = 3,
    failed = 4,
};

struct workflow_step {
    std::string _name{};
    bool _done = false;
    std::vector<std::byte> _result{};
    bool _compensated = false;
    friend auto operator==(const workflow_step&, const workflow_step&) -> bool = default;
};

struct workflow_record {
    std::string _id{};
    std::string _kind{};
    std::vector<std::byte> _params{};
    std::vector<workflow_step> _steps{};
    workflow_phase _phase = workflow_phase::running;
    std::uint32_t _next = 0;  ///< running: the step to run
    std::uint32_t _undo = 0;  ///< compensating: steps left to compensate
    std::string _reason{};    ///< why it failed (EC2's state reason)
    friend auto operator==(const workflow_record&, const workflow_record&) -> bool = default;

    [[nodiscard]] auto finished() const -> bool {
        return _phase == workflow_phase::succeeded || _phase == workflow_phase::failed;
    }
    /// The result of a done step, by name.
    [[nodiscard]] auto result(const std::string& name) const -> const std::vector<std::byte>* {
        for (const auto& s : _steps) {
            if (s._name == name && s._done) {
                return &s._result;
            }
        }
        return nullptr;
    }
};

struct start_workflow_command {
    std::string _id{};
    std::string _kind{};
    std::vector<std::byte> _params{};
    std::vector<std::string> _steps{};
};
struct complete_step_command {
    std::string _id{};
    std::uint32_t _index = 0;
    std::vector<std::byte> _result{};
};
struct fail_step_command {
    std::string _id{};
    std::uint32_t _index = 0;
    std::string _reason{};
};
struct compensated_step_command {
    std::string _id{};
    std::uint32_t _index = 0;
};

using workflow_command = std::variant<start_workflow_command, complete_step_command,
                                      fail_step_command, compensated_step_command>;

enum class workflow_status : std::uint8_t {
    ok,
    invalid,
    unknown,   ///< no such workflow
    exists,    ///< started already with other content
    conflict,  ///< a different result for a done step
    stale,     ///< not the step the workflow stands at
};
inline constexpr std::uint8_t k_max_workflow_status =
    static_cast<std::uint8_t>(workflow_status::stale);

inline constexpr std::uint8_t k_workflow_command_version = 1;
inline constexpr std::uint8_t k_workflow_snapshot_version = 1;
inline constexpr std::size_t k_max_workflow_steps = 256;

[[nodiscard]] inline auto encode_command(const workflow_command& c) -> std::vector<std::byte> {
    codec::writer w;
    w.u8(k_workflow_command_version).u8(static_cast<std::uint8_t>(c.index()));
    std::visit(
        [&w](const auto& v) {
            using T = std::decay_t<decltype(v)>;
            if constexpr (std::is_same_v<T, start_workflow_command>) {
                w.str(v._id).str(v._kind).bytes(v._params);
                w.u32(static_cast<std::uint32_t>(v._steps.size()));
                for (const auto& s : v._steps) {
                    w.str(s);
                }
            } else if constexpr (std::is_same_v<T, complete_step_command>) {
                w.str(v._id).u32(v._index).bytes(v._result);
            } else if constexpr (std::is_same_v<T, fail_step_command>) {
                w.str(v._id).u32(v._index).str(v._reason);
            } else {
                w.str(v._id).u32(v._index);
            }
        },
        c);
    return w.take();
}

[[nodiscard]] inline auto decode_workflow_command(std::span<const std::byte> bytes)
    -> workflow_command {
    codec::reader r(bytes);
    if (r.u8() != k_workflow_command_version) {
        throw ec2_codec_error("ec2 codec: unknown workflow command version");
    }
    workflow_command out;
    switch (r.u8()) {
        case 0: {
            start_workflow_command c;
            c._id = r.str();
            c._kind = r.str();
            c._params = r.bytes();
            for (auto n = r.count(4); n > 0; --n) {
                c._steps.push_back(r.str());
            }
            out = std::move(c);
            break;
        }
        case 1: {
            complete_step_command c;
            c._id = r.str();
            c._index = r.u32();
            c._result = r.bytes();
            out = std::move(c);
            break;
        }
        case 2: {
            fail_step_command c;
            c._id = r.str();
            c._index = r.u32();
            c._reason = r.str();
            out = std::move(c);
            break;
        }
        case 3: {
            compensated_step_command c;
            c._id = r.str();
            c._index = r.u32();
            out = std::move(c);
            break;
        }
        default:
            throw ec2_codec_error("ec2 codec: unknown workflow command");
    }
    r.expect_end("workflow command");
    return out;
}

/// The workflows of one group.
class workflow_state_machine {
public:
    auto apply(const std::vector<std::byte>& command, std::uint64_t index)
        -> std::vector<std::byte> {
        _last_applied = index;
        workflow_status st = workflow_status::invalid;
        try {
            st = std::visit([this](const auto& v) { return apply_one(v); },
                            decode_workflow_command(command));
        } catch (const ec2_codec_error&) {
            st = workflow_status::invalid;
        }
        return {static_cast<std::byte>(st)};
    }

    [[nodiscard]] static auto decode_result(std::span<const std::byte> bytes) -> workflow_status {
        codec::reader r(bytes);
        const auto st = r.enumeration<workflow_status>(k_max_workflow_status);
        r.expect_end("workflow result");
        return st;
    }

    [[nodiscard]] auto get_state() const -> std::vector<std::byte> {
        codec::writer w;
        w.u8(k_workflow_snapshot_version).u32(static_cast<std::uint32_t>(_workflows.size()));
        for (const auto& [id, wf] : _workflows) {
            w.str(id).str(wf._kind).bytes(wf._params);
            w.u8(static_cast<std::uint8_t>(wf._phase)).u32(wf._next).u32(wf._undo).str(wf._reason);
            w.u32(static_cast<std::uint32_t>(wf._steps.size()));
            for (const auto& s : wf._steps) {
                w.str(s._name).boolean(s._done).bytes(s._result).boolean(s._compensated);
            }
        }
        return w.take();
    }

    auto restore_from_snapshot(const std::vector<std::byte>& data, std::uint64_t index) -> void {
        codec::reader r(data);
        if (r.u8() != k_workflow_snapshot_version) {
            throw ec2_codec_error("ec2 codec: unknown workflow snapshot version");
        }
        std::map<std::string, workflow_record> wfs;
        for (auto n = r.count(30); n > 0; --n) {
            workflow_record wf;
            wf._id = r.str();
            wf._kind = r.str();
            wf._params = r.bytes();
            wf._phase =
                r.enumeration<workflow_phase>(static_cast<std::uint8_t>(workflow_phase::failed));
            wf._next = r.u32();
            wf._undo = r.u32();
            wf._reason = r.str();
            for (auto m = r.count(10); m > 0; --m) {
                workflow_step s;
                s._name = r.str();
                s._done = r.boolean();
                s._result = r.bytes();
                s._compensated = r.boolean();
                wf._steps.push_back(std::move(s));
            }
            auto id = wf._id;
            wfs.emplace(std::move(id), std::move(wf));
        }
        r.expect_end("workflow snapshot");
        _workflows = std::move(wfs);
        _last_applied = index;
    }

    [[nodiscard]] auto last_applied_index() const noexcept -> std::uint64_t {
        return _last_applied;
    }

    [[nodiscard]] auto workflow(const std::string& id) const -> const workflow_record* {
        const auto it = _workflows.find(id);
        return it == _workflows.end() ? nullptr : &it->second;
    }
    [[nodiscard]] auto workflows() const -> const std::map<std::string, workflow_record>& {
        return _workflows;
    }

private:
    auto apply_one(const start_workflow_command& c) -> workflow_status {
        if (c._id.empty() || c._steps.empty() || c._steps.size() > k_max_workflow_steps) {
            return workflow_status::invalid;
        }
        workflow_record wf{._id = c._id, ._kind = c._kind, ._params = c._params};
        for (const auto& name : c._steps) {
            wf._steps.push_back({._name = name});
        }
        if (const auto it = _workflows.find(c._id); it != _workflows.end()) {
            const auto& have = it->second;
            const bool same = have._kind == wf._kind && have._params == wf._params &&
                              have._steps.size() == wf._steps.size();
            return same ? workflow_status::ok : workflow_status::exists;
        }
        _workflows.emplace(c._id, std::move(wf));
        return workflow_status::ok;
    }

    auto apply_one(const complete_step_command& c) -> workflow_status {
        auto* wf = find(c._id);
        if (wf == nullptr) {
            return workflow_status::unknown;
        }
        if (c._index >= wf->_steps.size()) {
            return workflow_status::invalid;
        }
        auto& step = wf->_steps[c._index];
        if (step._done) {
            return step._result == c._result ? workflow_status::ok : workflow_status::conflict;
        }
        if (wf->_phase != workflow_phase::running || c._index != wf->_next) {
            return workflow_status::stale;
        }
        step._done = true;
        step._result = c._result;
        if (++wf->_next == wf->_steps.size()) {
            wf->_phase = workflow_phase::succeeded;
        }
        return workflow_status::ok;
    }

    auto apply_one(const fail_step_command& c) -> workflow_status {
        auto* wf = find(c._id);
        if (wf == nullptr) {
            return workflow_status::unknown;
        }
        if (wf->_phase != workflow_phase::running) {
            // A failure answered twice: the first one stands.
            return wf->_next == c._index ? workflow_status::ok : workflow_status::stale;
        }
        if (c._index != wf->_next) {
            return workflow_status::stale;
        }
        wf->_phase = workflow_phase::compensating;
        wf->_reason = c._reason;
        wf->_undo = c._index + 1;  // the failed step too: its effect may have happened
        return workflow_status::ok;
    }

    auto apply_one(const compensated_step_command& c) -> workflow_status {
        auto* wf = find(c._id);
        if (wf == nullptr) {
            return workflow_status::unknown;
        }
        if (c._index >= wf->_steps.size()) {
            return workflow_status::invalid;
        }
        if (wf->_steps[c._index]._compensated) {
            return workflow_status::ok;
        }
        if (wf->_phase != workflow_phase::compensating || wf->_undo == 0 ||
            c._index != wf->_undo - 1) {
            return workflow_status::stale;
        }
        wf->_steps[c._index]._compensated = true;
        if (--wf->_undo == 0) {
            wf->_phase = workflow_phase::failed;
        }
        return workflow_status::ok;
    }

    auto find(const std::string& id) -> workflow_record* {
        const auto it = _workflows.find(id);
        return it == _workflows.end() ? nullptr : &it->second;
    }

    std::map<std::string, workflow_record> _workflows{};
    std::uint64_t _last_applied = 0;
};

// ---- the worker -----------------------------------------------------------------

/// What running or compensating one step came to.
struct step_outcome {
    enum class kind : std::uint8_t {
        done,
        failed,
        waiting
    };
    kind _kind = kind::waiting;
    std::vector<std::byte> _result{};  ///< done
    std::string _reason{};             ///< failed: EC2's state reason code

    [[nodiscard]] static auto done(std::vector<std::byte> r = {}) -> step_outcome {
        return {._kind = kind::done, ._result = std::move(r)};
    }
    [[nodiscard]] static auto failed(std::string why) -> step_outcome {
        return {._kind = kind::failed, ._reason = std::move(why)};
    }
    [[nodiscard]] static auto waiting() -> step_outcome { return {}; }
};

/// One kind of workflow: its steps' side effects and their compensations.
/// Both must be idempotent: the worker re-runs a step whose result it has
/// not committed yet.
class workflow_definition {
public:
    workflow_definition() = default;
    workflow_definition(const workflow_definition&) = delete;
    auto operator=(const workflow_definition&) -> workflow_definition& = delete;
    workflow_definition(workflow_definition&&) = delete;
    auto operator=(workflow_definition&&) -> workflow_definition& = delete;
    virtual ~workflow_definition() = default;

    [[nodiscard]] virtual auto run(const workflow_record& wf, std::uint32_t step)
        -> step_outcome = 0;
    /// `done` when the step's effect is undone (or never happened);
    /// `failed` counts as done: compensation cannot fail a workflow twice,
    /// so a definition reports what it could not undo through its own
    /// faults.
    [[nodiscard]] virtual auto compensate(const workflow_record& wf, std::uint32_t step)
        -> step_outcome = 0;
};

using workflow_propose =
    std::function<std::optional<std::vector<std::byte>>(std::vector<std::byte>)>;

/// Advances workflows on the group's leader.
class workflow_worker {
public:
    workflow_worker(workflow_propose propose, std::function<const workflow_state_machine*()> read)
        : _propose{std::move(propose)}, _read{std::move(read)} {}

    auto define(std::string kind, std::shared_ptr<workflow_definition> d) -> void {
        _kinds[std::move(kind)] = std::move(d);
    }

    /// One step (or compensation) of workflow `id`. Returns whether a
    /// transition committed.
    auto advance(const std::string& id) -> bool {
        const auto* sm = _read();
        const auto* wf = sm == nullptr ? nullptr : sm->workflow(id);
        if (wf == nullptr || wf->finished()) {
            return false;
        }
        const auto def = _kinds.find(wf->_kind);
        if (def == _kinds.end()) {
            return false;
        }
        const auto snapshot = *wf;  // the definition may commit elsewhere meanwhile
        if (snapshot._phase == workflow_phase::running) {
            const auto out = def->second->run(snapshot, snapshot._next);
            if (out._kind == step_outcome::kind::done) {
                return commit(complete_step_command{snapshot._id, snapshot._next, out._result});
            }
            if (out._kind == step_outcome::kind::failed) {
                return commit(fail_step_command{snapshot._id, snapshot._next, out._reason});
            }
            return false;
        }
        const auto step = snapshot._undo - 1;
        const auto out = def->second->compensate(snapshot, step);
        if (out._kind == step_outcome::kind::waiting) {
            return false;
        }
        return commit(compensated_step_command{snapshot._id, step});
    }

    /// Passes over every unfinished workflow until a pass commits nothing
    /// or `max_passes` ran. Returns the transitions committed.
    auto run(std::size_t max_passes = 64) -> std::size_t {
        std::size_t total = 0;
        for (std::size_t pass = 0; pass < max_passes; ++pass) {
            std::vector<std::string> ids;
            if (const auto* sm = _read()) {
                for (const auto& [id, wf] : sm->workflows()) {
                    if (!wf.finished()) {
                        ids.push_back(id);
                    }
                }
            }
            std::size_t n = 0;
            for (const auto& id : ids) {
                n += advance(id) ? 1 : 0;
            }
            total += n;
            if (n == 0) {
                break;
            }
        }
        return total;
    }

private:
    auto commit(const workflow_command& c) -> bool {
        const auto r = _propose(encode_command(c));
        return r && workflow_state_machine::decode_result(*r) == workflow_status::ok;
    }

    workflow_propose _propose;
    std::function<const workflow_state_machine*()> _read;
    std::map<std::string, std::shared_ptr<workflow_definition>> _kinds{};
};

}  // namespace kythira::ec2
