// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_launch.hpp
/// @brief The launch workflow and the placement call that starts it
///        (`.kiro/specs/ec2-compatible-api/` task 7; Requirements 7.1,
///        7.2, 7a and 16.4). Task 13's `RunInstances` adds the instance
///        record, the root volume and the API shapes on top.
///
/// ### Steps (controller-interface Requirement 6.1's order)
///
/// 1. `reserve`: the reservation in the server's group, keyed by the
///    workflow ID, then the footprint delta (best effort: the footprint is
///    derived state). Refused for capacity:
///    `Server.InsufficientInstanceCapacity`.
/// 2. `create_vm`: `CREATE_VM` through the server's outbox, done when its
///    `command_outcome` reports `ok`.
/// 3. `attach_nic/<n>`: `ATTACH_DEVICE` with the NIC function the
///    reservation holds, the VPC's VNI, the NIC ID and its MAC.
///
/// A command step records its command with the origin
/// `<workflow>/<step>`, so a re-run returns the same sequence number
/// instead of recording a second command, signs what is unsigned, and
/// waits for the outcome. Any outcome but `ok` fails the step with EC2's
/// state reason, and so does a server declared lost.
///
/// ### Compensation, in reverse
///
/// `attach_nic`: `DETACH_DEVICE` (force); `create_vm`: `DESTROY_VM`;
/// `reserve`: release and the footprint's removal. A command step whose
/// command was never recorded, or failed, has nothing to undo; on a lost
/// server nothing can be undone and the operator's loss handling takes
/// over.
///
/// Built only under `KYTHIRA_EC2_FLEET`.

#include <kythira/ec2/ec2_codec.hpp>
#include <kythira/ec2/ec2_fleet.hpp>
#include <kythira/ec2/ec2_placement.hpp>
#include <kythira/ec2/ec2_server_group.hpp>
#include <kythira/ec2/ec2_signer.hpp>
#include <kythira/ec2/ec2_workflows.hpp>

#include "helm/mailbox.hpp"
#include "proto/report.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace kythira::ec2 {

inline constexpr std::string_view k_launch_kind = "launch";
inline constexpr std::string_view k_reason_capacity = "Server.InsufficientInstanceCapacity";
inline constexpr std::string_view k_reason_internal = "Server.InternalError";

struct launch_nic {
    std::uint32_t _vni = 0;
    std::uint64_t _nic_id = 0;
    std::array<std::byte, 6> _mac{};
    friend auto operator==(const launch_nic&, const launch_nic&) -> bool = default;
};

/// What one instance's launch needs; the workflow's parameters.
struct launch_params {
    std::string _account{};
    std::uint64_t _vm_id = 0;
    std::uint64_t _server = 0;
    domain_path _path{};
    std::uint32_t _vcpus = 1;
    std::uint32_t _memory_mib = 512;
    std::uint32_t _pages_1g = 0;
    std::vector<launch_nic> _nics{};
    friend auto operator==(const launch_params&, const launch_params&) -> bool = default;
};

[[nodiscard]] inline auto encode_launch_params(const launch_params& p) -> std::vector<std::byte> {
    codec::writer w;
    w.u8(1).str(p._account).u64(p._vm_id).u64(p._server);
    detail::write_path(w, p._path);
    w.u32(p._vcpus).u32(p._memory_mib).u32(p._pages_1g);
    w.u32(static_cast<std::uint32_t>(p._nics.size()));
    for (const auto& n : p._nics) {
        w.u32(n._vni).u64(n._nic_id).raw(n._mac);
    }
    return w.take();
}

[[nodiscard]] inline auto decode_launch_params(std::span<const std::byte> bytes) -> launch_params {
    codec::reader r(bytes);
    if (r.u8() != 1) {
        throw ec2_codec_error("ec2 codec: unknown launch params version");
    }
    launch_params p;
    p._account = r.str();
    p._vm_id = r.u64();
    p._server = r.u64();
    p._path = detail::read_path(r);
    p._vcpus = r.u32();
    p._memory_mib = r.u32();
    p._pages_1g = r.u32();
    for (auto n = r.count(18); n > 0; --n) {
        launch_nic nic;
        nic._vni = r.u32();
        nic._nic_id = r.u64();
        std::ranges::copy(r.take(nic._mac.size()), nic._mac.begin());
        p._nics.push_back(nic);
    }
    r.expect_end("launch params");
    return p;
}

[[nodiscard]] inline auto launch_steps(const launch_params& p) -> std::vector<std::string> {
    std::vector<std::string> steps{"reserve", "create_vm"};
    for (std::size_t i = 0; i < p._nics.size(); ++i) {
        steps.push_back("attach_nic/" + std::to_string(i));
    }
    return steps;
}

/// The reaches a launch needs: the server groups, the footprint group,
/// and the signing key and signer of the data layer it runs in.
struct launch_context {
    server_group_propose _propose{};  ///< to the group of the server named
    server_group_read _read{};
    std::function<std::optional<std::vector<std::byte>>(const std::string& account,
                                                        std::vector<std::byte>)>
        _footprint{};
    std::function<std::optional<signing_key>()> _signing_key{};
    signer* _signer = nullptr;
};

/// EC2's state reason for a refused command.
[[nodiscard]] inline auto reason_for(std::uint16_t status) -> std::string {
    if (status == static_cast<std::uint16_t>(ak::proto::CommandStatus::insufficient_resources)) {
        return std::string(k_reason_capacity);
    }
    return std::string(k_reason_internal);
}

class launch_definition final : public workflow_definition {
public:
    explicit launch_definition(launch_context ctx) : _ctx{std::move(ctx)} {}

    [[nodiscard]] auto run(const workflow_record& wf, std::uint32_t step) -> step_outcome override {
        const auto p = decode_launch_params(wf._params);
        const auto& name = wf._steps[step]._name;
        if (name == "reserve") {
            return reserve(wf, p);
        }
        if (name == "create_vm") {
            namespace mb = ak::helm::mailbox;
            return command(
                p._server, origin(wf, step), mb::Type::create_vm,
                mb::encode_body(mb::CreateVm{.vm_id = p._vm_id,
                                             .vcpus = static_cast<std::uint16_t>(p._vcpus),
                                             .memory_mib = p._memory_mib}));
        }
        if (name.starts_with("attach_nic/")) {
            const auto body = attach_body(wf, p, nic_index(name));
            if (!body) {
                return step_outcome::failed(std::string(k_reason_internal));
            }
            return command(p._server, origin(wf, step), ak::helm::mailbox::Type::attach_device,
                           *body);
        }
        return step_outcome::failed(std::string(k_reason_internal));
    }

    [[nodiscard]] auto compensate(const workflow_record& wf, std::uint32_t step)
        -> step_outcome override {
        namespace mb = ak::helm::mailbox;
        const auto p = decode_launch_params(wf._params);
        const auto& name = wf._steps[step]._name;
        if (name == "reserve") {
            const auto r = _ctx._propose(
                p._server, encode_command(release_command{._server_id = p._server, ._id = wf._id}));
            if (!r) {
                return step_outcome::waiting();
            }
            if (_ctx._footprint) {
                (void)_ctx._footprint(
                    p._account, encode_command(remove_placement_command{._reservation = wf._id}));
            }
            return step_outcome::done();
        }
        if (name == "create_vm") {
            return undo(
                p._server, origin(wf, step), mb::Type::destroy_vm,
                mb::encode_body(mb::DestroyVm{.vm_id = p._vm_id, .persist_volumes = false}));
        }
        if (name.starts_with("attach_nic/")) {
            const auto fn = nic_function(wf, p, nic_index(name));
            if (!fn) {
                return step_outcome::done();  // never reserved: nothing attached
            }
            return undo(p._server, origin(wf, step), mb::Type::detach_device,
                        mb::encode_body(mb::DetachDevice{.vm_id = p._vm_id,
                                                         .device = *fn,
                                                         .timeout_s = 30,
                                                         .policy = mb::DetachPolicy::force}));
        }
        return step_outcome::done();
    }

private:
    static auto origin(const workflow_record& wf, std::uint32_t step) -> std::string {
        return wf._id + "/" + wf._steps[step]._name;
    }
    static auto nic_index(const std::string& name) -> std::size_t {
        return static_cast<std::size_t>(std::stoul(name.substr(name.find('/') + 1)));
    }

    auto reserve(const workflow_record& wf, const launch_params& p) -> step_outcome {
        const auto r = _ctx._propose(
            p._server,
            encode_command(reserve_command{._server_id = p._server,
                                           ._id = wf._id,
                                           ._account = p._account,
                                           ._vm_id = p._vm_id,
                                           ._vcpus = p._vcpus,
                                           ._pages_1g = p._pages_1g,
                                           ._nics = static_cast<std::uint16_t>(p._nics.size())}));
        if (!r) {
            return step_outcome::waiting();
        }
        const auto st = decode_server_result(*r)._status;
        if (st == server_group_status::insufficient) {
            return step_outcome::failed(std::string(k_reason_capacity));
        }
        if (st != server_group_status::ok) {
            return step_outcome::failed(std::string(k_reason_internal));
        }
        if (_ctx._footprint) {
            (void)_ctx._footprint(
                p._account, encode_command(add_placement_command{
                                ._reservation = wf._id, ._account = p._account, ._path = p._path}));
        }
        // The result records the NIC functions held, in NIC order.
        const auto rec = _ctx._read(p._server);
        codec::writer w;
        if (rec) {
            const auto it = rec->_reservations.find(wf._id);
            if (it != rec->_reservations.end()) {
                w.u8(rec->_nic_slot)
                    .u32(static_cast<std::uint32_t>(it->second._nic_functions.size()));
                for (const auto f : it->second._nic_functions) {
                    w.u16(f);
                }
                return step_outcome::done(w.take());
            }
        }
        return step_outcome::waiting();  // committed, not readable here yet
    }

    /// The NIC function `n` of the reservation, from the reserve step's result.
    static auto nic_function(const workflow_record& wf, const launch_params& /*p*/, std::size_t n)
        -> std::optional<ak::helm::mailbox::DeviceRef> {
        const auto* res = wf.result("reserve");
        if (res == nullptr) {
            return std::nullopt;
        }
        codec::reader r(*res);
        const auto slot = r.u8();
        std::vector<std::uint16_t> fns;
        for (auto k = r.count(2); k > 0; --k) {
            fns.push_back(r.u16());
        }
        if (n >= fns.size()) {
            return std::nullopt;
        }
        return ak::helm::mailbox::DeviceRef{
            .slot = slot, .type = ak::helm::mailbox::DeviceType::nic_vf, .function = fns[n]};
    }

    static auto attach_body(const workflow_record& wf, const launch_params& p, std::size_t n)
        -> std::optional<std::vector<std::byte>> {
        const auto fn = nic_function(wf, p, n);
        if (!fn || n >= p._nics.size()) {
            return std::nullopt;
        }
        namespace mb = ak::helm::mailbox;
        return mb::encode_body(mb::AttachDevice{.vm_id = p._vm_id,
                                                .device = *fn,
                                                .vni = p._nics[n]._vni,
                                                .nic_id = p._nics[n]._nic_id,
                                                .mac = p._nics[n]._mac});
    }

    /// The outcome of the command with `origin`, if it closed.
    static auto closed(const server_record& rec, const std::string& origin)
        -> const command_result* {
        for (const auto& o : rec._outcomes) {
            if (o._origin == origin) {
                return &o;
            }
        }
        return nullptr;
    }
    static auto recorded(const server_record& rec, const std::string& origin) -> bool {
        for (const auto& [seq, c] : rec._commands) {
            if (c._origin == origin) {
                return true;
            }
        }
        return closed(rec, origin) != nullptr;
    }

    /// Records (once), signs and waits for one command.
    auto command(std::uint64_t server, const std::string& origin, ak::helm::mailbox::Type type,
                 std::vector<std::byte> body) -> step_outcome {
        const auto rec = _ctx._read(server);
        if (!rec) {
            return step_outcome::waiting();
        }
        if (const auto* o = closed(*rec, origin)) {
            if (o->_status == static_cast<std::uint16_t>(ak::proto::CommandStatus::ok)) {
                codec::writer w;
                w.u64(o->_seq);
                return step_outcome::done(w.take());
            }
            return step_outcome::failed(reason_for(o->_status));
        }
        if (rec->_status == server_status::lost) {
            return step_outcome::failed(std::string(k_reason_internal));
        }
        if (!recorded(*rec, origin)) {
            const auto r = _ctx._propose(server, encode_command(record_command_command{
                                                     ._server_id = server,
                                                     ._type = static_cast<std::uint16_t>(type),
                                                     ._body = std::move(body),
                                                     ._origin = origin}));
            if (!r) {
                return step_outcome::waiting();
            }
            if (decode_server_result(*r)._status != server_group_status::ok) {
                return step_outcome::failed(std::string(k_reason_internal));
            }
        }
        sign(server);
        return step_outcome::waiting();
    }

    /// Undoes the command recorded as `forward`, unless it never ran or
    /// failed. hull refusing the undo for a passing reason (anything but
    /// "already gone") gets a fresh attempt, up to `k_undo_attempts`; after
    /// that the VM or device is left to reconciliation, which reports it as
    /// unexpected.
    auto undo(std::uint64_t server, const std::string& forward, ak::helm::mailbox::Type type,
              const std::vector<std::byte>& body) -> step_outcome {
        namespace p_ = ak::proto;
        const auto rec = _ctx._read(server);
        if (!rec) {
            return step_outcome::waiting();
        }
        if (rec->_status == server_status::lost || !recorded(*rec, forward)) {
            return step_outcome::done();
        }
        if (const auto* o = closed(*rec, forward);
            o != nullptr && o->_status != static_cast<std::uint16_t>(p_::CommandStatus::ok)) {
            return step_outcome::done();  // it did not happen
        }
        for (int n = 1; n <= k_undo_attempts; ++n) {
            const auto origin = forward + "/undo/" + std::to_string(n);
            const auto* o = closed(*rec, origin);
            if (o == nullptr) {
                const auto out = command(server, origin, type, body);
                return out._kind == step_outcome::kind::waiting ? out : step_outcome::done();
            }
            const auto st = static_cast<p_::CommandStatus>(o->_status);
            if (st == p_::CommandStatus::ok || st == p_::CommandStatus::unknown_vm ||
                st == p_::CommandStatus::unknown_device) {
                return step_outcome::done();
            }
        }
        return step_outcome::done();
    }

    static constexpr int k_undo_attempts = 3;

    auto sign(std::uint64_t server) -> void {
        if (_ctx._signer == nullptr || !_ctx._signing_key) {
            return;
        }
        const auto key = _ctx._signing_key();
        const auto rec = _ctx._read(server);
        if (key && rec) {
            (void)sign_pending(*_ctx._signer, *key, *rec, _ctx._propose);
        }
    }

    launch_context _ctx;
};

// ---- the call ------------------------------------------------------------------------

/// One `RunInstances`-shaped call: instances share a shape; IDs and NICs
/// come from the catalog, one entry per instance up to MaxCount.
struct launch_request {
    std::string _account{};
    std::uint32_t _min_count = 1;
    std::uint32_t _max_count = 1;
    std::uint32_t _vcpus = 1;
    std::uint32_t _memory_mib = 512;
    std::uint32_t _pages_1g = 0;
    std::optional<std::uint64_t> _pinned_server{};
    struct instance {
        std::uint64_t _vm_id = 0;
        std::vector<launch_nic> _nics{};
    };
    std::vector<instance> _instances{};  ///< at least _max_count entries
};

struct launch_result {
    bool _insufficient = false;
    std::vector<std::string> _workflows{};  ///< one per instance placed
    placement_choice _choice{};
};

/// Places the call's instances and starts one launch workflow each
/// (Requirement 7.2: none when fewer than MinCount fit).
inline auto start_launch(const launch_request& req, std::vector<placement_candidate> candidates,
                         const footprint& seen, spread_level spread,
                         const workflow_propose& propose) -> launch_result {
    launch_result out;
    const auto nics =
        req._instances.empty() ? 0U : static_cast<std::uint32_t>(req._instances[0]._nics.size());
    out._choice = choose(
        placement_request{._account = req._account,
                          ._min_count = req._min_count,
                          ._max_count = std::min<std::uint32_t>(
                              req._max_count, static_cast<std::uint32_t>(req._instances.size())),
                          ._vcpus = req._vcpus,
                          ._pages_1g = req._pages_1g,
                          ._nics = nics,
                          ._pinned_server = req._pinned_server},
        std::move(candidates), seen, spread);
    if (out._choice._insufficient) {
        out._insufficient = true;
        return out;
    }
    for (std::size_t i = 0; i < out._choice._servers.size(); ++i) {
        const auto& inst = req._instances[i];
        const launch_params p{._account = req._account,
                              ._vm_id = inst._vm_id,
                              ._server = out._choice._servers[i],
                              ._path = out._choice._paths[i],
                              ._vcpus = req._vcpus,
                              ._memory_mib = req._memory_mib,
                              ._pages_1g = req._pages_1g,
                              ._nics = inst._nics};
        const auto id = "launch/" + std::to_string(inst._vm_id);
        const auto r =
            propose(encode_command(start_workflow_command{._id = id,
                                                          ._kind = std::string(k_launch_kind),
                                                          ._params = encode_launch_params(p),
                                                          ._steps = launch_steps(p)}));
        if (r && workflow_state_machine::decode_result(*r) == workflow_status::ok) {
            out._workflows.push_back(id);
        }
    }
    return out;
}

}  // namespace kythira::ec2
