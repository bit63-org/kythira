// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_launch.hpp
/// @brief The launch workflow and the placement call that starts it
///        (`.kiro/specs/ec2-compatible-api/` task 7; Requirements 7.1,
///        7.2, 7a and 16.4), and the instance lifecycle workflows task 13
///        adds on top: launches and starts that move an instance record,
///        local volumes, stops and terminations (Requirements 7.1, 7.3,
///        7.4).
///
/// ### Steps (controller-interface Requirement 6.1's order)
///
/// 0. `instance` (with an instance record): nothing to do; its
///    compensation, the last to run, moves the record: a failed launch
///    leaves the instance `terminated`, a failed start leaves it
///    `stopped`, with the workflow's state reason.
/// 1. `reserve`: the reservation in the server's group, keyed by the
///    workflow ID, then the footprint delta (best effort: the footprint is
///    derived state). Refused for capacity:
///    `Server.InsufficientInstanceCapacity`.
/// 2. `create_volume/<n>`: `CREATE_VOLUME` for each local volume the
///    launch makes (an image root under its throwaway overlay, or a blank
///    `ephemeralN` disk). A start reuses the volumes it made before.
/// 3. `create_vm`: `CREATE_VM` through the server's outbox, done when its
///    `command_outcome` reports `ok`.
/// 4. `attach_volume/<n>`: `ATTACH_VOLUME` of each local volume through a
///    storage function the reservation holds.
/// 5. `attach_nic/<n>`: `ATTACH_DEVICE` with the NIC function the
///    reservation holds, the VPC's VNI, the NIC ID and its MAC.
/// 6. `running` (with an instance record): the record moves from
///    `pending` to `running`. A record another workflow moved on meanwhile
///    (a termination) is left as it is.
///
/// A command step records its command with the origin
/// `<workflow>/<step>`, so a re-run returns the same sequence number
/// instead of recording a second command, signs what is unsigned, and
/// waits for the outcome. Any outcome but `ok` fails the step with EC2's
/// state reason, and so does a server declared lost.
///
/// ### Compensation, in reverse
///
/// `attach_nic`: `DETACH_DEVICE` (force); `attach_volume`:
/// `DETACH_VOLUME` (force); `create_vm`: `DESTROY_VM`; `create_volume`:
/// `DELETE_VOLUME`; `reserve`: release and the footprint's removal;
/// `instance`: the record's move. A command step whose command was never
/// recorded, or failed, has nothing to undo; on a lost server nothing can
/// be undone and the operator's loss handling takes over.
///
/// ### Stops and terminations
///
/// `lifecycle_definition` runs `stop` and `terminate` workflows: `wait`
/// until the launch or start that placed the instance has finished (so a
/// termination during a launch never races it), `destroy_vm`
/// (`DESTROY_VM`, `persist_volumes` for a stop), for a termination
/// `delete_volume/<n>` of each local volume, `release` of the
/// reservation, and `finish`, which moves the record to `stopped` or
/// `terminated`. None of these steps fails: hull refusing a command for a
/// passing reason gets up to three attempts, "already gone" counts as
/// done, and a lost server has nothing left to stop. Local volumes
/// survive a stop and pin the instance to their server (Requirement
/// 7.4).
///
/// Built only under `KYTHIRA_EC2_FLEET`.

#include <kythira/ec2/ec2_codec.hpp>
#include <kythira/ec2/ec2_fleet.hpp>
#include <kythira/ec2/ec2_instances.hpp>
#include <kythira/ec2/ec2_placement.hpp>
#include <kythira/ec2/ec2_server_group.hpp>
#include <kythira/ec2/ec2_signer.hpp>
#include <kythira/ec2/ec2_workflows.hpp>

#include <raft/block_volume_backend.hpp>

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
inline constexpr std::string_view k_stop_kind = "stop";
inline constexpr std::string_view k_terminate_kind = "terminate";
inline constexpr std::string_view k_reason_capacity = "Server.InsufficientInstanceCapacity";
inline constexpr std::string_view k_reason_internal = "Server.InternalError";

struct launch_nic {
    std::uint32_t _vni = 0;
    std::uint64_t _nic_id = 0;
    std::array<std::byte, 6> _mac{};
    friend auto operator==(const launch_nic&, const launch_nic&) -> bool = default;
};

/// One local volume of the instance: made by the launch (`_create`), or
/// made before and attached again by a start.
struct launch_local {
    std::uint64_t _volume_id = 0;
    std::uint32_t _size_gib = 0;
    std::uint16_t _image_store = 0;  ///< non-zero: an image volume
    ak::helm::mailbox::ImageName _image_name{};
    bool _create = true;
    friend auto operator==(const launch_local&, const launch_local&) -> bool = default;
};

/// What one instance's launch needs; the workflow's parameters.
/// A network volume an instance has attached (EC2 task 13): a start
/// attaches it again, a stop or termination retires its attachment, and a
/// termination deletes it when it carries `DeleteOnTermination`.
struct ebs_attachment {
    std::uint64_t _volume = 0;
    std::uint64_t _attachment = 0;
    bool _delete_on_termination = false;
    friend auto operator==(const ebs_attachment&, const ebs_attachment&) -> bool = default;
};

namespace detail {
inline auto write_ebs(codec::writer& w, const std::vector<ebs_attachment>& v) -> void {
    w.u32(static_cast<std::uint32_t>(v.size()));
    for (const auto& e : v) {
        w.u64(e._volume).u64(e._attachment).boolean(e._delete_on_termination);
    }
}
inline auto read_ebs(codec::reader& r) -> std::vector<ebs_attachment> {
    std::vector<ebs_attachment> out;
    for (auto n = r.count(17); n > 0; --n) {
        ebs_attachment e;
        e._volume = r.u64();
        e._attachment = r.u64();
        e._delete_on_termination = r.boolean();
        out.push_back(e);
    }
    return out;
}
}  // namespace detail

struct launch_params {
    std::string _account{};
    std::uint64_t _vm_id = 0;
    std::uint64_t _server = 0;
    domain_path _path{};
    std::uint32_t _vcpus = 1;
    std::uint32_t _memory_mib = 512;
    std::uint32_t _pages_1g = 0;
    std::vector<launch_nic> _nics{};
    // Version 2 (task 13): the instance record the launch moves (its ID is
    // `_vm_id`), whether this is a start, and the local volumes.
    bool _instance = false;
    bool _start = false;
    std::vector<launch_local> _locals{};
    /// Network volumes a start attaches again (encoded last, only when
    /// there are some).
    std::vector<ebs_attachment> _ebs{};
    friend auto operator==(const launch_params&, const launch_params&) -> bool = default;
};

[[nodiscard]] inline auto encode_launch_params(const launch_params& p) -> std::vector<std::byte> {
    const bool v2 = p._instance || p._start || !p._locals.empty() || !p._ebs.empty();
    codec::writer w;
    w.u8(v2 ? 2 : 1).str(p._account).u64(p._vm_id).u64(p._server);
    detail::write_path(w, p._path);
    w.u32(p._vcpus).u32(p._memory_mib).u32(p._pages_1g);
    w.u32(static_cast<std::uint32_t>(p._nics.size()));
    for (const auto& n : p._nics) {
        w.u32(n._vni).u64(n._nic_id).raw(n._mac);
    }
    if (v2) {
        w.boolean(p._instance).boolean(p._start);
        w.u32(static_cast<std::uint32_t>(p._locals.size()));
        for (const auto& l : p._locals) {
            w.u64(l._volume_id)
                .u32(l._size_gib)
                .u16(l._image_store)
                .raw(l._image_name)
                .boolean(l._create);
        }
        if (!p._ebs.empty()) {
            detail::write_ebs(w, p._ebs);
        }
    }
    return w.take();
}

[[nodiscard]] inline auto decode_launch_params(std::span<const std::byte> bytes) -> launch_params {
    codec::reader r(bytes);
    const auto version = r.u8();
    if (version != 1 && version != 2) {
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
    if (version == 2) {
        p._instance = r.boolean();
        p._start = r.boolean();
        for (auto n = r.count(47); n > 0; --n) {
            launch_local l;
            l._volume_id = r.u64();
            l._size_gib = r.u32();
            l._image_store = r.u16();
            std::ranges::copy(r.take(l._image_name.size()), l._image_name.begin());
            l._create = r.boolean();
            p._locals.push_back(l);
        }
        if (r.remaining() != 0) {
            p._ebs = detail::read_ebs(r);
        }
    }
    r.expect_end("launch params");
    return p;
}

[[nodiscard]] inline auto launch_steps(const launch_params& p) -> std::vector<std::string> {
    std::vector<std::string> steps;
    if (p._instance) {
        steps.emplace_back("instance");
    }
    steps.emplace_back("reserve");
    for (std::size_t i = 0; i < p._locals.size(); ++i) {
        if (p._locals[i]._create) {
            steps.push_back("create_volume/" + std::to_string(i));
        }
    }
    steps.emplace_back("create_vm");
    for (std::size_t i = 0; i < p._locals.size(); ++i) {
        steps.push_back("attach_volume/" + std::to_string(i));
    }
    for (std::size_t i = 0; i < p._ebs.size(); ++i) {
        // The volume backend's attachment (a new generation), a storage
        // function, then hull's attach.
        steps.push_back("ebs_attach/" + std::to_string(i));
        steps.push_back("ebs_claim/" + std::to_string(i));
        steps.push_back("ebs_plug/" + std::to_string(i));
    }
    for (std::size_t i = 0; i < p._nics.size(); ++i) {
        steps.push_back("attach_nic/" + std::to_string(i));
    }
    if (p._instance) {
        steps.emplace_back("running");
    }
    return steps;
}

/// The workflow that places instance `id` at generation `generation`
/// (a launch, then one start per stop), whose ID keys its reservation.
[[nodiscard]] inline auto placement_workflow_id(std::uint64_t id, std::uint32_t generation)
    -> std::string {
    return generation == 0 ? "launch/" + std::to_string(id)
                           : "start/" + std::to_string(id) + "/" + std::to_string(generation);
}

/// The reaches a launch needs: the server groups, the footprint group,
/// the signing key and signer of the data layer it runs in, and (task 13)
/// the instance group and the workflows it shares.
struct launch_context {
    server_group_propose _propose{};  ///< to the group of the server named
    server_group_read _read{};
    std::function<std::optional<std::vector<std::byte>>(const std::string& account,
                                                        std::vector<std::byte>)>
        _footprint{};
    std::function<std::optional<signing_key>()> _signing_key{};
    signer* _signer = nullptr;
    /// To the instance group holding the record (launches with `_instance`).
    std::function<std::optional<instance_status>(const instance_command&)> _instances{};
    /// Whether workflow `id` has finished (or never existed).
    std::function<bool(const std::string& id)> _finished{};
    std::function<std::int64_t()> _now_ms{};
    /// The volume backend, for network volumes' attachments (task 13).
    block_volume_backend* _volumes = nullptr;
    /// Deletes a network volume a termination takes with it (the volume
    /// service's DeleteVolume, without its caller checks); true once done
    /// or already gone.
    std::function<bool(const std::string& account, std::uint64_t volume)> _delete_volume{};
};

/// EC2's state reason for a refused command.
[[nodiscard]] inline auto reason_for(std::uint16_t status) -> std::string {
    if (status == static_cast<std::uint16_t>(ak::proto::CommandStatus::insufficient_resources)) {
        return std::string(k_reason_capacity);
    }
    return std::string(k_reason_internal);
}

/// What launch and lifecycle steps share: recording, signing and waiting
/// for one server command, undoing one, and moving the instance record.
class server_steps {
public:
    explicit server_steps(launch_context ctx) : _ctx{std::move(ctx)} {}

protected:
    launch_context _ctx;

    static constexpr int k_undo_attempts = 3;

    static auto origin(const workflow_record& wf, std::uint32_t step) -> std::string {
        return wf._id + "/" + wf._steps[step]._name;
    }
    static auto index_of(const std::string& name) -> std::size_t {
        return static_cast<std::size_t>(std::stoul(name.substr(name.find('/') + 1)));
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

    [[nodiscard]] auto now() const -> std::int64_t { return _ctx._now_ms ? _ctx._now_ms() : 0; }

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

    /// Sends a command that must happen but may already have (a destroy,
    /// a delete): "already gone" counts as done, a passing refusal gets a
    /// fresh attempt up to `k_undo_attempts`, after which what is left is
    /// reconciliation's; a lost server has nothing left to act on.
    auto attempt(std::uint64_t server, const std::string& base, ak::helm::mailbox::Type type,
                 const std::vector<std::byte>& body) -> step_outcome {
        namespace p_ = ak::proto;
        const auto rec = _ctx._read(server);
        if (!rec) {
            return step_outcome::waiting();
        }
        if (rec->_status == server_status::lost) {
            return step_outcome::done();
        }
        for (int n = 1; n <= k_undo_attempts; ++n) {
            const auto origin = base + "/" + std::to_string(n);
            const auto* o = closed(*rec, origin);
            if (o == nullptr) {
                const auto out = command(server, origin, type, body);
                return out._kind == step_outcome::kind::waiting ? out : step_outcome::done();
            }
            const auto st = static_cast<p_::CommandStatus>(o->_status);
            if (st == p_::CommandStatus::ok || st == p_::CommandStatus::unknown_vm ||
                st == p_::CommandStatus::unknown_device ||
                st == p_::CommandStatus::unknown_volume) {
                return step_outcome::done();
            }
        }
        return step_outcome::done();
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
        return attempt(server, forward + "/undo", type, body);
    }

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

    /// Moves instance `id` of `account` from `from` to `to`; done unless the
    /// proposal went unanswered. A record already moved on is left alone.
    auto move(const std::string& account, std::uint64_t id, phase_set from, instance_phase to,
              std::string reason, std::string workflow = {}) -> step_outcome {
        if (!_ctx._instances) {
            return step_outcome::done();
        }
        transition_instance_command t;
        t._account = account;
        t._id = id;
        t._from = from;
        t._to = to;
        t._state_reason = std::move(reason);
        t._workflow = std::move(workflow);
        t._now_ms = now();
        const auto r = _ctx._instances(t);
        if (!r) {
            return step_outcome::waiting();
        }
        return step_outcome::done();
    }

    /// Releases reservation `key` on `server` and its footprint entry.
    auto release(std::uint64_t server, const std::string& account, const std::string& key)
        -> step_outcome {
        const auto r = _ctx._propose(
            server, encode_command(release_command{._server_id = server, ._id = key}));
        if (!r) {
            return step_outcome::waiting();
        }
        if (_ctx._footprint) {
            (void)_ctx._footprint(account,
                                  encode_command(remove_placement_command{._reservation = key}));
        }
        return step_outcome::done();
    }

    // ---- network volumes (task 13) ----------------------------------------------

    /// The volume backend's attachment; its result is the generation.
    auto backend_attach(const block_attach_spec& a) -> step_outcome {
        if (_ctx._volumes == nullptr) {
            return step_outcome::failed(std::string(k_reason_internal));
        }
        const auto g = _ctx._volumes->attach(a);
        if (g) {
            codec::writer w;
            w.u32(*g);
            return step_outcome::done(w.take());
        }
        // Unavailable: no leader yet. Busy: the volume is still being
        // created or hydrated (a launch's new volumes).
        if (g.error() == block_volume_refusal::unavailable ||
            g.error() == block_volume_refusal::busy) {
            return step_outcome::waiting();
        }
        return step_outcome::failed(std::string(k_reason_internal));
    }

    /// Retires an attachment; never fails (gone counts as done).
    auto backend_detach(std::uint64_t volume, std::uint64_t attachment) -> step_outcome {
        if (_ctx._volumes == nullptr) {
            return step_outcome::done();
        }
        const auto r = _ctx._volumes->detach(volume, attachment);
        if (r == block_volume_refusal::unavailable || r == block_volume_refusal::busy) {
            return step_outcome::waiting();
        }
        return step_outcome::done();
    }

    auto claim(std::uint64_t server, const std::string& reservation, std::uint64_t volume)
        -> step_outcome {
        const auto r =
            _ctx._propose(server, encode_command(claim_blk_command{server, reservation, volume}));
        if (!r) {
            return step_outcome::waiting();
        }
        const auto st = decode_server_result(*r)._status;
        if (st == server_group_status::ok) {
            return step_outcome::done();
        }
        return step_outcome::failed(st == server_group_status::insufficient
                                        ? std::string(k_reason_capacity)
                                        : std::string(k_reason_internal));
    }

    auto unclaim(std::uint64_t server, const std::string& reservation, std::uint64_t volume)
        -> step_outcome {
        const auto r =
            _ctx._propose(server, encode_command(free_blk_command{server, reservation, volume}));
        return r ? step_outcome::done() : step_outcome::waiting();
    }

    /// The storage function volume `volume` claimed in `reservation`.
    auto volume_function(std::uint64_t server, const std::string& reservation, std::uint64_t volume)
        -> std::optional<ak::helm::mailbox::DeviceRef> {
        const auto rec = _ctx._read(server);
        if (!rec) {
            return std::nullopt;
        }
        const auto it = rec->_reservations.find(reservation);
        if (it == rec->_reservations.end()) {
            return std::nullopt;
        }
        const auto f = it->second._volume_functions.find(volume);
        if (f == it->second._volume_functions.end()) {
            return std::nullopt;
        }
        return ak::helm::mailbox::DeviceRef{.slot = rec->_blk_slot,
                                            .type = ak::helm::mailbox::DeviceType::blk_fn,
                                            .function = f->second};
    }

    /// hull's attach of a network volume through its claimed function.
    auto plug(std::uint64_t server, const std::string& origin, const std::string& reservation,
              std::uint64_t volume, std::uint64_t vm) -> step_outcome {
        namespace mb = ak::helm::mailbox;
        const auto fn = volume_function(server, reservation, volume);
        if (!fn) {
            return step_outcome::failed(std::string(k_reason_internal));
        }
        return command(
            server, origin, mb::Type::attach_volume,
            mb::encode_body(mb::AttachVolume{.volume_id = volume, .vm_id = vm, .device = *fn}));
    }

    /// Undoes `plug` (recorded as `forward`): a forced detach.
    auto unplug(std::uint64_t server, const std::string& forward, const std::string& reservation,
                std::uint64_t volume, std::uint64_t vm) -> step_outcome {
        namespace mb = ak::helm::mailbox;
        const auto fn = volume_function(server, reservation, volume);
        if (!fn) {
            return step_outcome::done();  // never claimed: nothing plugged
        }
        return undo(server, forward, mb::Type::detach_volume,
                    mb::encode_body(mb::DetachVolume{.volume_id = volume,
                                                     .vm_id = vm,
                                                     .device = *fn,
                                                     .timeout_s = 30,
                                                     .policy = mb::DetachPolicy::force}));
    }
};

class launch_definition final : public workflow_definition, private server_steps {
public:
    explicit launch_definition(launch_context ctx) : server_steps{std::move(ctx)} {}

    [[nodiscard]] auto run(const workflow_record& wf, std::uint32_t step) -> step_outcome override {
        namespace mb = ak::helm::mailbox;
        const auto p = decode_launch_params(wf._params);
        const auto& name = wf._steps[step]._name;
        if (name == "instance") {
            return step_outcome::done();
        }
        if (name == "reserve") {
            return reserve(wf, p);
        }
        if (name.starts_with("create_volume/")) {
            const auto n = index_of(name);
            if (n >= p._locals.size()) {
                return step_outcome::failed(std::string(k_reason_internal));
            }
            const auto& l = p._locals[n];
            return command(p._server, origin(wf, step), mb::Type::create_volume,
                           mb::encode_body(mb::CreateVolume{.volume_id = l._volume_id,
                                                            .owner_vm = p._vm_id,
                                                            .size_gib = l._size_gib,
                                                            .image_store = l._image_store,
                                                            .image_name = l._image_name}));
        }
        if (name == "create_vm") {
            return command(
                p._server, origin(wf, step), mb::Type::create_vm,
                mb::encode_body(mb::CreateVm{.vm_id = p._vm_id,
                                             .vcpus = static_cast<std::uint16_t>(p._vcpus),
                                             .memory_mib = p._memory_mib}));
        }
        if (name.starts_with("attach_volume/")) {
            const auto n = index_of(name);
            const auto fn = blk_function(wf, n);
            if (!fn || n >= p._locals.size()) {
                return step_outcome::failed(std::string(k_reason_internal));
            }
            return command(
                p._server, origin(wf, step), mb::Type::attach_volume,
                mb::encode_body(mb::AttachVolume{
                    .volume_id = p._locals[n]._volume_id, .vm_id = p._vm_id, .device = *fn}));
        }
        if (name.starts_with("ebs_")) {
            const auto n = index_of(name);
            if (n >= p._ebs.size()) {
                return step_outcome::failed(std::string(k_reason_internal));
            }
            const auto& e = p._ebs[n];
            if (name.starts_with("ebs_attach/")) {
                return backend_attach(
                    {._volume = e._volume, ._attachment = e._attachment, ._server = p._server});
            }
            if (name.starts_with("ebs_claim/")) {
                return claim(p._server, wf._id, e._volume);
            }
            return plug(p._server, origin(wf, step), wf._id, e._volume, p._vm_id);
        }
        if (name.starts_with("attach_nic/")) {
            const auto body = attach_body(wf, p, index_of(name));
            if (!body) {
                return step_outcome::failed(std::string(k_reason_internal));
            }
            return command(p._server, origin(wf, step), mb::Type::attach_device, *body);
        }
        if (name == "running") {
            return move(p._account, p._vm_id, phases(instance_phase::pending),
                        instance_phase::running, {});
        }
        return step_outcome::failed(std::string(k_reason_internal));
    }

    [[nodiscard]] auto compensate(const workflow_record& wf, std::uint32_t step)
        -> step_outcome override {
        namespace mb = ak::helm::mailbox;
        const auto p = decode_launch_params(wf._params);
        const auto& name = wf._steps[step]._name;
        if (name == "instance") {
            const auto reason = wf._reason.empty() ? std::string(k_reason_internal) : wf._reason;
            if (p._start) {
                return move(p._account, p._vm_id, phases(instance_phase::pending),
                            instance_phase::stopped, reason);
            }
            return move(p._account, p._vm_id,
                        phases(instance_phase::pending, instance_phase::shutting_down),
                        instance_phase::terminated, reason);
        }
        if (name == "reserve") {
            return release(p._server, p._account, wf._id);
        }
        if (name.starts_with("create_volume/")) {
            const auto n = index_of(name);
            if (n >= p._locals.size()) {
                return step_outcome::done();
            }
            return undo(p._server, origin(wf, step), mb::Type::delete_volume,
                        mb::encode_body(mb::DeleteVolume{.volume_id = p._locals[n]._volume_id}));
        }
        if (name == "create_vm") {
            return undo(
                p._server, origin(wf, step), mb::Type::destroy_vm,
                mb::encode_body(mb::DestroyVm{.vm_id = p._vm_id, .persist_volumes = p._start}));
        }
        if (name.starts_with("attach_volume/")) {
            const auto n = index_of(name);
            const auto fn = blk_function(wf, n);
            if (!fn || n >= p._locals.size()) {
                return step_outcome::done();
            }
            return undo(p._server, origin(wf, step), mb::Type::detach_volume,
                        mb::encode_body(mb::DetachVolume{.volume_id = p._locals[n]._volume_id,
                                                         .vm_id = p._vm_id,
                                                         .device = *fn,
                                                         .timeout_s = 30,
                                                         .policy = mb::DetachPolicy::force}));
        }
        if (name.starts_with("ebs_")) {
            const auto n = index_of(name);
            if (n >= p._ebs.size()) {
                return step_outcome::done();
            }
            const auto& e = p._ebs[n];
            if (name.starts_with("ebs_attach/")) {
                return backend_detach(e._volume, e._attachment);
            }
            if (name.starts_with("ebs_claim/")) {
                return unclaim(p._server, wf._id, e._volume);
            }
            return unplug(p._server, origin(wf, step), wf._id, e._volume, p._vm_id);
        }
        if (name.starts_with("attach_nic/")) {
            const auto fn = nic_function(wf, index_of(name));
            if (!fn) {
                return step_outcome::done();  // never reserved: nothing attached
            }
            return undo(p._server, origin(wf, step), mb::Type::detach_device,
                        mb::encode_body(mb::DetachDevice{.vm_id = p._vm_id,
                                                         .device = *fn,
                                                         .timeout_s = 30,
                                                         .policy = mb::DetachPolicy::force}));
        }
        return step_outcome::done();  // running: the compensation of `instance` moves the record
    }

private:
    auto reserve(const workflow_record& wf, const launch_params& p) -> step_outcome {
        const auto r = _ctx._propose(
            p._server,
            encode_command(reserve_command{._server_id = p._server,
                                           ._id = wf._id,
                                           ._account = p._account,
                                           ._vm_id = p._vm_id,
                                           ._vcpus = p._vcpus,
                                           ._pages_1g = p._pages_1g,
                                           ._nics = static_cast<std::uint16_t>(p._nics.size()),
                                           ._blks = static_cast<std::uint16_t>(p._locals.size())}));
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
        // The result records the functions held: the NIC slot and its
        // functions in NIC order, then (with local volumes) the storage
        // slot and its functions in volume order.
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
                if (!p._locals.empty()) {
                    w.u8(rec->_blk_slot)
                        .u32(static_cast<std::uint32_t>(it->second._blk_functions.size()));
                    for (const auto f : it->second._blk_functions) {
                        w.u16(f);
                    }
                }
                return step_outcome::done(w.take());
            }
        }
        return step_outcome::waiting();  // committed, not readable here yet
    }

    struct held_functions {
        std::uint8_t _nic_slot = 0;
        std::vector<std::uint16_t> _nics;
        std::uint8_t _blk_slot = 0;
        std::vector<std::uint16_t> _blks;
    };

    static auto held(const workflow_record& wf) -> std::optional<held_functions> {
        const auto* res = wf.result("reserve");
        if (res == nullptr) {
            return std::nullopt;
        }
        codec::reader r(*res);
        held_functions h;
        h._nic_slot = r.u8();
        for (auto k = r.count(2); k > 0; --k) {
            h._nics.push_back(r.u16());
        }
        if (r.remaining() != 0) {
            h._blk_slot = r.u8();
            for (auto k = r.count(2); k > 0; --k) {
                h._blks.push_back(r.u16());
            }
        }
        return h;
    }

    /// The NIC function `n` of the reservation, from the reserve step's result.
    static auto nic_function(const workflow_record& wf, std::size_t n)
        -> std::optional<ak::helm::mailbox::DeviceRef> {
        const auto h = held(wf);
        if (!h || n >= h->_nics.size()) {
            return std::nullopt;
        }
        return ak::helm::mailbox::DeviceRef{.slot = h->_nic_slot,
                                            .type = ak::helm::mailbox::DeviceType::nic_vf,
                                            .function = h->_nics[n]};
    }

    /// The storage function of local volume `n`.
    static auto blk_function(const workflow_record& wf, std::size_t n)
        -> std::optional<ak::helm::mailbox::DeviceRef> {
        const auto h = held(wf);
        if (!h || n >= h->_blks.size()) {
            return std::nullopt;
        }
        return ak::helm::mailbox::DeviceRef{.slot = h->_blk_slot,
                                            .type = ak::helm::mailbox::DeviceType::blk_fn,
                                            .function = h->_blks[n]};
    }

    static auto attach_body(const workflow_record& wf, const launch_params& p, std::size_t n)
        -> std::optional<std::vector<std::byte>> {
        const auto fn = nic_function(wf, n);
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
};

// ---- stops and terminations ---------------------------------------------------------

/// A stop's or termination's parameters.
struct lifecycle_params {
    std::string _account{};
    std::uint64_t _instance = 0;           ///< also the VM ID
    std::uint64_t _server = 0;             ///< 0: never placed, nothing to destroy
    std::string _placement{};              ///< the workflow whose reservation it holds
    std::vector<std::uint64_t> _locals{};  ///< local volumes (deleted by a termination)
    bool _terminate = false;
    std::string _reason{};  ///< the state reason the record ends with
    /// Network volumes whose attachments it retires (encoded last, only
    /// when there are some).
    std::vector<ebs_attachment> _ebs{};
    friend auto operator==(const lifecycle_params&, const lifecycle_params&) -> bool = default;
};

[[nodiscard]] inline auto encode_lifecycle_params(const lifecycle_params& p)
    -> std::vector<std::byte> {
    codec::writer w;
    w.u8(1).str(p._account).u64(p._instance).u64(p._server).str(p._placement);
    w.u32(static_cast<std::uint32_t>(p._locals.size()));
    for (const auto v : p._locals) {
        w.u64(v);
    }
    w.boolean(p._terminate).str(p._reason);
    if (!p._ebs.empty()) {
        detail::write_ebs(w, p._ebs);
    }
    return w.take();
}

[[nodiscard]] inline auto decode_lifecycle_params(std::span<const std::byte> bytes)
    -> lifecycle_params {
    codec::reader r(bytes);
    if (r.u8() != 1) {
        throw ec2_codec_error("ec2 codec: unknown lifecycle params version");
    }
    lifecycle_params p;
    p._account = r.str();
    p._instance = r.u64();
    p._server = r.u64();
    p._placement = r.str();
    for (auto n = r.count(8); n > 0; --n) {
        p._locals.push_back(r.u64());
    }
    p._terminate = r.boolean();
    p._reason = r.str();
    if (r.remaining() != 0) {
        p._ebs = detail::read_ebs(r);
    }
    r.expect_end("lifecycle params");
    return p;
}

[[nodiscard]] inline auto lifecycle_steps(const lifecycle_params& p) -> std::vector<std::string> {
    std::vector<std::string> steps{"wait", "destroy_vm"};
    // Every network volume's attachment retires with the VM (Requirement
    // 7.4: before the instance can start anywhere else).
    for (std::size_t i = 0; i < p._ebs.size(); ++i) {
        steps.push_back("retire/" + std::to_string(i));
    }
    if (p._terminate) {
        for (std::size_t i = 0; i < p._locals.size(); ++i) {
            steps.push_back("delete_volume/" + std::to_string(i));
        }
        for (std::size_t i = 0; i < p._ebs.size(); ++i) {
            if (p._ebs[i]._delete_on_termination) {
                steps.push_back("delete_ebs/" + std::to_string(i));
            }
        }
    }
    steps.emplace_back("release");
    steps.emplace_back("finish");
    return steps;
}

class lifecycle_definition final : public workflow_definition, private server_steps {
public:
    explicit lifecycle_definition(launch_context ctx) : server_steps{std::move(ctx)} {}

    [[nodiscard]] auto run(const workflow_record& wf, std::uint32_t step) -> step_outcome override {
        namespace mb = ak::helm::mailbox;
        const auto p = decode_lifecycle_params(wf._params);
        const auto& name = wf._steps[step]._name;
        if (name == "wait") {
            const bool finished =
                !_ctx._finished || p._placement.empty() || _ctx._finished(p._placement);
            return finished ? step_outcome::done() : step_outcome::waiting();
        }
        if (p._server == 0) {
            // Never placed: no VM, no volumes, no reservation.
            if (name == "finish") {
                return finish(wf, p);
            }
            return step_outcome::done();
        }
        if (name == "destroy_vm") {
            return attempt(p._server, origin(wf, step), mb::Type::destroy_vm,
                           mb::encode_body(mb::DestroyVm{.vm_id = p._instance,
                                                         .persist_volumes = !p._terminate}));
        }
        if (name.starts_with("retire/") || name.starts_with("delete_ebs/")) {
            const auto n = index_of(name);
            if (n >= p._ebs.size()) {
                return step_outcome::done();
            }
            if (name.starts_with("retire/")) {
                return backend_detach(p._ebs[n]._volume, p._ebs[n]._attachment);
            }
            if (!_ctx._delete_volume) {
                return step_outcome::done();
            }
            return _ctx._delete_volume(p._account, p._ebs[n]._volume) ? step_outcome::done()
                                                                      : step_outcome::waiting();
        }
        if (name.starts_with("delete_volume/")) {
            const auto n = index_of(name);
            if (n >= p._locals.size()) {
                return step_outcome::done();
            }
            return attempt(p._server, origin(wf, step), mb::Type::delete_volume,
                           mb::encode_body(mb::DeleteVolume{.volume_id = p._locals[n]}));
        }
        if (name == "release") {
            return p._placement.empty() ? step_outcome::done()
                                        : release(p._server, p._account, p._placement);
        }
        if (name == "finish") {
            return finish(wf, p);
        }
        return step_outcome::done();
    }

    /// Nothing to undo: no lifecycle step fails.
    [[nodiscard]] auto compensate(const workflow_record& /*wf*/, std::uint32_t /*step*/)
        -> step_outcome override {
        return step_outcome::done();
    }

private:
    auto finish(const workflow_record& /*wf*/, const lifecycle_params& p) -> step_outcome {
        if (p._terminate) {
            return move(
                p._account, p._instance,
                phases(instance_phase::shutting_down, instance_phase::pending,
                       instance_phase::running, instance_phase::stopping, instance_phase::stopped),
                instance_phase::terminated, p._reason);
        }
        return move(p._account, p._instance, phases(instance_phase::stopping),
                    instance_phase::stopped, p._reason);
    }
};

// ---- AttachVolume and DetachVolume (task 13) -------------------------------------

inline constexpr std::string_view k_attach_kind = "attach";
inline constexpr std::string_view k_detach_kind = "detach";

/// One network volume's attachment to a running instance, or its detach.
struct volume_attach_params {
    std::string _account{};
    std::uint64_t _instance = 0;  ///< also the VM ID
    std::uint64_t _server = 0;
    std::string _reservation{};  ///< the placement workflow's ID
    instance_device _device{};   ///< name, volume, size, attachment ID, DeleteOnTermination
    friend auto operator==(const volume_attach_params&, const volume_attach_params&)
        -> bool = default;
};

[[nodiscard]] inline auto encode_volume_attach_params(const volume_attach_params& p)
    -> std::vector<std::byte> {
    codec::writer w;
    w.u8(1).str(p._account).u64(p._instance).u64(p._server).str(p._reservation);
    instance_codec::put_device(w, p._device);
    return w.take();
}

[[nodiscard]] inline auto decode_volume_attach_params(std::span<const std::byte> bytes)
    -> volume_attach_params {
    codec::reader r(bytes);
    if (r.u8() != 1) {
        throw ec2_codec_error("ec2 codec: unknown volume attach params version");
    }
    volume_attach_params p;
    p._account = r.str();
    p._instance = r.u64();
    p._server = r.u64();
    p._reservation = r.str();
    p._device = instance_codec::get_device(r);
    r.expect_end("volume attach params");
    return p;
}

/// `attach`: the record shows the device `attaching`, the backend's
/// attachment, a storage function, hull's attach, then `attached`; a
/// failure undoes them in reverse and the device goes from the record.
[[nodiscard]] inline auto attach_steps() -> std::vector<std::string> {
    return {"record", "backend", "claim", "plug", "attached"};
}
/// `detach`: `detaching`, hull's detach, the attachment retired, the
/// function given back, the device gone from the record. None fails.
[[nodiscard]] inline auto detach_steps() -> std::vector<std::string> {
    return {"detaching", "unplug", "retire", "unclaim", "remove"};
}

class volume_attach_definition final : public workflow_definition, private server_steps {
public:
    explicit volume_attach_definition(launch_context ctx) : server_steps{std::move(ctx)} {}

    [[nodiscard]] auto run(const workflow_record& wf, std::uint32_t step) -> step_outcome override {
        const auto p = decode_volume_attach_params(wf._params);
        const auto& name = wf._steps[step]._name;
        const auto volume = p._device._volume_id;
        if (wf._kind == k_attach_kind) {
            if (name == "record" || name == "attached") {
                auto d = p._device;
                d._state = name == "record" ? device_state::attaching : device_state::attached;
                return set(p, d, false, name == "record");
            }
            if (name == "backend") {
                return backend_attach({._volume = volume,
                                       ._attachment = p._device._attachment_id,
                                       ._server = p._server});
            }
            if (name == "claim") {
                return claim(p._server, p._reservation, volume);
            }
            if (name == "plug") {
                return plug(p._server, origin(wf, step), p._reservation, volume, p._instance);
            }
            return step_outcome::done();
        }
        if (name == "detaching") {
            auto d = p._device;
            d._state = device_state::detaching;
            return set(p, d, false, false);
        }
        if (name == "unplug") {
            namespace mb = ak::helm::mailbox;
            const auto fn = volume_function(p._server, p._reservation, volume);
            if (!fn) {
                return step_outcome::done();
            }
            return attempt(p._server, origin(wf, step), mb::Type::detach_volume,
                           mb::encode_body(mb::DetachVolume{.volume_id = volume,
                                                            .vm_id = p._instance,
                                                            .device = *fn,
                                                            .timeout_s = 30,
                                                            .policy = mb::DetachPolicy::force}));
        }
        if (name == "retire") {
            return backend_detach(volume, p._device._attachment_id);
        }
        if (name == "unclaim") {
            return unclaim(p._server, p._reservation, volume);
        }
        if (name == "remove") {
            return set(p, p._device, true, false);
        }
        return step_outcome::done();
    }

    [[nodiscard]] auto compensate(const workflow_record& wf, std::uint32_t step)
        -> step_outcome override {
        const auto p = decode_volume_attach_params(wf._params);
        const auto& name = wf._steps[step]._name;
        const auto volume = p._device._volume_id;
        if (wf._kind != k_attach_kind) {
            return step_outcome::done();  // no detach step fails
        }
        if (name == "record") {
            return set(p, p._device, true, false);
        }
        if (name == "backend") {
            return backend_detach(volume, p._device._attachment_id);
        }
        if (name == "claim") {
            return unclaim(p._server, p._reservation, volume);
        }
        if (name == "plug") {
            return unplug(p._server, origin(wf, step), p._reservation, volume, p._instance);
        }
        return step_outcome::done();
    }

private:
    /// Puts (or removes) the device in the record. The first step of an
    /// attach fails when the record refuses it (the name taken meanwhile,
    /// the instance gone); every other change is done once answered.
    auto set(const volume_attach_params& p, const instance_device& d, bool remove, bool first)
        -> step_outcome {
        if (!_ctx._instances) {
            return step_outcome::done();
        }
        const auto r = _ctx._instances(set_device_command{
            ._account = p._account, ._id = p._instance, ._device = d, ._remove = remove});
        if (!r) {
            return step_outcome::waiting();
        }
        if (first && *r != instance_status::ok) {
            return step_outcome::failed(std::string(k_reason_internal));
        }
        return step_outcome::done();
    }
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
