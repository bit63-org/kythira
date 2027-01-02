// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_volume_backend.hpp
/// @brief The volume operations' `volume_backend` (ec2_volumes.hpp) over a
///        volume group's master (ec2_volume_master.hpp):
///        `.kiro/specs/ec2-compatible-api/` task 11.
///
/// Turns the service's specs into the master's calls (class `general` or
/// `provisioned` with the volume's own QoS, 512-byte blocks) and the
/// master's volume into the condition the service derives EC2 states
/// from. A modify is up to three committed calls, in the order that keeps
/// every step valid: grow first, then the class (which carries the QoS),
/// else the QoS alone. A failure between them leaves a valid volume; the
/// service records the modification only once every call succeeded, so a
/// retry repeats only what is left.
///
/// One instance serves one volume group on its leader; which group holds
/// a volume, and forwarding to its leader, is ec2_node's wiring (task 13).
///
/// Built only under `KYTHIRA_EC2_FLEET`.

#include <kythira/ec2/ec2_volume_master.hpp>
#include <kythira/ec2/ec2_volumes.hpp>

#include <cstdint>
#include <functional>
#include <optional>
#include <utility>

namespace kythira::ec2 {

class master_volume_backend final : public volume_backend {
public:
    using clock = std::function<ak_master::Time()>;

    master_volume_backend(volume_master& master, clock now)
        : _master(master), _now(std::move(now)) {}

    [[nodiscard]] static auto class_of(const volume_spec& s) -> ak_master::VolumeClass {
        auto c = s._provisioned ? ak_master::provisioned_class() : ak_master::general_class();
        c.qos.iops = s._iops;
        c.qos.mib_per_s = s._mib_per_s;
        return c;
    }

    auto create(const volume_spec& s) -> volume_refusal override {
        if (s._source) {
            // hold restores nothing: snapshots, images and copies are
            // khold's (ec2-compatible-api task 12).
            return volume_refusal::unsupported;
        }
        ak_master::VolumeSpec spec;
        spec.volume_id = s._id;
        spec.lineage_id = s._lineage;
        spec.capacity_blocks = s._capacity_blocks;
        spec.block_size = k_ebs_block_size;
        spec.volume_class = class_of(s);
        spec.multi_attach = s._multi_attach;
        auto r = _master.create_volume(spec, _now());
        if (!r && r.error()._kind == volume_master_failure_kind::refused &&
            r.error()._error == ak_master::Error::duplicate_volume) {
            // A retry of a create that committed: done if it is the same one.
            const auto* v = find(s._id);
            return v != nullptr && v->spec.lineage_id == s._lineage ? volume_refusal::none
                                                                    : volume_refusal::other;
        }
        return refusal(r);
    }

    auto destroy(std::uint64_t id) -> volume_refusal override {
        return refusal(_master.delete_volume(id, _now()));
    }

    auto modify(const volume_spec& s) -> volume_refusal override {
        const auto* v = find(s._id);
        if (v == nullptr) {
            return _master.leading() ? volume_refusal::unknown : volume_refusal::unavailable;
        }
        if (s._multi_attach != v->spec.multi_attach) {
            return volume_refusal::other;  // the master keeps multi-attach fixed at create
        }
        if (s._capacity_blocks != v->spec.capacity_blocks) {
            if (const auto r = refusal(_master.resize(s._id, s._capacity_blocks, _now()));
                r != volume_refusal::none) {
                return r;
            }
        }
        const auto cls = class_of(s);
        v = find(s._id);
        if (v == nullptr) {
            return volume_refusal::unavailable;
        }
        if (cls.replicas != v->spec.volume_class.replicas ||
            cls.multi_attach_allowed != v->spec.volume_class.multi_attach_allowed) {
            return refusal(_master.set_class(s._id, cls, _now()));
        }
        if (cls.qos != v->qos) {
            return refusal(_master.set_qos(s._id, cls.qos, _now()));
        }
        return volume_refusal::none;
    }

    auto enable_io(std::uint64_t id) -> volume_refusal override {
        auto r = _master.enable_io(id, _now());
        if (!r && r.error()._kind == volume_master_failure_kind::refused &&
            r.error()._error == ak_master::Error::not_suspended) {
            return volume_refusal::none;
        }
        return refusal(r);
    }

    auto attach(const block_attach_spec& a) -> block_attach_result override {
        const auto mode = a._read_only ? ak::proto::AttachMode::ro : ak::proto::AttachMode::rw;
        auto r = _master.attach(a._volume, a._attachment, a._server, mode, _now());
        if (r) {
            return *r;
        }
        if (r.error()._kind == volume_master_failure_kind::refused &&
            r.error()._error == ak_master::Error::duplicate_attachment) {
            // A retry of an attach that committed: its generation, if it is
            // the same attachment.
            if (const auto* v = find(a._volume)) {
                for (const auto& at : v->attachments) {
                    if (at.attachment_id == a._attachment && at.server_id == a._server) {
                        return at.generation;
                    }
                }
            }
            return volume_refusal::other;
        }
        return attach_refusal(r.error());
    }

    auto detach(std::uint64_t volume, std::uint64_t attachment) -> volume_refusal override {
        const auto r = _master.detach(volume, attachment, _now());
        if (!r && r.error()._kind == volume_master_failure_kind::refused &&
            r.error()._error == ak_master::Error::unknown_attachment) {
            return volume_refusal::none;  // already gone: a retry
        }
        return refusal(r);
    }

    [[nodiscard]] auto condition(std::uint64_t id) const
        -> std::optional<volume_condition> override {
        const auto* v = find(id);
        if (v == nullptr) {
            return std::nullopt;
        }
        volume_condition c;
        bool primary = false;
        for (const auto& m : v->members) {
            if (m.role == ak::proto::ReplicaRole::joining) {
                continue;
            }
            ++c._members;
            ++c._in_sync;
            if (m.applied_epoch != 0) {
                ++c._reported;
            }
            primary = primary || m.role == ak::proto::ReplicaRole::primary;
        }
        c._replicas = v->spec.volume_class.replicas;
        c._attachments = v->attachments.size();
        c._capacity_blocks = v->spec.capacity_blocks;
        c._serving = primary && !v->failover;
        c._io_suspended = (v->flags & ak::proto::replica_flags::io_suspended) != 0;
        c._impaired = (v->flags & ak::proto::replica_flags::impaired) != 0;
        c._loss_possible = v->loss_possible;
        return c;
    }

    /// An attach's refusal: a second read-write attachment without
    /// multi-attach is the volume in use.
    [[nodiscard]] static auto attach_refusal(const volume_master_failure& f) -> volume_refusal {
        if (f._kind == volume_master_failure_kind::refused &&
            (f._error == ak_master::Error::multi_attach_needed ||
             f._error == ak_master::Error::attachment_limit)) {
            return volume_refusal::attached;
        }
        return refusal(std::unexpected(f));
    }

    /// The master's refusal as the service's.
    [[nodiscard]] static auto refusal(const std::expected<void, volume_master_failure>& r)
        -> volume_refusal {
        if (r) {
            return volume_refusal::none;
        }
        if (r.error()._kind != volume_master_failure_kind::refused) {
            return volume_refusal::unavailable;
        }
        switch (r.error()._error) {
            case ak_master::Error::no_placement:
                return volume_refusal::no_placement;
            case ak_master::Error::attached:
                return volume_refusal::attached;
            case ak_master::Error::unknown_volume:
                return volume_refusal::unknown;
            case ak_master::Error::busy:
            case ak_master::Error::suspended:
                return volume_refusal::busy;
            case ak_master::Error::shrink:
                return volume_refusal::shrink;
            case ak_master::Error::no_candidate:
                return volume_refusal::no_candidate;
            default:
                return volume_refusal::other;
        }
    }

private:
    [[nodiscard]] auto find(std::uint64_t id) const -> const ak_master::Volume* {
        const auto* m = _master.master();
        return m == nullptr ? nullptr : m->volume(id);
    }

    volume_master& _master;
    clock _now;
};

}  // namespace kythira::ec2
