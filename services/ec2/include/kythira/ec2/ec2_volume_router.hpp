// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_volume_router.hpp
/// @brief The volume service's backend that routes each call to the
///        block backend of the volume's class
///        (`.kiro/specs/khold-block-service/` task 21, Requirement 18.3).
///
/// Each class's backend is the operator's choice (ec2_volume_classes.hpp):
/// `hold` (antikythera's hold, through the volume master,
/// ec2_volume_backend.hpp) or `khold` (khold's controller, run beside the
/// master on the volume group's leader by the khold module's hosted
/// controller).
///
/// A volume stays with the backend that created it: a later change of the
/// setting applies to new volumes only, and the router finds an existing
/// volume by asking each backend whether it holds it. A modification goes
/// to that backend even when it changes the class: moving a volume between
/// backends is a mirror migration (khold task 18), which the EC2 module
/// does not start yet, so hold changes the replica count in place and
/// khold refuses it. DescribeVolumes and the other calls are unchanged:
/// the volume service sees one backend.

#include <kythira/ec2/ec2_volume_classes.hpp>
#include <kythira/ec2/ec2_volumes.hpp>

#include <cstdint>
#include <optional>
#include <span>

namespace kythira::ec2 {

/// The volume service's backend: new volumes go to their class's backend,
/// everything else to the backend that holds the volume.
class volume_backend_router final : public volume_backend {
public:
    /// `khold` may be null when no class uses it (a build or a deployment
    /// without khold); a class configured for khold without one refuses
    /// every create.
    volume_backend_router(volume_backend_classes classes, volume_backend& hold,
                          volume_backend* khold)
        : _classes(classes), _hold(hold), _khold(khold) {}

    [[nodiscard]] auto classes() const noexcept -> const volume_backend_classes& {
        return _classes;
    }

    auto create(const volume_spec& s) -> volume_refusal override {
        auto* b = backend(_classes.of(s._provisioned));
        if (b == nullptr) {
            return volume_refusal::other;
        }
        // A retry of a create that landed before the setting changed
        // answers from where the volume is.
        if (auto* owner = holder(s._id); owner != nullptr && owner != b) {
            return owner->create(s);
        }
        return b->create(s);
    }

    auto destroy(std::uint64_t id) -> volume_refusal override {
        if (auto* owner = holder(id)) {
            return owner->destroy(id);
        }
        return unheld([&](volume_backend& b) { return b.destroy(id); });
    }

    auto modify(const volume_spec& s) -> volume_refusal override {
        auto* owner = holder(s._id);
        if (owner == nullptr) {
            return unheld([&](volume_backend& b) { return b.modify(s); });
        }
        return owner->modify(s);
    }

    auto enable_io(std::uint64_t id) -> volume_refusal override {
        if (auto* owner = holder(id)) {
            return owner->enable_io(id);
        }
        return unheld([&](volume_backend& b) { return b.enable_io(id); });
    }

    auto attach(const block_attach_spec& a) -> block_attach_result override {
        if (auto* owner = holder(a._volume)) {
            return owner->attach(a);
        }
        // As unheld(): unknown only if every backend says so.
        auto r = _hold.attach(a);
        if (r || r.error() != volume_refusal::unknown || _khold == nullptr) {
            return r;
        }
        return _khold->attach(a);
    }

    auto detach(std::uint64_t volume, std::uint64_t attachment) -> volume_refusal override {
        if (auto* owner = holder(volume)) {
            return owner->detach(volume, attachment);
        }
        return unheld([&](volume_backend& b) { return b.detach(volume, attachment); });
    }

    [[nodiscard]] auto condition(std::uint64_t id) const
        -> std::optional<volume_condition> override {
        if (auto c = _hold.condition(id)) {
            return c;
        }
        return _khold != nullptr ? _khold->condition(id) : std::nullopt;
    }

    // ---- snapshots: hold has none, so they are khold's whatever the class --

    /// Every volume of one call must be held by one backend (one cut).
    auto create_snapshots(std::span<const block_snapshot_spec> specs) -> volume_refusal override {
        volume_backend* owner = nullptr;
        for (const auto& s : specs) {
            auto* b = holder(s._volume);
            if (b == nullptr) {
                // The service knows the volume, so a backend that cannot
                // answer (khold not leading) is the likelier cause.
                return _khold == nullptr ? volume_refusal::unknown : volume_refusal::unavailable;
            }
            if (owner != nullptr && owner != b) {
                return volume_refusal::unsupported;
            }
            owner = b;
        }
        return owner == nullptr ? volume_refusal::other : owner->create_snapshots(specs);
    }

    auto delete_snapshot(std::uint64_t id) -> volume_refusal override {
        return _khold != nullptr ? _khold->delete_snapshot(id) : _hold.delete_snapshot(id);
    }

    [[nodiscard]] auto snapshot_condition(std::uint64_t id) const
        -> std::optional<block_snapshot_condition> override {
        return _khold != nullptr ? _khold->snapshot_condition(id) : _hold.snapshot_condition(id);
    }

private:
    [[nodiscard]] auto backend(volume_backend_kind k) const -> volume_backend* {
        return k == volume_backend_kind::khold ? _khold : &_hold;
    }

    [[nodiscard]] auto holder(std::uint64_t id) const -> volume_backend* {
        if (_hold.condition(id)) {
            return &_hold;
        }
        if (_khold != nullptr && _khold->condition(id)) {
            return _khold;
        }
        return nullptr;
    }

    /// No backend holds the volume: `unknown` only if every backend says
    /// so; one that cannot answer (not leading) makes it `unavailable`.
    template<class F> auto unheld(F&& call) -> volume_refusal {
        auto r = call(_hold);
        if (r != volume_refusal::unknown || _khold == nullptr) {
            return r;
        }
        return call(*_khold);
    }

    volume_backend_classes _classes;
    volume_backend& _hold;
    volume_backend* _khold;
};

}  // namespace kythira::ec2
