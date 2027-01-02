// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_volume_host.hpp
/// @brief The volume group's backends on its leader
///        (`.kiro/specs/ec2-compatible-api/` task 12a-3b; design "The
///        volume master runs on the volume group's leader").
///
/// One per member. While the member leads the volume group, it holds
/// antikythera's hold volume master (ec2_volume_master.hpp) over the
/// group's hold record space, khold's controller over the khold space when
/// ec2_node composed one (task 12a-3d), and the router
/// (ec2_volume_router.hpp) over both; `step` follows leadership and ticks
/// them. While the member
/// does not lead, there is no master and every backend call answers
/// `unavailable`: ec2_node sends the volume operations' calls to the
/// leader instead (ec2_volume_forward.hpp).
///
/// ### Taking leadership
///
/// The master is rebuilt from the committed records, which the leader must
/// have applied in full (ec2_volume_master.hpp): `step` commits a no-op
/// first (`read_barrier`), so everything an earlier term committed has
/// applied here before `take_leadership`. A barrier or a rebuild that
/// fails leaves the member without a master until the next `step`.
///
/// ### One caller at a time
///
/// The master is not thread-safe and its calls wait for their commits, so
/// the API threads, the forwarded calls and the ticking thread take one
/// mutex. Calls are short (one commit each) and the volume group is one
/// Raft group, whose commits are serial anyway.
///
/// What the master releases goes to the sink: ec2_node's is the link side
/// (ec2_volume_link.hpp, task 12a-3c); `dropping_volume_sink` is for tests
/// that need none.
///
/// Built only under `KYTHIRA_EC2_FLEET`.

#include <kythira/ec2/ec2_data_groups.hpp>
#include <kythira/ec2/ec2_fleet_layer.hpp>
#include <kythira/ec2/ec2_volume_backend.hpp>
#include <kythira/ec2/ec2_volume_master.hpp>
#include <kythira/ec2/ec2_volume_router.hpp>

#include "proto/report.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <vector>

namespace kythira::ec2 {

/// A sink that counts what the master releases and drops it.
class dropping_volume_sink final : public volume_master_sink {
public:
    auto send_config(const ak::proto::ReplicaConfig& /*config*/) -> void override { ++_dropped; }
    auto send_op(const ak::proto::VolumeOp& /*op*/) -> void override { ++_dropped; }
    auto grant_lease(std::uint64_t /*server*/, std::uint64_t /*volume*/, std::uint64_t /*epoch*/)
        -> void override {
        ++_dropped;
    }
    auto sweep_lineage(std::uint64_t /*lineage*/, std::span<const ak::proto::ManifestName> /*live*/)
        -> void override {
        ++_dropped;
    }
    auto destroy_lineage_key(std::uint64_t /*lineage*/) -> void override { ++_dropped; }
    auto send_volume_key(const ak_master::KeyGrant& /*grant*/) -> void override { ++_dropped; }

    [[nodiscard]] auto dropped() const -> std::uint64_t {
        return _dropped.load(std::memory_order_relaxed);
    }

private:
    std::atomic<std::uint64_t> _dropped{0};
};

class volume_host {
public:
    using clock = std::function<ak_master::Time()>;

    /// `leads`: whether this member leads `volume` now. `lease_valid`:
    /// whether it still holds the group's leader lease, without which no
    /// lease grant leaves (ec2_volume_master.hpp). `khold`: khold's hosted
    /// controller over the group's khold record space, which ec2_node
    /// composes (task 12a-3d; the module cannot name khold's types), or
    /// null when no class uses khold: a class configured for khold without
    /// one refuses every create (the router's rule).
    volume_host(data_group& volume, volume_master_sink& sink, std::function<bool()> leads,
                std::function<bool()> lease_valid, volume_backend_classes classes, clock now,
                ak_master::Timing timing = {}, ak_master::Limits limits = {},
                kythira::hosted_block_volume_backend* khold = nullptr)
        : _volume(volume),
          _leads(std::move(leads)),
          _now(std::move(now)),
          _master(sink, volume_records_commit(volume),
                  volume_records_read(volume, volume_backend_space::hold), std::move(lease_valid),
                  timing, limits),
          _hold(_master, _now),
          _khold(khold),
          _router(classes, _hold, khold),
          _backend(*this) {}

    volume_host(const volume_host&) = delete;
    auto operator=(const volume_host&) -> volume_host& = delete;
    volume_host(volume_host&&) = delete;
    auto operator=(volume_host&&) -> volume_host& = delete;
    ~volume_host() = default;

    /// Follows leadership and ticks: called periodically by one thread.
    auto step() -> void {
        const bool leads = _leads();
        const std::scoped_lock lock(_mutex);
        if (!leads) {
            if (_master.leading()) {
                _master.step_down();
                ++_step_downs;
            }
            if (_khold != nullptr && _khold->leading()) {
                _khold->step_down();
            }
            return;
        }
        const bool hold_needed = !_master.leading();
        const bool khold_needed = _khold != nullptr && !_khold->leading();
        if (hold_needed || khold_needed) {
            // Everything earlier terms committed must have applied here.
            if (!read_barrier(_volume)) {
                ++_failed_takeovers;
                return;
            }
            if (khold_needed && !_khold->take_leadership(_now())) {
                ++_failed_khold_takeovers;  // tried again next step
            }
            if (hold_needed) {
                if (!_master.take_leadership(_now())) {
                    ++_failed_takeovers;
                    return;
                }
                ++_takeovers;
            }
        }
        (void)_master.tick(_now());
        if (_khold != nullptr && _khold->leading()) {
            _khold->tick(_now());
        }
    }

    /// One server's reports, as its fleet node sent them: each one the
    /// master reads goes to it. False when there is no master here (the
    /// fleet node's next batch reaches the next leader).
    auto on_reports(std::uint64_t server, const std::vector<std::vector<std::byte>>& reports)
        -> bool {
        const std::scoped_lock lock(_mutex);
        if (!_master.leading()) {
            return false;
        }
        const bool khold = _khold != nullptr && _khold->leading();
        for (const auto& bytes : reports) {
            const auto r = ak::proto::decode_report(bytes);
            if (r && r->server_id == server) {
                (void)_master.on_report(*r, _now());
                if (khold) {
                    // khold decodes again and keeps the kinds it reads.
                    _khold->on_report(bytes, _now());
                }
                ++_reports;
            }
        }
        return true;
    }

    /// A call on the master under the host's mutex, while there is one
    /// (registering storage servers, planned reconnects): false otherwise.
    template<typename F> auto with_master(const F& f) -> bool {
        const std::scoped_lock lock(_mutex);
        if (!_master.leading()) {
            return false;
        }
        f(_master, _now());
        return true;
    }

    /// A call on khold's controller under the host's mutex, while it leads
    /// here: false otherwise. `f` gets the leader's clock.
    template<typename F> auto with_khold(const F& f) -> bool {
        const std::scoped_lock lock(_mutex);
        if (_khold == nullptr || !_khold->leading()) {
            return false;
        }
        f(_now());
        return true;
    }
    [[nodiscard]] auto khold_leading() const -> bool {
        const std::scoped_lock lock(_mutex);
        return _khold != nullptr && _khold->leading();
    }
    [[nodiscard]] auto failed_khold_takeovers() const -> std::uint64_t {
        const std::scoped_lock lock(_mutex);
        return _failed_khold_takeovers;
    }
    [[nodiscard]] auto reports() const -> std::uint64_t {
        const std::scoped_lock lock(_mutex);
        return _reports;
    }

    /// Drops the master (the member stops).
    auto stop() -> void {
        const std::scoped_lock lock(_mutex);
        _master.step_down();
        if (_khold != nullptr) {
            _khold->step_down();
        }
    }

    /// The router as the volume operations reach it on this member: each
    /// call under the host's mutex, `unavailable` while there is no master.
    [[nodiscard]] auto backend() -> block_volume_backend& { return _backend; }

    [[nodiscard]] auto leading() const -> bool {
        const std::scoped_lock lock(_mutex);
        return _master.leading();
    }
    [[nodiscard]] auto takeovers() const -> std::uint64_t {
        const std::scoped_lock lock(_mutex);
        return _takeovers;
    }
    [[nodiscard]] auto failed_takeovers() const -> std::uint64_t {
        const std::scoped_lock lock(_mutex);
        return _failed_takeovers;
    }

private:
    class locked_backend final : public block_volume_backend {
    public:
        explicit locked_backend(volume_host& host) : _host(host) {}

        auto create(const block_volume_spec& spec) -> block_volume_refusal override {
            return call([&] { return _host._router.create(spec); });
        }
        auto destroy(std::uint64_t id) -> block_volume_refusal override {
            return call([&] { return _host._router.destroy(id); });
        }
        auto modify(const block_volume_spec& spec) -> block_volume_refusal override {
            return call([&] { return _host._router.modify(spec); });
        }
        auto enable_io(std::uint64_t id) -> block_volume_refusal override {
            return call([&] { return _host._router.enable_io(id); });
        }
        auto attach(const block_attach_spec& a) -> block_attach_result override {
            const std::scoped_lock lock(_host._mutex);
            if (!_host._master.leading()) {
                return block_volume_refusal::unavailable;
            }
            return _host._router.attach(a);
        }
        auto detach(std::uint64_t volume, std::uint64_t attachment)
            -> block_volume_refusal override {
            return call([&] { return _host._router.detach(volume, attachment); });
        }
        [[nodiscard]] auto condition(std::uint64_t id) const
            -> std::optional<block_volume_condition> override {
            const std::scoped_lock lock(_host._mutex);
            if (!_host._master.leading()) {
                return std::nullopt;
            }
            return _host._router.condition(id);
        }

    private:
        template<typename F> auto call(const F& f) -> block_volume_refusal {
            const std::scoped_lock lock(_host._mutex);
            if (!_host._master.leading()) {
                return block_volume_refusal::unavailable;
            }
            return f();
        }

        volume_host& _host;
    };

    data_group& _volume;
    std::function<bool()> _leads;
    clock _now;
    mutable std::mutex _mutex;
    volume_master _master;
    master_volume_backend _hold;
    kythira::hosted_block_volume_backend* _khold;
    volume_backend_router _router;
    locked_backend _backend;
    std::uint64_t _takeovers = 0;
    std::uint64_t _failed_takeovers = 0;
    std::uint64_t _failed_khold_takeovers = 0;
    std::uint64_t _step_downs = 0;
    std::uint64_t _reports = 0;
};

/// The volume operations' backend on any member: this member's host when
/// it leads the volume group, else the leader through `remote`.
class leader_volume_backend final : public block_volume_backend {
public:
    leader_volume_backend(std::function<bool()> leads, block_volume_backend& local,
                          block_volume_backend& remote)
        : _leads(std::move(leads)), _local(local), _remote(remote) {}

    auto create(const block_volume_spec& spec) -> block_volume_refusal override {
        return pick().create(spec);
    }
    auto destroy(std::uint64_t id) -> block_volume_refusal override { return pick().destroy(id); }
    auto modify(const block_volume_spec& spec) -> block_volume_refusal override {
        return pick().modify(spec);
    }
    auto enable_io(std::uint64_t id) -> block_volume_refusal override {
        return pick().enable_io(id);
    }
    auto attach(const block_attach_spec& a) -> block_attach_result override {
        return pick().attach(a);
    }
    auto detach(std::uint64_t volume, std::uint64_t attachment) -> block_volume_refusal override {
        return pick().detach(volume, attachment);
    }
    [[nodiscard]] auto condition(std::uint64_t id) const
        -> std::optional<block_volume_condition> override {
        return _leads() ? _local.condition(id) : _remote.condition(id);
    }

private:
    [[nodiscard]] auto pick() -> block_volume_backend& { return _leads() ? _local : _remote; }

    std::function<bool()> _leads;
    block_volume_backend& _local;
    block_volume_backend& _remote;
};

}  // namespace kythira::ec2
