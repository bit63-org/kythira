// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_khold.hpp
/// @brief khold's controller in ec2_node, beside the hold volume master on
///        the volume group's leader (`.kiro/specs/ec2-compatible-api/`
///        task 12a-3d; `.kiro/specs/khold-block-service/` task 21).
///
/// The EC2 module cannot name khold's types (services/README.md,
/// "Boundary rules"), so the daemon composes them: this file is ec2_node's
/// one `module-adapter` onto khold (services/ec2/boundary-allow.txt). It
/// builds khold's `HostedController` over the volume group's khold record
/// space (`space_records_commit` / `volume_records_read`) and hands it to
/// `volume_host` as core's `hosted_block_volume_backend`, which leads,
/// steps down, ticks and reads reports with the hold master.
///
/// What the controller sends goes out through the hold master's sink
/// (`link_volume_sink`): layouts signed with the controller key and stored
/// as `vol/<volume>/layout` frames of the recipient's server record, volume
/// keys sealed by KMS to the attaching helm. Volume-deleted notices have no
/// link record yet and are counted; lineage key destruction is deferred
/// with hold's (task 12).
///
/// Storage servers register through the admin call AddStorageServer with
/// Backend "khold": registration carries the server's identity; its drives
/// arrive with its capacity reports.
///
/// Recovery mode (`.kiro/specs/az-cold-start/` task 12b): each time the
/// controller takes leadership it judges from the server group which
/// storage servers are linked (`server_linked`: connected and seen in the
/// last `k_recovery_link_silence_ms`), and holds back its replacements
/// while too many are not. Entries and exits are logged and counted, and
/// its state is exported with the other khold metrics.
///
/// Built only where ec2_node has its data layer and the khold module is
/// built (`KYTHIRA_EC2_KHOLD`, cmd/CMakeLists.txt).

#include <kythira/ec2/ec2_data_groups.hpp>
#include <kythira/ec2/ec2_fleet_layer.hpp>
#include <kythira/ec2/ec2_volume_forward.hpp>
#include <kythira/ec2/ec2_volume_link.hpp>

#include <kythira/khold/controller/hosted_controller.hpp>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <iostream>
#include <memory>
#include <optional>
#include <string>
#include <utility>

namespace kythira::ec2_node {

namespace kc = kythira::khold::controller;

/// khold's transport onto the link side.
class khold_link_transport final : public kc::Transport {
public:
    explicit khold_link_transport(kythira::ec2::link_volume_sink& sink) : _sink(sink) {}

    // The hosted controller commits its decisions itself; none reach here.
    auto propose(const kc::Decision& /*d*/) -> void override { ++_unexpected; }
    auto send_layout(const ak::proto::VolumeLayout& layout) -> void override {
        ++_layouts;
        _sink.send_layout(layout);
    }
    auto send_volume_deleted(std::uint64_t /*server*/, std::uint64_t /*volume*/) -> void override {
        ++_deleted;
        _sink.defer();
    }
    auto send_volume_key(const kc::KeyGrant& g) -> void override {
        _sink.send_volume_key(kythira::ec2::ak_master::KeyGrant{.server_id = g.server_id,
                                                                .volume_id = g.volume_id,
                                                                .lineage_id = g.lineage_id,
                                                                .attachment_id = g.attachment_id,
                                                                .generation = g.generation});
    }
    auto destroy_lineage_key(std::uint64_t lineage) -> void override {
        _sink.destroy_lineage_key(lineage);
    }

    [[nodiscard]] auto layouts() const -> std::uint64_t { return _layouts.load(); }
    [[nodiscard]] auto deleted() const -> std::uint64_t { return _deleted.load(); }
    [[nodiscard]] auto unexpected() const -> std::uint64_t { return _unexpected.load(); }

private:
    kythira::ec2::link_volume_sink& _sink;
    std::atomic<std::uint64_t> _layouts{0};
    std::atomic<std::uint64_t> _deleted{0};
    std::atomic<std::uint64_t> _unexpected{0};
};

/// The controller and its transport, owned by the EC2 module.
class ec2_khold {
public:
    using clock = kc::HostedController::clock;

    /// How recently a server must have been seen to count as linked when
    /// the controller starts: well past the links' report interval (a
    /// khold node reports every second), well short of an outage.
    static constexpr std::int64_t k_recovery_link_silence_ms = 60'000;

    ec2_khold(kythira::ec2::data_group& volume, const kythira::ec2::data_group& servers,
              kythira::ec2::link_volume_sink& sink, clock now)
        : _transport(sink),
          _controller(
              _transport,
              kythira::ec2::space_records_commit(volume, kythira::ec2::volume_backend_space::khold),
              kythira::ec2::volume_records_read(volume, kythira::ec2::volume_backend_space::khold),
              std::move(now)) {
        _controller.set_links([&servers](std::uint64_t server) {
            const auto now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                    std::chrono::system_clock::now().time_since_epoch())
                                    .count();
            return kythira::ec2::server_linked(servers, server, now_ms, k_recovery_link_silence_ms);
        });
        _controller.set_recovery_events([this](const kc::RecoveryEvent& e) {
            if (e.entered) {
                ++_recovery_entries;
                std::cerr << "ec2: khold controller entered recovery mode ("
                          << (e.entry ? raft::to_string(*e.entry) : "unknown")
                          << "): replacements wait until the storage servers report" << std::endl;
            } else {
                ++_recovery_exits;
                std::cerr << "ec2: khold controller left recovery mode ("
                          << (e.exit ? raft::to_string(*e.exit) : "unknown") << "), "
                          << e.still_silent.size() << " storage servers still silent";
                for (std::size_t i = 0; i < e.still_silent.size() && i < 32; ++i) {
                    std::cerr << (i == 0 ? ": " : ", ") << e.still_silent[i];
                }
                std::cerr << std::endl;
            }
        });
    }

    ec2_khold(const ec2_khold&) = delete;
    auto operator=(const ec2_khold&) -> ec2_khold& = delete;
    ec2_khold(ec2_khold&&) = delete;
    auto operator=(ec2_khold&&) -> ec2_khold& = delete;
    ~ec2_khold() = default;

    [[nodiscard]] auto backend() -> kythira::hosted_block_volume_backend& { return _controller; }
    [[nodiscard]] auto transport() const -> const khold_link_transport& { return _transport; }

    /// Recovery mode's state: call under the volume host's mutex
    /// (`volume_host::with_khold`). Nothing while the controller does not
    /// lead.
    [[nodiscard]] auto recovery() const -> std::optional<kc::RecoveryStatus> {
        const auto* c = _controller.controller();
        if (c == nullptr) {
            return std::nullopt;
        }
        return c->recovery();
    }
    [[nodiscard]] auto recovery_entries() const -> std::uint64_t {
        return _recovery_entries.load();
    }
    [[nodiscard]] auto recovery_exits() const -> std::uint64_t { return _recovery_exits.load(); }

    /// Registers a storage server's khold node: call under the volume
    /// host's mutex (`volume_host::with_khold`), while the controller leads.
    /// The server is its own metal host (host 0): ec2_node knows no metal
    /// host for it.
    [[nodiscard]] auto add_server(const kythira::ec2::ak_master::StorageServer& s, kc::Time now)
        -> kythira::ec2::storage_server_answer {
        kc::StorageServer k;
        k.server_id = s.server_id;
        k.endpoint = s.endpoint;
        k.port = s.port;
        k.rack = s.rack;
        k.power = s.power;
        kythira::ec2::storage_server_answer a;
        const auto r = _controller.add_server(k, now);
        if (r) {
            a._outcome = kythira::ec2::storage_server_outcome::added;
        } else if (r.error().kind == kc::HostedFailureKind::refused) {
            a._outcome = kythira::ec2::storage_server_outcome::refused;
            a._reason = r.error().error ? std::string(kc::to_string(*r.error().error))
                                        : std::string("host_taken");
        }
        return a;
    }

private:
    khold_link_transport _transport;
    kc::HostedController _controller;
    std::atomic<std::uint64_t> _recovery_entries{0};
    std::atomic<std::uint64_t> _recovery_exits{0};
};

}  // namespace kythira::ec2_node
