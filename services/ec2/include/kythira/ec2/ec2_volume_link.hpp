// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_volume_link.hpp
/// @brief What the volume master releases, on its way to the servers, and
///        the servers' volume reports on their way to the master
///        (`.kiro/specs/ec2-compatible-api/` task 12a-3c; design
///        "Leases").
///
/// ### Out: `link_volume_sink`
///
/// The master's sink on the volume group's leader:
///
/// - `ReplicaConfig` and `VolumeOp`: signed with the controller key the
///   catalog's key table names (`sign_frame`) and stored as frames of the
///   recipient's server record, under `vol/<volume>/config` (version: the
///   epoch, so a newer config replaces the older) and
///   `vol/<volume>/op/<op_id>`. The fleet node holding the server's link
///   sends a stored frame once per version, on every reconnect too, so a
///   config committed while helm was away still arrives.
/// - Volume keys: the lineage's data key sealed by KMS to the attaching
///   helm's transport key (`lineage_keys::volume_key`), stored as a frame
///   under `vol/<volume>/key/<attachment>` (version: the generation).
///   Only ciphertext for that helm reaches Raft.
/// - Lease grants: not committed. They wait in this sink for the next
///   report message from the fleet node of that server, which answers it
///   with them (`take_grants`). A grant is worth something only to the
///   primary that asked, and only for one lease; the primary asks four
///   times per lease, so a grant lost with a fleet node costs nothing.
///
/// A frame that cannot be signed or committed is counted (`failed`) and
/// dropped: configs are snapshots the master sends again with the next
/// epoch, and helm asks again for a key it lacks (`resend_volume_key`).
/// Lineage sweeps and key destruction are counted and left for task 12
/// (snapshots), which owns lineage lifetimes: keeping a key longer is the
/// safe direction.
///
/// khold's controller (task 12a-3d) shares the sink through ec2_node's
/// adapter: its layouts go out like configs (`send_layout`, signed, under
/// `vol/<volume>/layout` at the epoch) and its volume keys like hold's.
/// Its volume-deleted notices have no link record yet and are counted
/// (`defer`): the khold node keeps the replica until a later layout or an
/// operator removes it, which wastes space but loses nothing.
///
/// ### In: `volume_link_backend`
///
/// Wraps the fleet node's server-group backend: after a batch of reports
/// commits (the server group keeps them, as before), the volume reports
/// among them (replica status, faults, demotions, op outcomes, snapshot
/// progress) go to the volume group's leader (`report`), and the lease
/// grants it answers go on that server's link at once, ahead of nothing
/// else and never committed.
///
/// Built only under `KYTHIRA_EC2_FLEET`.

#include <kythira/ec2/ec2_fleet.hpp>
#include <kythira/ec2/ec2_lineage_keys.hpp>
#include <kythira/ec2/ec2_server_group.hpp>
#include <kythira/ec2/ec2_signer.hpp>
#include <kythira/ec2/ec2_volume_forward.hpp>
#include <kythira/ec2/ec2_volume_master.hpp>
#include <kythira/ec2/ec2_volumes.hpp>

#include "proto/link.hpp"
#include "proto/replica_config.hpp"
#include "proto/report.hpp"
#include "proto/volume_key.hpp"
#include "proto/volume_layout.hpp"
#include "proto/volume_op.hpp"

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace kythira::ec2 {

/// The frame keys the sink stores under.
[[nodiscard]] inline auto volume_config_frame_key(std::uint64_t volume) -> std::string {
    return "vol/" + std::to_string(volume) + "/config";
}
[[nodiscard]] inline auto volume_op_frame_key(std::uint64_t volume, std::uint64_t op)
    -> std::string {
    return "vol/" + std::to_string(volume) + "/op/" + std::to_string(op);
}
[[nodiscard]] inline auto volume_key_frame_key(std::uint64_t volume, std::uint64_t attachment)
    -> std::string {
    return "vol/" + std::to_string(volume) + "/key/" + std::to_string(attachment);
}

[[nodiscard]] inline auto volume_layout_frame_key(std::uint64_t volume) -> std::string {
    return "vol/" + std::to_string(volume) + "/layout";
}

/// Whether a report is one a volume controller reads: hold's volume master
/// (replica status, faults, demotions, op outcomes, snapshot progress) or
/// khold's controller (group status and faults, capacity, attachments).
[[nodiscard]] inline auto is_volume_report(const ak::proto::Report& r) -> bool {
    using k = ak::proto::ReportKind;
    switch (ak::proto::report_kind(r.body)) {
        case k::replica_status:
        case k::volume_fault:
        case k::demotion_confirmed:
        case k::op_outcome:
        case k::snapshot_progress:
        case k::attachment_status:
        case k::group_status:
        case k::capacity:
        case k::group_fault:
            return true;
        default:
            return false;
    }
}

struct link_volume_sink_config {
    server_group_propose _propose;
    server_group_read _read;
    signer* _signer = nullptr;
    std::function<std::optional<signing_key>()> _signing_key;
    /// The volume records, for the account a lineage belongs to.
    volume_record_store* _records = nullptr;
    /// Null: volume keys cannot be sealed (no KMS) and are counted failed.
    lineage_keys* _keys = nullptr;
};

class link_volume_sink final : public volume_master_sink {
public:
    explicit link_volume_sink(link_volume_sink_config c) : _c(std::move(c)) {}

    auto send_config(const ak::proto::ReplicaConfig& config) -> void override {
        const auto key = signing();
        if (!key) {
            return;
        }
        auto c = config;
        c.key_id = key->_key_id;
        auto frame = ak::proto::encode_replica_config(c);
        if (!frame) {
            ++_failed;
            return;
        }
        store(c.server_id, volume_config_frame_key(c.volume_id),
              ak::proto::RecordType::replica_config, c.epoch, *key, std::move(*frame),
              k_replica_config_key_id_offset);
    }

    auto send_op(const ak::proto::VolumeOp& op) -> void override {
        const auto key = signing();
        if (!key) {
            return;
        }
        auto o = op;
        o.key_id = key->_key_id;
        auto frame = ak::proto::encode_volume_op(o);
        if (!frame) {
            ++_failed;
            return;
        }
        store(o.server_id, volume_op_frame_key(o.volume_id, o.op_id),
              ak::proto::RecordType::volume_op, o.epoch, *key, std::move(*frame),
              k_frame_key_id_offset);
    }

    auto grant_lease(std::uint64_t server, std::uint64_t volume, std::uint64_t epoch)
        -> void override {
        const std::scoped_lock lock(_mutex);
        auto& q = _grants[server];
        // The newest grant per volume is the only one worth sending.
        const auto it = std::ranges::find_if(
            q, [&](const volume_lease_grant& g) { return g._volume == volume; });
        if (it != q.end()) {
            it->_epoch = std::max(it->_epoch, epoch);
        } else if (q.size() < k_max_volume_reports) {
            q.push_back({._server = server, ._volume = volume, ._epoch = epoch});
        }
        ++_granted;
    }

    auto sweep_lineage(std::uint64_t /*lineage*/, std::span<const ak::proto::ManifestName> /*live*/)
        -> void override {
        ++_deferred;
    }
    auto destroy_lineage_key(std::uint64_t /*lineage*/) -> void override { ++_deferred; }

    auto send_volume_key(const ak_master::KeyGrant& grant) -> void override {
        auto frame = seal(grant);
        if (!frame) {
            ++_failed;
            return;
        }
        store_unsigned(grant.server_id, volume_key_frame_key(grant.volume_id, grant.attachment_id),
                       ak::proto::RecordType::volume_key, grant.generation, std::move(*frame));
    }

    /// A khold layout for `layout.server_id` (task 12a-3d): signed with the
    /// same controller key and stored under `vol/<volume>/layout` at its
    /// epoch, so a newer layout replaces the older on that server's link.
    auto send_layout(const ak::proto::VolumeLayout& layout) -> void {
        const auto key = signing();
        if (!key) {
            return;
        }
        auto l = layout;
        l.key_id = key->_key_id;
        auto frame = ak::proto::encode_volume_layout(l);
        if (!frame) {
            ++_failed;
            return;
        }
        store(l.server_id, volume_layout_frame_key(l.volume_id),
              ak::proto::RecordType::volume_layout, l.epoch, *key, std::move(*frame),
              k_volume_layout_key_id_offset);
    }
    /// Something the sink has no path for yet, counted (khold's
    /// volume-deleted notices: no link record carries them).
    auto defer() -> void { ++_deferred; }

    /// The grants waiting for `server`, removed.
    [[nodiscard]] auto take_grants(std::uint64_t server) -> std::vector<volume_lease_grant> {
        const std::scoped_lock lock(_mutex);
        const auto it = _grants.find(server);
        if (it == _grants.end()) {
            return {};
        }
        auto out = std::move(it->second);
        _grants.erase(it);
        return out;
    }

    /// Grants waiting for a server whose fleet node never asked again are
    /// worthless once their lease would have ended: dropped on a step-down.
    auto clear_grants() -> void {
        const std::scoped_lock lock(_mutex);
        _grants.clear();
    }

    [[nodiscard]] auto stored() const -> std::uint64_t { return _stored.load(); }
    [[nodiscard]] auto failed() const -> std::uint64_t { return _failed.load(); }
    [[nodiscard]] auto granted() const -> std::uint64_t { return _granted.load(); }
    [[nodiscard]] auto deferred() const -> std::uint64_t { return _deferred.load(); }

private:
    [[nodiscard]] auto signing() -> std::optional<signing_key> {
        auto key = _c._signer != nullptr && _c._signing_key ? _c._signing_key()
                                                            : std::optional<signing_key>{};
        if (!key) {
            ++_failed;
        }
        return key;
    }

    auto store(std::uint64_t server, std::string frame_key, ak::proto::RecordType type,
               std::uint64_t version, const signing_key& key, std::vector<std::byte> frame,
               std::size_t key_id_offset) -> void {
        auto signed_frame = sign_frame(*_c._signer, key, std::move(frame), key_id_offset);
        if (!signed_frame) {
            ++_failed;
            return;
        }
        commit(store_frame_command{._server_id = server,
                                   ._key = std::move(frame_key),
                                   ._type = static_cast<std::uint16_t>(type),
                                   ._version = version,
                                   ._key_id = key._key_id,
                                   ._payload = std::move(*signed_frame)});
    }

    auto store_unsigned(std::uint64_t server, std::string frame_key, ak::proto::RecordType type,
                        std::uint64_t version, std::vector<std::byte> frame) -> void {
        commit(store_frame_command{._server_id = server,
                                   ._key = std::move(frame_key),
                                   ._type = static_cast<std::uint16_t>(type),
                                   ._version = version,
                                   ._key_id = 0,
                                   ._payload = std::move(frame)});
    }

    auto commit(const store_frame_command& c) -> void {
        const auto r = _c._propose(c._server_id, encode_command(server_command{c}));
        // Stale: that version (or a newer) is stored already.
        if (r && (decode_server_result(*r)._status == server_group_status::ok ||
                  decode_server_result(*r)._status == server_group_status::stale)) {
            ++_stored;
        } else {
            ++_failed;
        }
    }

    /// The VolumeKey frame for one attachment, sealed to its helm.
    [[nodiscard]] auto seal(const ak_master::KeyGrant& g) -> std::optional<std::vector<std::byte>> {
        namespace p = ak::proto;
        if (_c._keys == nullptr || _c._records == nullptr || !_c._read) {
            return std::nullopt;
        }
        const auto rec = _c._read(g.server_id);
        if (!rec || !rec->_transport_key || rec->_transport_key->_kem != p::hpke_kem_x25519) {
            return std::nullopt;
        }
        std::string account;
        _c._records->read([&](const volume_record_state_machine& sm) {
            const auto it = sm.volumes().find(g.volume_id);
            if (it != sm.volumes().end() && it->second._lineage == g.lineage_id) {
                account = it->second._account;
            }
        });
        if (account.empty()) {
            return std::nullopt;
        }
        // The header is the HPKE AAD: encode once with a placeholder share.
        p::VolumeKey k{.server_id = g.server_id,
                       .volume_id = g.volume_id,
                       .attachment_id = g.attachment_id,
                       .generation = g.generation};
        k.hpke_enc.fill(std::byte{1});
        const auto header = p::encode_volume_key(k);
        if (!header) {
            return std::nullopt;
        }
        const auto sealed = _c._keys->volume_key(account, g.lineage_id, rec->_transport_key->_key,
                                                 p::volume_key_aad(*header));
        const auto* bytes = std::get_if<kms_bytes>(&sealed);
        if (bytes == nullptr || bytes->size() != p::hpke_enc_size + p::wrapped_volume_key_size) {
            return std::nullopt;
        }
        std::copy_n(bytes->begin(), p::hpke_enc_size, k.hpke_enc.begin());
        std::copy_n(bytes->begin() + p::hpke_enc_size, p::wrapped_volume_key_size,
                    k.wrapped_key.begin());
        auto frame = p::encode_volume_key(k);
        if (!frame) {
            return std::nullopt;
        }
        return std::move(*frame);
    }

    link_volume_sink_config _c;
    std::mutex _mutex;
    std::map<std::uint64_t, std::vector<volume_lease_grant>> _grants;
    std::atomic<std::uint64_t> _stored{0};
    std::atomic<std::uint64_t> _failed{0};
    std::atomic<std::uint64_t> _granted{0};
    std::atomic<std::uint64_t> _deferred{0};
};

/// Sends one server's volume reports to the volume group's leader and
/// answers the grants waiting for that server; nothing when none answered.
using volume_report_send = std::function<std::optional<std::vector<volume_lease_grant>>(
    std::uint64_t server, const std::vector<std::vector<std::byte>>& reports)>;

/// The fleet node's backend: the server group's, with the volume reports
/// passed on and the lease grants put on the link.
class volume_link_backend final : public fleet_backend {
public:
    volume_link_backend(fleet_backend& inner, volume_report_send send)
        : _inner(inner), _send(std::move(send)) {}

    auto link_up(std::uint64_t server, std::uint64_t boot, std::int64_t now_ms)
        -> std::optional<std::uint64_t> override {
        return _inner.link_up(server, boot, now_ms);
    }
    auto link_down(std::uint64_t server, std::uint64_t boot, std::int64_t now_ms) -> void override {
        _inner.link_down(server, boot, now_ms);
        const std::scoped_lock lock(_mutex);
        _pending.erase(server);
    }

    auto submit(std::uint64_t server, std::uint64_t boot, std::int64_t now_ms,
                std::vector<std::vector<std::byte>> reports) -> submit_outcome override {
        std::vector<std::pair<std::uint64_t, std::vector<std::byte>>> candidates;
        for (const auto& r : reports) {
            const auto rep = ak::proto::decode_report(r);
            if (rep && rep->server_id == server && is_volume_report(*rep)) {
                candidates.emplace_back(rep->report_seq, r);
            }
        }
        auto out = _inner.submit(server, boot, now_ms, std::move(reports));
        // Committed first: what the master acts on is on record. A report
        // past the acknowledged sequence did not commit; helm sends it
        // again and the leader sees it then.
        std::vector<std::vector<std::byte>> volume;
        if (out._ok) {
            for (auto& [seq, r] : candidates) {
                if (seq <= out._acked) {
                    volume.push_back(std::move(r));
                }
            }
        }
        if (volume.empty()) {
            return out;
        }
        _forwarded.fetch_add(volume.size(), std::memory_order_relaxed);
        const auto grants = _send(server, volume);
        if (!grants) {
            _unanswered.fetch_add(1, std::memory_order_relaxed);
            return out;
        }
        const std::scoped_lock lock(_mutex);
        auto& q = _pending[server];
        for (const auto& g : *grants) {
            if (g._server == server && q.size() < k_max_volume_reports) {
                q.push_back(g);
            }
        }
        return out;
    }

    auto outbound(std::uint64_t server) -> std::vector<outbound_record> override {
        std::vector<outbound_record> grants;
        {
            const std::scoped_lock lock(_mutex);
            const auto it = _pending.find(server);
            if (it != _pending.end()) {
                for (const auto& g : it->second) {
                    auto payload = ak::proto::encode_lease_grant(
                        {.server_id = g._server, .volume_id = g._volume, .epoch = g._epoch});
                    if (payload) {
                        // Each grant once: a fresh key, never stored.
                        grants.push_back({._key = "lease/" + std::to_string(++_sequence),
                                          ._type = ak::proto::RecordType::lease_grant,
                                          ._payload = std::move(*payload)});
                    }
                }
                _pending.erase(it);
            }
        }
        _granted.fetch_add(grants.size(), std::memory_order_relaxed);
        auto out = _inner.outbound(server);
        // Leases ahead of the outbox's bulk (design "Leases").
        grants.insert(grants.end(), std::make_move_iterator(out.begin()),
                      std::make_move_iterator(out.end()));
        return grants;
    }

    [[nodiscard]] auto forwarded() const -> std::uint64_t { return _forwarded.load(); }
    [[nodiscard]] auto unanswered() const -> std::uint64_t { return _unanswered.load(); }
    [[nodiscard]] auto granted() const -> std::uint64_t { return _granted.load(); }

private:
    fleet_backend& _inner;
    volume_report_send _send;
    std::mutex _mutex;
    std::map<std::uint64_t, std::vector<volume_lease_grant>> _pending;
    std::uint64_t _sequence = 0;
    std::atomic<std::uint64_t> _forwarded{0};
    std::atomic<std::uint64_t> _unanswered{0};
    std::atomic<std::uint64_t> _granted{0};
};

}  // namespace kythira::ec2
