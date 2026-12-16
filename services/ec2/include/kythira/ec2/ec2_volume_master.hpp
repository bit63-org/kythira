// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_volume_master.hpp
/// @brief antikythera's volume master on a volume group's leader, its
///        decisions committed before they take effect
///        (`.kiro/specs/ec2-compatible-api/` task 9; design "The volume
///        master runs on the volume group's leader", "Planned fleet moves do
///        not look like failures"; Requirements 9.3-9.5 and 16.2).
///
/// ### Linked, not ported (design open question 1)
///
/// `ak_hold_master` is antikythera's reference model of the rules
/// (placement in failure domains, epochs, attachment generations, leases,
/// failover, rebuild, moves, snapshot cuts, GC, erasure), checked there by
/// unit tests and the deterministic simulation. kythira compiles its two
/// sources from the antikythera-proto overlay port and drives it through
/// the interface antikythera added for this (`export_state`, `restore`,
/// `reconnecting`), so there is one set of rules.
///
/// ### Decisions before actions (Requirement 9.4)
///
/// The master's transport is a buffer. After every call this adapter
/// exports the master's committed state and diffs it, record by record,
/// against what the group has committed (ec2_volume_group.hpp). No
/// difference (a report that only refreshed a lease, a tick that only
/// resent a config): the buffer is released at once. A difference: it is
/// proposed as one batch, and the buffer is released only once the batch
/// committed. If the proposal fails, times out or is refused as stale,
/// the buffer is dropped and the master is rebuilt from what the group
/// has committed, so nothing the log does not hold ever leaves the leader
/// and nothing the log holds is forgotten (a committed config or op the
/// leader did not see confirmed goes out again on tick, a volume key when
/// helm asks again: `resend_volume_key`).
///
/// ### Leases (Requirement 9.5)
///
/// Replica status reports go to the leader only and stay in its memory;
/// lease acknowledgements are measured on the leader's own monotonic clock
/// (`now`, milliseconds). A new leader rebuilds the master with
/// `restore`, which treats every primary as holding a lease acknowledged
/// at the takeover, so no other replica is promoted until
/// `lease_ms × 1.1` after it. Grants leave only while `lease_valid` says
/// this node still holds its Raft leader lease: a leader that may have
/// been deposed without knowing it grants nothing, and the next leader's
/// wait covers everything it granted before.
///
/// ### Planned fleet moves (Requirement 16.2)
///
/// `reconnecting(server, deadline)` before a fleet node closes a server's
/// link: the server's silence counts from the deadline. It is leader
/// memory, like every silence clock, so the draining fleet node repeats
/// it to each new leader of the group until the deadline has passed (a
/// takeover alone restarts every clock at the takeover, which may end
/// before the deadline).
///
/// The leader must have applied everything committed before
/// `take_leadership` (Raft's no-op of the new term), and the group's
/// commands must apply in log order on every replica, as all of the
/// module's state machines do.
///
/// Built only under `KYTHIRA_EC2_FLEET`.

#include <kythira/ec2/ec2_volume_group.hpp>

#include "hold/master/master.hpp"
#include "hold/master/master_state.hpp"

#include <charconv>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <tuple>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>

namespace kythira::ec2 {

namespace ak_master = ak::hold::master;

/// Where released outputs go: the data layer's link side, which signs
/// configs and ops with the controller key, sends lease grants as
/// `lease_grant` records, has KMS wrap volume keys to the attaching
/// server, and runs lineage sweeps and key destruction.
class volume_master_sink {
public:
    volume_master_sink() = default;
    volume_master_sink(const volume_master_sink&) = delete;
    auto operator=(const volume_master_sink&) -> volume_master_sink& = delete;
    volume_master_sink(volume_master_sink&&) = delete;
    auto operator=(volume_master_sink&&) -> volume_master_sink& = delete;
    virtual ~volume_master_sink() = default;

    virtual auto send_config(const ak::proto::ReplicaConfig& config) -> void = 0;
    virtual auto send_op(const ak::proto::VolumeOp& op) -> void = 0;
    virtual auto grant_lease(std::uint64_t server, std::uint64_t volume, std::uint64_t epoch)
        -> void = 0;
    virtual auto sweep_lineage(std::uint64_t lineage, std::span<const ak::proto::ManifestName> live)
        -> void = 0;
    virtual auto destroy_lineage_key(std::uint64_t lineage) -> void = 0;
    virtual auto send_volume_key(const ak_master::KeyGrant& grant) -> void = 0;
};

/// Proposes a batch to the volume group; the apply result, or nothing when
/// the proposal failed or its outcome is unknown.
using volume_master_commit =
    std::function<std::optional<std::vector<std::byte>>(std::vector<std::byte> command)>;
/// The group's committed records on this node (the leader's state), or
/// nothing when this node cannot serve them.
using volume_master_read = std::function<std::optional<volume_master_view>()>;
/// Whether this node still holds its Raft leader lease.
using volume_master_lease_valid = std::function<bool()>;

enum class volume_master_failure_kind : std::uint8_t {
    refused,        ///< the master refused the call (`_error`)
    not_leader,     ///< no master here: not leading, or stepped down
    not_committed,  ///< decided, but the commit failed; the decision is unknown
};

struct volume_master_failure {
    volume_master_failure_kind _kind{volume_master_failure_kind::refused};
    ak_master::Error _error{ak_master::Error::bad_spec};
};

/// The record keys of ec2_volume_group.hpp.
namespace volume_master_keys {
inline constexpr std::size_t hex_digits = 16;
[[nodiscard]] inline auto key(char prefix, std::uint64_t id) -> std::string {
    constexpr std::string_view digits = "0123456789abcdef";
    std::string out{prefix, '/'};
    out.resize(2 + hex_digits);
    for (std::size_t i = 0; i < hex_digits; ++i) {
        out[2 + hex_digits - 1 - i] = digits[(id >> (4U * i)) & 0xFU];
    }
    return out;
}
/// The id in a key `key` made, if it is one.
[[nodiscard]] inline auto id_of(std::string_view k) -> std::optional<std::uint64_t> {
    std::uint64_t id = 0;
    if (k.size() != 2 + hex_digits) {
        return std::nullopt;
    }
    const auto* first = k.data() + 2;
    const auto* last = k.data() + k.size();
    const auto [end, ec] = std::from_chars(first, last, id, 16);
    if (ec != std::errc{} || end != last || key(k[0], id) != k) {
        return std::nullopt;
    }
    return id;
}
inline constexpr std::string_view next_op = "x";
}  // namespace volume_master_keys

/// The committed state as records (see ec2_volume_group.hpp). Nothing when
/// an op cannot be encoded, which the master never sends.
[[nodiscard]] inline auto volume_master_records(const ak_master::MasterState& s)
    -> std::optional<std::map<std::string, std::vector<std::byte>>> {
    using volume_master_keys::key;
    std::map<std::string, std::vector<std::byte>> out;
    for (const auto& r : s.servers) {
        out.emplace(key('s', r.info.server_id), ak_master::encode_server_record(r));
    }
    for (const auto& v : s.volumes) {
        out.emplace(key('v', v.spec.volume_id), ak_master::encode_volume_record(v));
    }
    for (const auto& snap : s.snapshots) {
        out.emplace(key('n', snap.snapshot_id), ak_master::encode_snapshot_record(snap));
    }
    for (const auto& l : s.lineages) {
        out.emplace(key('l', l.lineage_id), ak_master::encode_lineage_record(l));
    }
    for (const auto e : s.erased) {
        out.emplace(key('e', e), std::vector<std::byte>{});
    }
    for (const auto& op : s.ops) {
        auto record = ak_master::encode_op_record(op);
        if (!record) {
            return std::nullopt;
        }
        out.emplace(key('o', op.op_id), std::move(*record));
    }
    codec::writer w;
    w.u64(s.next_op);
    out.emplace(std::string{volume_master_keys::next_op}, w.take());
    return out;
}

/// The master state the committed records describe. Nothing when a record
/// does not decode, its key does not match its content, or a key is
/// unknown: the group's state is corrupt.
[[nodiscard]] inline auto volume_master_state_of(const volume_master_view& view)
    -> std::optional<ak_master::MasterState> {
    using volume_master_keys::key;
    ak_master::MasterState s;
    s.taken = ak_master::Time{view._taken};
    for (const auto& [k, value] : view._records) {
        if (k == volume_master_keys::next_op) {
            try {
                codec::reader r(value);
                s.next_op = r.u64();
                r.expect_end("next op");
            } catch (const ec2_codec_error&) {
                return std::nullopt;
            }
            continue;
        }
        if (k.size() < 2) {
            return std::nullopt;
        }
        bool matches = false;
        switch (k[0]) {
            case 's': {
                auto r = ak_master::decode_server_record(value);
                matches = r && key('s', r->info.server_id) == k;
                if (matches) {
                    s.servers.push_back(*r);
                }
                break;
            }
            case 'v': {
                auto r = ak_master::decode_volume_record(value);
                matches = r && key('v', r->spec.volume_id) == k;
                if (matches) {
                    s.volumes.push_back(std::move(*r));
                }
                break;
            }
            case 'n': {
                auto r = ak_master::decode_snapshot_record(value);
                matches = r && key('n', r->snapshot_id) == k;
                if (matches) {
                    s.snapshots.push_back(std::move(*r));
                }
                break;
            }
            case 'l': {
                auto r = ak_master::decode_lineage_record(value);
                matches = r && key('l', r->lineage_id) == k;
                if (matches) {
                    s.lineages.push_back(*r);
                }
                break;
            }
            case 'e': {
                const auto id = volume_master_keys::id_of(k);
                matches = id.has_value() && value.empty();
                if (matches) {
                    s.erased.push_back(*id);
                }
                break;
            }
            case 'o': {
                auto r = ak_master::decode_op_record(value);
                matches = r && key('o', r->op_id) == k;
                if (matches) {
                    s.ops.push_back(std::move(*r));
                }
                break;
            }
            default:
                break;
        }
        if (!matches) {
            return std::nullopt;
        }
    }
    return s;
}

/// The volume master of one volume group, on its leader.
class volume_master {
public:
    volume_master(volume_master_sink& sink, volume_master_commit commit, volume_master_read read,
                  volume_master_lease_valid lease_valid, ak_master::Timing timing = {},
                  ak_master::Limits limits = {})
        : _sink{&sink},
          _commit{std::move(commit)},
          _read{std::move(read)},
          _lease_valid{std::move(lease_valid)},
          _timing{timing},
          _limits{limits} {}

    volume_master(const volume_master&) = delete;
    auto operator=(const volume_master&) -> volume_master& = delete;
    volume_master(volume_master&&) = delete;
    auto operator=(volume_master&&) -> volume_master& = delete;
    ~volume_master() = default;

    /// This node became the group's leader: rebuild the master from the
    /// committed records. False (and not leading) when they cannot be read
    /// or are corrupt.
    auto take_leadership(ak_master::Time now) -> bool { return rebuild(now); }
    /// Leadership lost: the master and anything unreleased go.
    auto step_down() -> void {
        _master.reset();
        _buffer._out.clear();
    }
    [[nodiscard]] auto leading() const noexcept -> bool { return _master.has_value(); }
    /// The master, for queries (`volume`, `generation_fenced`,
    /// `key_allowed`, `drained`...). Null when not leading.
    [[nodiscard]] auto master() const noexcept -> const ak_master::Master* {
        return _master ? &*_master : nullptr;
    }
    [[nodiscard]] auto committed_version() const noexcept -> std::uint64_t {
        return _committed._version;
    }

    // ---- calls (each committed before what it sends is released) ----------
    auto add_server(const ak_master::StorageServer& server, ak_master::Time now)
        -> std::expected<void, volume_master_failure> {
        return run(now, [&](ak_master::Master& m) { return m.add_server(server, now); });
    }
    auto drain(std::uint64_t server, ak_master::Time now)
        -> std::expected<void, volume_master_failure> {
        return run(now, [&](ak_master::Master& m) { return m.drain(server); });
    }
    auto create_volume(const ak_master::VolumeSpec& spec, ak_master::Time now)
        -> std::expected<void, volume_master_failure> {
        return run(now, [&](ak_master::Master& m) { return m.create_volume(spec, now); });
    }
    auto delete_volume(std::uint64_t volume, ak_master::Time now)
        -> std::expected<void, volume_master_failure> {
        return run(now, [&](ak_master::Master& m) { return m.delete_volume(volume, now); });
    }
    auto attach(std::uint64_t volume, std::uint64_t attachment_id, std::uint64_t server,
                ak::proto::AttachMode mode, ak_master::Time now)
        -> std::expected<std::uint32_t, volume_master_failure> {
        return run(now, [&](ak_master::Master& m) {
            return m.attach(volume, attachment_id, server, mode, now);
        });
    }
    auto detach(std::uint64_t volume, std::uint64_t attachment_id, ak_master::Time now)
        -> std::expected<void, volume_master_failure> {
        return run(now, [&](ak_master::Master& m) { return m.detach(volume, attachment_id, now); });
    }
    auto resize(std::uint64_t volume, std::uint64_t capacity_blocks, ak_master::Time now)
        -> std::expected<void, volume_master_failure> {
        return run(now,
                   [&](ak_master::Master& m) { return m.resize(volume, capacity_blocks, now); });
    }
    auto set_qos(std::uint64_t volume, const ak::proto::VolumeQos& qos, ak_master::Time now)
        -> std::expected<void, volume_master_failure> {
        return run(now, [&](ak_master::Master& m) { return m.set_qos(volume, qos, now); });
    }
    auto set_class(std::uint64_t volume, const ak_master::VolumeClass& cls, ak_master::Time now)
        -> std::expected<void, volume_master_failure> {
        return run(now, [&](ak_master::Master& m) { return m.set_class(volume, cls, now); });
    }
    auto enable_io(std::uint64_t volume, ak_master::Time now)
        -> std::expected<void, volume_master_failure> {
        return run(now, [&](ak_master::Master& m) { return m.enable_io(volume, now); });
    }
    auto move_replica(std::uint64_t volume, std::uint64_t from, std::uint64_t to,
                      ak_master::Time now) -> std::expected<void, volume_master_failure> {
        return run(now,
                   [&](ak_master::Master& m) { return m.move_replica(volume, from, to, now); });
    }
    auto create_snapshot(std::uint64_t snapshot_id, std::span<const std::uint64_t> volumes,
                         std::uint32_t store_id, ak_master::Time now)
        -> std::expected<void, volume_master_failure> {
        return run(now, [&](ak_master::Master& m) {
            return m.create_snapshot(snapshot_id, volumes, store_id, now);
        });
    }
    auto delete_snapshot(std::uint64_t snapshot_id, ak_master::Time now)
        -> std::expected<void, volume_master_failure> {
        return run(now, [&](ak_master::Master& m) { return m.delete_snapshot(snapshot_id, now); });
    }
    auto gc_finished(std::uint64_t lineage, ak_master::Time now)
        -> std::expected<void, volume_master_failure> {
        return run(now, [&](ak_master::Master& m) {
            m.gc_finished(lineage, now);
            return std::expected<void, ak_master::Error>{};
        });
    }

    // ---- inputs -----------------------------------------------------------
    /// A report from a storage server (the fleet layer hands the hold role's
    /// reports of this group's volumes here).
    auto on_report(const ak::proto::Report& report, ak_master::Time now) -> bool {
        return run(now,
                   [&](ak_master::Master& m) {
                       m.on_report(report, now);
                       return std::expected<void, ak_master::Error>{};
                   })
            .has_value();
    }
    auto tick(ak_master::Time now) -> bool {
        return run(now,
                   [&](ak_master::Master& m) {
                       m.tick(now);
                       return std::expected<void, ak_master::Error>{};
                   })
            .has_value();
    }
    /// A fleet node is about to close `server`'s link for a planned move;
    /// helm should be back by `deadline` (Requirement 16.2).
    auto reconnecting(std::uint64_t server, ak_master::Time deadline) -> void {
        if (_master) {
            _master->reconnecting(server, deadline);
        }
    }
    /// helm asks again for the key of an attachment (after a restart, or
    /// when the leader that attached it lost the commit's answer). Sent
    /// only while the master allows it (Requirement 4.4). False otherwise.
    auto resend_volume_key(std::uint64_t server, std::uint64_t volume, std::uint64_t attachment_id)
        -> bool {
        const auto* v = _master ? _master->volume(volume) : nullptr;
        if (v == nullptr) {
            return false;
        }
        for (const auto& a : v->attachments) {
            if (a.attachment_id == attachment_id && a.server_id == server &&
                _master->key_allowed(server, volume, attachment_id, a.generation)) {
                _sink->send_volume_key({.server_id = server,
                                        .volume_id = volume,
                                        .lineage_id = v->spec.lineage_id,
                                        .attachment_id = attachment_id,
                                        .generation = a.generation});
                return true;
            }
        }
        return false;
    }

private:
    using output = std::variant<ak::proto::ReplicaConfig, ak::proto::VolumeOp,
                                std::tuple<std::uint64_t, std::uint64_t, std::uint64_t>,
                                std::pair<std::uint64_t, std::vector<ak::proto::ManifestName>>,
                                std::uint64_t, ak_master::KeyGrant>;

    /// The master's transport: holds everything until the decisions behind
    /// it are committed.
    class buffer final : public ak_master::Transport {
    public:
        auto send_config(const ak::proto::ReplicaConfig& config) -> void override {
            _out.emplace_back(config);
        }
        auto send_op(const ak::proto::VolumeOp& op) -> void override { _out.emplace_back(op); }
        auto grant_lease(std::uint64_t server, std::uint64_t volume, std::uint64_t epoch)
            -> void override {
            _out.emplace_back(std::tuple{server, volume, epoch});
        }
        auto sweep_lineage(std::uint64_t lineage, std::span<const ak::proto::ManifestName> live)
            -> void override {
            _out.emplace_back(
                std::pair{lineage, std::vector<ak::proto::ManifestName>(live.begin(), live.end())});
        }
        auto destroy_lineage_key(std::uint64_t lineage) -> void override {
            _out.emplace_back(lineage);
        }
        auto send_volume_key(const ak_master::KeyGrant& grant) -> void override {
            _out.emplace_back(grant);
        }

        std::vector<output> _out;
    };

    template<typename F>
    auto run(ak_master::Time now, F&& call)
        -> std::expected<typename decltype(call(std::declval<ak_master::Master&>()))::value_type,
                         volume_master_failure> {
        using value = typename decltype(call(std::declval<ak_master::Master&>()))::value_type;
        if (!_master) {
            return std::unexpected(volume_master_failure{
                ._kind = volume_master_failure_kind::not_leader, ._error = {}});
        }
        auto result = call(*_master);
        if (!settle(now)) {
            return std::unexpected(
                volume_master_failure{._kind = _master ? volume_master_failure_kind::not_committed
                                                       : volume_master_failure_kind::not_leader,
                                      ._error = {}});
        }
        if (!result) {
            return std::unexpected(volume_master_failure{
                ._kind = volume_master_failure_kind::refused, ._error = result.error()});
        }
        if constexpr (std::is_void_v<value>) {
            return {};
        } else {
            return *result;
        }
    }

    /// Commits what the last call decided, then releases what it sent; or
    /// drops it and rebuilds from the committed records. False when the
    /// call's decisions did not commit.
    auto settle(ak_master::Time now) -> bool {
        auto records = volume_master_records(_master->export_state(now));
        if (!records) {
            step_down();  // the master produced an op its own encoder refuses
            return false;
        }
        volume_master_batch batch{
            ._base = _committed._version, ._taken = now.count(), ._puts = {}, ._erases = {}};
        for (const auto& [key, value] : *records) {
            const auto it = _committed._records.find(key);
            if (it == _committed._records.end() || it->second != value) {
                batch._puts.emplace_back(key, value);
            }
        }
        for (const auto& [key, value] : _committed._records) {
            if (!records->contains(key)) {
                batch._erases.push_back(key);
            }
        }
        if (!batch._puts.empty() || !batch._erases.empty()) {
            const auto answer = _commit(encode_volume_master_batch(batch));
            bool ok = false;
            if (answer) {
                try {
                    ok = volume_master_state_machine::decode_result(*answer) ==
                         volume_master_status::ok;
                } catch (const ec2_codec_error&) {
                    ok = false;
                }
            }
            if (!ok) {
                _buffer._out.clear();
                rebuild(now);
                return false;
            }
            _committed._records = std::move(*records);
            _committed._taken = batch._taken;
            ++_committed._version;
        }
        release();
        return true;
    }

    auto release() -> void {
        auto out = std::move(_buffer._out);
        _buffer._out.clear();
        const bool may_grant = _lease_valid();
        for (auto& o : out) {
            if (auto* c = std::get_if<ak::proto::ReplicaConfig>(&o)) {
                _sink->send_config(*c);
            } else if (auto* op = std::get_if<ak::proto::VolumeOp>(&o)) {
                _sink->send_op(*op);
            } else if (auto* g =
                           std::get_if<std::tuple<std::uint64_t, std::uint64_t, std::uint64_t>>(
                               &o)) {
                if (may_grant) {
                    _sink->grant_lease(std::get<0>(*g), std::get<1>(*g), std::get<2>(*g));
                }
            } else if (auto* s = std::get_if<
                           std::pair<std::uint64_t, std::vector<ak::proto::ManifestName>>>(&o)) {
                _sink->sweep_lineage(s->first, s->second);
            } else if (auto* l = std::get_if<std::uint64_t>(&o)) {
                _sink->destroy_lineage_key(*l);
            } else if (auto* k = std::get_if<ak_master::KeyGrant>(&o)) {
                _sink->send_volume_key(*k);
            }
        }
    }

    auto rebuild(ak_master::Time now) -> bool {
        _master.reset();
        _buffer._out.clear();
        auto view = _read();
        if (!view) {
            return false;
        }
        auto state = volume_master_state_of(*view);
        if (!state) {
            return false;
        }
        _master.emplace(_buffer, _timing, _limits);
        if (!view->_records.empty() && !_master->restore(*state, now)) {
            _master.reset();
            return false;
        }
        _committed = std::move(*view);
        return true;
    }

    volume_master_sink* _sink;
    volume_master_commit _commit;
    volume_master_read _read;
    volume_master_lease_valid _lease_valid;
    ak_master::Timing _timing;
    ak_master::Limits _limits;
    buffer _buffer;
    std::optional<ak_master::Master> _master;
    volume_master_view _committed;
};

}  // namespace kythira::ec2
