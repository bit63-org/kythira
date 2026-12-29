// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file
/// Metering from the usage stream, and the fleet decorator that writes
/// it (ec2-controller-scale task 10, Requirement 7; ec2-compatible-api
/// Requirement 12.4).
///
/// - `usage_fleet_backend` decorates the co-located fleet backend. Usage
///   reports (`group_usage`, `security_usage`, `edge_usage`, `nat_usage`)
///   go to the usage stream and are acknowledged once it confirms the
///   write; an inventory whose body digest equals the committed one is not
///   committed again. Both are named to the server group by sequence
///   number only (`submit_reports_command::_kept_elsewhere`), which keeps
///   acknowledgements cumulative and gap-free: an ack the group did not
///   commit would be lost with this fleet node, and helm, having dropped
///   the reports, would leave the group a gap it never fills. Without a
///   stream, usage is committed as before (the Raft path), so a
///   deployment moves between the two by setting or clearing the stream.
/// - `metering_worker` reads a range of partitions, drops replays by
///   `(server, boot, report_seq)`, keeps the last reading per series, and
///   turns cumulative readings into deltas: a series' first reading counts
///   from zero (counters start with the attachment or the role's epoch), a
///   reading lower than the previous one is a fault billed as zero that
///   resets the baseline, and a detached entry's reading is its last. It
///   adds deltas to per `(account, hour, meter)` totals and, every
///   `_flush_every_ms`, commits them to `usage_totals` through a sink.
///
/// Exactly once: a flush first saves a checkpoint holding the cursors, the
/// baselines and the totals as a pending commit with the next sequence,
/// then proposes the commit. A worker restarted from that checkpoint
/// proposes the pending commit again, which `usage_totals` drops if it was
/// applied; the stream is trimmed only below saved cursors.
///
/// Meters: `multicast_frames`, `multicast_bytes`, `multicast_replicas_remote`
/// and `multicast_replica_bytes_remote` per NIC's account (group_usage), and
/// `edge_bytes_out` / `edge_bytes_in` per public address's account
/// (edge_usage). Security and NAT meters are stored on the stream for
/// operators but bill nothing.
///
/// Built only under `KYTHIRA_EC2_FLEET`.

#include <kythira/ec2/ec2_fleet.hpp>
#include <kythira/ec2/ec2_server_group.hpp>
#include <kythira/ec2/ec2_usage_stream.hpp>

#include <proto/report.hpp>

#include <openssl/evp.h>

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <tuple>
#include <unordered_map>
#include <utility>
#include <variant>
#include <vector>

namespace kythira::ec2 {

/// Report kinds that go to the usage stream.
[[nodiscard]] inline auto is_usage_report(const ak::proto::ReportBody& body) -> bool {
    namespace p = ak::proto;
    return std::holds_alternative<p::GroupUsage>(body) ||
           std::holds_alternative<p::SecurityUsage>(body) ||
           std::holds_alternative<p::EdgeUsage>(body) || std::holds_alternative<p::NatUsage>(body);
}

namespace usage_detail {

/// Reports start with a fixed 32-byte header (magic, version, kind,
/// server, sequence, body length, reserved); the body follows.
inline constexpr std::size_t k_report_header_bytes = 32;

using digest = std::array<std::byte, 32>;

inline auto body_digest(std::span<const std::byte> report) -> std::optional<digest> {
    if (report.size() < k_report_header_bytes) {
        return std::nullopt;
    }
    digest out{};
    unsigned int len = 0;
    const auto body = report.subspan(k_report_header_bytes);
    EVP_Digest(body.data(), body.size(), reinterpret_cast<unsigned char*>(out.data()), &len,
               EVP_sha256(), nullptr);
    return out;
}

}  // namespace usage_detail

/// Counters of the decorator (metrics).
struct usage_backend_counters {
    std::atomic<std::uint64_t> _to_stream{0};
    std::atomic<std::uint64_t> _stream_failures{0};
    std::atomic<std::uint64_t> _inventories_kept{0};
    std::atomic<std::uint64_t> _usage_committed{0};  ///< usage on the Raft path (no stream)
};

/// The fleet backend with usage on the stream and the inventory digest
/// short-circuit. Thread-safe like the backend it wraps.
class usage_fleet_backend final : public fleet_backend {
public:
    usage_fleet_backend(fleet_backend& inner, server_group_propose propose, server_group_read read,
                        usage_stream* stream)
        : _inner{&inner}, _propose{std::move(propose)}, _read{std::move(read)}, _stream{stream} {}

    /// Switches between the Raft path (nullptr) and a stream. Reports
    /// already acknowledged stay where they went.
    auto set_stream(usage_stream* stream) -> void {
        const std::scoped_lock lock{_mutex};
        _stream = stream;
    }

    auto link_up(std::uint64_t server, std::uint64_t boot, std::int64_t now_ms)
        -> std::optional<std::uint64_t> override {
        {
            // Another node may have committed for this server meanwhile.
            const std::scoped_lock lock{_mutex};
            _committed_inventory.erase(server);
        }
        return _inner->link_up(server, boot, now_ms);
    }

    auto link_down(std::uint64_t server, std::uint64_t boot, std::int64_t now_ms) -> void override {
        _inner->link_down(server, boot, now_ms);
    }

    auto submit(std::uint64_t server, std::uint64_t boot, std::int64_t now_ms,
                std::vector<std::vector<std::byte>> reports) -> submit_outcome override {
        usage_stream* stream = nullptr;
        std::optional<usage_detail::digest> known;
        {
            const std::scoped_lock lock{_mutex};
            stream = _stream;
            if (const auto it = _committed_inventory.find(server);
                it != _committed_inventory.end()) {
                known = it->second;
            }
        }
        submit_reports_command c{._server_id = server, ._boot_id = boot, ._now_ms = now_ms};
        std::vector<usage_record> usage;
        std::optional<usage_detail::digest> recorded_inventory;
        bool read_committed = false;
        for (auto& bytes : reports) {
            const auto rep = ak::proto::decode_report(bytes);
            if (!rep || rep->server_id != server) {
                // The group counts or refuses these as before.
                c._reports.push_back(std::move(bytes));
                continue;
            }
            if (stream != nullptr && is_usage_report(rep->body)) {
                usage.push_back({._server_id = server,
                                 ._boot_id = boot,
                                 ._report_seq = rep->report_seq,
                                 ._received_ms = now_ms,
                                 ._report = std::move(bytes)});
                c._kept_elsewhere.push_back(rep->report_seq);
                continue;
            }
            if (stream == nullptr && is_usage_report(rep->body)) {
                _counters._usage_committed.fetch_add(1, std::memory_order_relaxed);
            }
            if (const auto* inv = std::get_if<ak::proto::Inventory>(&rep->body)) {
                const auto d = usage_detail::body_digest(bytes);
                if (!known && !read_committed) {
                    read_committed = true;
                    known = committed_digest(server, boot);
                }
                if (d && known && *d == *known && inv->boot_id == boot) {
                    _counters._inventories_kept.fetch_add(1, std::memory_order_relaxed);
                    c._kept_elsewhere.push_back(rep->report_seq);
                    continue;
                }
                recorded_inventory = d;
                known = d;
            }
            c._reports.push_back(std::move(bytes));
        }
        std::sort(c._kept_elsewhere.begin(), c._kept_elsewhere.end());
        if (!usage.empty()) {
            if (!stream->append(usage)) {
                // Not durable: no acknowledgement, helm sends them again.
                _counters._stream_failures.fetch_add(1, std::memory_order_relaxed);
                return {};
            }
            _counters._to_stream.fetch_add(usage.size(), std::memory_order_relaxed);
        }
        auto bytes = _propose(server, encode_command(server_command{std::move(c)}));
        if (!bytes) {
            return {};
        }
        const auto r = decode_server_result(*bytes);
        if (r._status != server_group_status::ok) {
            return {._close = true};
        }
        if (recorded_inventory) {
            const std::scoped_lock lock{_mutex};
            _committed_inventory[server] = *recorded_inventory;
        }
        return {._ok = true, ._acked = r._acked_seq};
    }

    auto outbound(std::uint64_t server) -> std::vector<outbound_record> override {
        return _inner->outbound(server);
    }

    [[nodiscard]] auto counters() const -> const usage_backend_counters& { return _counters; }

private:
    auto committed_digest(std::uint64_t server, std::uint64_t boot)
        -> std::optional<usage_detail::digest> {
        const auto rec = _read(server);
        if (!rec || rec->_inventory.empty() || rec->_inventory_boot_id != boot) {
            return std::nullopt;
        }
        return usage_detail::body_digest(rec->_inventory);
    }

    fleet_backend* _inner;
    server_group_propose _propose;
    server_group_read _read;
    mutable std::mutex _mutex;
    usage_stream* _stream;
    std::unordered_map<std::uint64_t, usage_detail::digest> _committed_inventory;
    usage_backend_counters _counters;
};

// ---------------------------------------------------------------------------
// The metering worker.

/// Where a worker saves its checkpoint (a file on the data node, or an
/// object). `save` returns once durable.
class metering_checkpoint_store {
public:
    metering_checkpoint_store() = default;
    metering_checkpoint_store(const metering_checkpoint_store&) = delete;
    auto operator=(const metering_checkpoint_store&) -> metering_checkpoint_store& = delete;
    metering_checkpoint_store(metering_checkpoint_store&&) = delete;
    auto operator=(metering_checkpoint_store&&) -> metering_checkpoint_store& = delete;
    virtual ~metering_checkpoint_store() = default;
    virtual auto save(std::span<const std::byte> bytes) -> bool = 0;
    [[nodiscard]] virtual auto load() const -> std::optional<std::vector<std::byte>> = 0;
};

/// Proposes a totals commit to the account group; true once applied (or
/// found applied already).
using usage_totals_sink = std::function<bool(const usage_totals_commit&)>;

/// Who owns a NIC, and who owns a public address (16 bytes, IPv4 in the
/// first four). nullopt: unknown, billed to `unattributed`.
using nic_account_lookup = std::function<std::optional<std::string>(std::uint64_t nic)>;
using address_account_lookup = std::function<std::optional<std::string>(
    std::uint8_t family, const std::array<std::byte, 16>&)>;

struct metering_config {
    std::string _worker;       ///< unique per partition range, e.g. "meter/0-15"
    std::uint32_t _first = 0;  ///< partitions [_first, _last]
    std::uint32_t _last = 0;
    std::int64_t _flush_every_ms = 60'000;
    std::size_t _read_batch = 1024;
    std::int64_t _hour_ms = 3'600'000;
};

inline constexpr std::string_view k_unattributed = "unattributed";

class metering_worker {
public:
    /// Series: (kind, server, boot or epoch, slot, family, a, b): group
    /// usage is kind 1 with a = NIC, b = attachment; edge usage is kind 2
    /// with the address in a and b.
    using series_key = std::tuple<std::uint8_t, std::uint64_t, std::uint64_t, std::uint8_t,
                                  std::uint8_t, std::uint64_t, std::uint64_t>;

    metering_worker(usage_stream& stream, metering_checkpoint_store& store, usage_totals_sink sink,
                    nic_account_lookup nic_account, address_account_lookup address_account,
                    metering_config cfg)
        : _stream{&stream},
          _store{&store},
          _sink{std::move(sink)},
          _nic_account{std::move(nic_account)},
          _address_account{std::move(address_account)},
          _cfg{std::move(cfg)} {
        if (const auto saved = _store->load()) {
            restore(*saved);
        }
    }

    /// Reads up to one batch per partition; returns how many records it read.
    auto poll() -> std::size_t {
        std::size_t n = 0;
        for (auto p = _cfg._first; p <= _cfg._last && p < _stream->partitions(); ++p) {
            auto& cursor = _cursors[p];
            auto got = _stream->read(p, cursor, _cfg._read_batch);
            for (const auto& r : got._records) {
                consume(r);
            }
            n += got._records.size();
            cursor = std::move(got._next);
        }
        return n;
    }

    /// Commits the totals when a flush is due (or `force`). False when the
    /// checkpoint or the commit failed; the next call tries again.
    auto flush(std::int64_t now_ms, bool force = false) -> bool {
        if (!force && now_ms - _last_flush_ms < _cfg._flush_every_ms) {
            return true;
        }
        _last_flush_ms = now_ms;
        if (!_pending) {
            if (_open._add.empty() && _open._faults == 0) {
                // Nothing to bill, but the cursors may have moved past
                // duplicates and state-free kinds: save them so trims go on.
                return save() && (trim(), true);
            }
            _open._worker = _cfg._worker;
            _open._sequence = _committed + 1;
            _pending = std::move(_open);
            _open = {};
            _pending_saved = false;
        }
        if (!_pending_saved) {
            // Never proposed, so it can still grow: what was read since
            // must be in it, or a checkpoint with the newer cursors would
            // skip those records' totals after a crash.
            for (const auto& [k, v] : _open._add) {
                _pending->_add[k] += v;
            }
            _pending->_faults += _open._faults;
            _open = {};
            if (!save()) {
                // Keep it pending: the next flush saves it again.
                return false;
            }
            _pending_saved = true;
            trim();
        }
        if (!_sink(*_pending)) {
            return false;
        }
        _committed = _pending->_sequence;
        _pending.reset();
        return true;
    }

    [[nodiscard]] auto open_totals() const -> const usage_totals_commit& { return _open; }
    [[nodiscard]] auto committed_sequence() const -> std::uint64_t { return _committed; }
    [[nodiscard]] auto has_pending() const -> bool { return _pending.has_value(); }
    [[nodiscard]] auto series() const -> std::size_t { return _series.size(); }
    [[nodiscard]] auto duplicates() const -> std::uint64_t { return _duplicates; }
    [[nodiscard]] auto faults() const -> std::uint64_t { return _faults_total; }
    [[nodiscard]] auto cursor(std::uint32_t p) const -> std::string {
        const auto it = _cursors.find(p);
        return it == _cursors.end() ? std::string{} : it->second;
    }

private:
    struct last_seen {
        std::uint64_t _boot = 0;
        std::uint64_t _seq = 0;
        std::uint64_t _prev_boot = 0;  ///< the boot before, whose late replays are still dropped
        std::uint64_t _prev_seq = 0;
    };

    auto consume(const usage_record& r) -> void {
        auto& seen = _seen[r._server_id];
        if (r._boot_id == seen._boot) {
            if (r._report_seq <= seen._seq) {
                ++_duplicates;
                return;
            }
            seen._seq = r._report_seq;
        } else if (r._boot_id == seen._prev_boot && r._report_seq <= seen._prev_seq) {
            ++_duplicates;
            return;
        } else {
            seen._prev_boot = seen._boot;
            seen._prev_seq = seen._seq;
            seen._boot = r._boot_id;
            seen._seq = r._report_seq;
            forget_boot(r._server_id, seen._prev_boot);
        }
        const auto rep = ak::proto::decode_report(r._report);
        if (!rep) {
            return;
        }
        const auto hour = r._received_ms - (r._received_ms % _cfg._hour_ms);
        if (const auto* g = std::get_if<ak::proto::GroupUsage>(&rep->body)) {
            for (const auto& e : g->entries) {
                const series_key k{1, r._server_id, r._boot_id, e.slot, 0, e.nic_id, e.attachment};
                const std::array<std::uint64_t, 4> now{e.frames, e.bytes, e.replicas_remote,
                                                       e.replica_bytes_remote};
                static constexpr std::array<std::string_view, 4> meters{
                    "multicast_frames", "multicast_bytes", "multicast_replicas_remote",
                    "multicast_replica_bytes_remote"};
                const auto account = _nic_account ? _nic_account(e.nic_id) : std::nullopt;
                bill(k, now, meters, account, hour, e.detached);
            }
        } else if (const auto* u = std::get_if<ak::proto::EdgeUsage>(&rep->body)) {
            for (const auto& e : u->entries) {
                std::uint64_t a = 0;
                std::uint64_t b = 0;
                for (std::size_t i = 0; i < 8; ++i) {
                    a = (a << 8U) | static_cast<std::uint64_t>(e.address[i]);
                    b = (b << 8U) | static_cast<std::uint64_t>(e.address[i + 8]);
                }
                const series_key k{2, r._server_id, u->epoch, u->slot, e.family, a, b};
                const std::array<std::uint64_t, 2> now{e.bytes_out, e.bytes_in};
                static constexpr std::array<std::string_view, 2> meters{"edge_bytes_out",
                                                                        "edge_bytes_in"};
                const auto account =
                    _address_account ? _address_account(e.family, e.address) : std::nullopt;
                bill(k, now, meters, account, hour, false);
            }
        }
    }

    template<std::size_t N>
    auto bill(const series_key& k, const std::array<std::uint64_t, N>& now,
              const std::array<std::string_view, N>& meters,
              const std::optional<std::string>& account, std::int64_t hour, bool last) -> void {
        auto [it, fresh] = _series.try_emplace(k);
        auto& prev = it->second;
        prev.resize(N, 0);
        const auto& who = account ? *account : std::string{k_unattributed};
        for (std::size_t i = 0; i < N; ++i) {
            if (now[i] < prev[i]) {
                // Never negative: a fault, billed as zero, from a new baseline.
                ++_open._faults;
                ++_faults_total;
            } else if (now[i] > prev[i]) {
                _open._add[{who, hour, std::string{meters[i]}}] += now[i] - prev[i];
            }
            prev[i] = now[i];
        }
        (void)fresh;
        if (last) {
            _series.erase(it);
        }
    }

    /// A new boot's counters start again; the old boot's series are done.
    auto forget_boot(std::uint64_t server, std::uint64_t boot) -> void {
        if (boot == 0) {
            return;
        }
        const auto lo = _series.lower_bound(series_key{1, server, boot, 0, 0, 0, 0});
        auto hi = lo;
        while (hi != _series.end() && std::get<0>(hi->first) == 1 &&
               std::get<1>(hi->first) == server && std::get<2>(hi->first) == boot) {
            ++hi;
        }
        _series.erase(lo, hi);
    }

    auto save() -> bool {
        codec::writer w;
        w.u8(1).u64(_committed).boolean(_pending.has_value());
        if (_pending) {
            w.bytes(encode_usage_totals_commit(*_pending));
        }
        w.u32(static_cast<std::uint32_t>(_cursors.size()));
        for (const auto& [p, c] : _cursors) {
            w.u32(p).str(c);
        }
        w.u32(static_cast<std::uint32_t>(_seen.size()));
        for (const auto& [server, s] : _seen) {
            w.u64(server).u64(s._boot).u64(s._seq).u64(s._prev_boot).u64(s._prev_seq);
        }
        w.u32(static_cast<std::uint32_t>(_series.size()));
        for (const auto& [k, v] : _series) {
            w.u8(std::get<0>(k)).u64(std::get<1>(k)).u64(std::get<2>(k)).u8(std::get<3>(k));
            w.u8(std::get<4>(k)).u64(std::get<5>(k)).u64(std::get<6>(k));
            w.u8(static_cast<std::uint8_t>(v.size()));
            for (const auto x : v) {
                w.u64(x);
            }
        }
        // The open totals are not saved: they are rebuilt from the records
        // after the cursors, which a restart reads again.
        if (!_store->save(w.take())) {
            return false;
        }
        _saved_cursors = _cursors;
        return true;
    }

    auto restore(std::span<const std::byte> in) -> void {
        codec::reader r{in};
        if (r.u8() != 1) {
            throw ec2_codec_error{"metering checkpoint: unknown version"};
        }
        _committed = r.u64();
        if (r.boolean()) {
            _pending = decode_usage_totals_commit(r.bytes());
            _pending_saved = true;
        }
        for (auto n = r.count(8); n > 0; --n) {
            const auto p = r.u32();
            _cursors[p] = r.str();
        }
        for (auto n = r.count(40); n > 0; --n) {
            const auto server = r.u64();
            auto& s = _seen[server];
            s._boot = r.u64();
            s._seq = r.u64();
            s._prev_boot = r.u64();
            s._prev_seq = r.u64();
        }
        for (auto n = r.count(28); n > 0; --n) {
            const auto kind = r.u8();
            const auto server = r.u64();
            const auto boot = r.u64();
            const auto slot = r.u8();
            const auto family = r.u8();
            const auto a = r.u64();
            const auto b = r.u64();
            auto& v = _series[series_key{kind, server, boot, slot, family, a, b}];
            for (auto m = r.u8(); m > 0; --m) {
                v.push_back(r.u64());
            }
        }
        r.expect_end("metering checkpoint");
        _saved_cursors = _cursors;
    }

    auto trim() -> void {
        for (const auto& [p, c] : _saved_cursors) {
            if (!c.empty()) {
                _stream->trim(p, c);
            }
        }
    }

    usage_stream* _stream;
    metering_checkpoint_store* _store;
    usage_totals_sink _sink;
    nic_account_lookup _nic_account;
    address_account_lookup _address_account;
    metering_config _cfg;

    std::map<std::uint32_t, std::string> _cursors;
    std::map<std::uint32_t, std::string> _saved_cursors;
    std::unordered_map<std::uint64_t, last_seen> _seen;
    std::map<series_key, std::vector<std::uint64_t>> _series;
    usage_totals_commit _open;
    std::optional<usage_totals_commit> _pending;
    bool _pending_saved = false;
    std::uint64_t _committed = 0;
    std::int64_t _last_flush_ms = 0;
    std::uint64_t _duplicates = 0;
    std::uint64_t _faults_total = 0;
};

}  // namespace kythira::ec2
