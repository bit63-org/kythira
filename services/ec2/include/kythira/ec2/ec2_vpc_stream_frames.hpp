// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_vpc_stream_frames.hpp
/// @brief A VPC stream's frames and the leader's cutter
///        (`.kiro/specs/ec2-controller-scale/` task 2, Requirements 1.1,
///        1.3 and 1.6).
///
/// The stream's committed state (`ec2_vpc_stream.hpp`) holds records and
/// signatures; the frames are antikythera's `VpcStream` encoding of them,
/// rebuilt the same on every replica. A delta is signed once, whatever the
/// number of members, through the `signer` (the key stays in KMS or the
/// HSM: Requirement 1.6, `ec2-compatible-api` Requirement 6), and checked
/// against the key table's public key before it is committed.
///
/// `vpc_stream_cutter` is the network group leader's worker:
///
/// - a VPC with committed changes the stream has not carried is cut once
///   its window has passed since the leader first saw the change (100 ms
///   by default, at most 1 s, Requirement 1.3), or at once for a workflow
///   barrier or when the versions moved by `max_records` or more;
/// - every unsigned delta and snapshot is signed and the signature
///   committed;
/// - a snapshot is built when the stream wants one (turned on, skipped a
///   diff too big for a delta, a member asked) or every `snapshot_every`
///   deltas.
///
/// It keeps nothing that matters: a new leader's cutter finds every due
/// cut and unsigned frame in the committed state, and the commands name
/// the sequence they expect, so a deposed leader's late proposal is
/// refused as stale. Time is the caller's.
///
/// Built only under `KYTHIRA_EC2_FLEET`: it uses antikythera's codecs.

#include <kythira/ec2/ec2_signer.hpp>
#include <kythira/ec2/ec2_vpc_stream.hpp>

#include "proto/vpc_stream.hpp"

#include <algorithm>
#include <cstdint>
#include <expected>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <vector>

namespace kythira::ec2 {

[[nodiscard]] inline auto to_ak(const stream_record& r) -> ak::proto::StreamRecord {
    return {.type = static_cast<ak::proto::StreamRecordType>(r._type),
            .op = static_cast<ak::proto::StreamOp>(r._op),
            .body = r._body};
}

namespace stream_frames_detail {

[[nodiscard]] inline auto header(const vpc_stream& s, std::uint16_t key_id)
    -> ak::proto::VpcStream {
    ak::proto::VpcStream f;
    f.key_id = key_id;
    f.vpc_id = s._vpc_id;
    f.vni = s._vni;
    f.incarnation = s._incarnation;
    f.lookup = s._lookup;
    return f;
}

}  // namespace stream_frames_detail

/// A delta's frame: with its committed signature, or a blank one (and
/// `key_id`) to sign.
[[nodiscard]] inline auto build_delta_frame(const vpc_stream& s, const stream_delta& d,
                                            std::uint16_t key_id)
    -> std::expected<std::vector<std::byte>, ak::proto::DecodeError> {
    auto f = stream_frames_detail::header(s, d._signature ? d._key_id : key_id);
    f.kind = ak::proto::StreamKind::delta;
    f.from_sequence = d._from;
    f.to_sequence = d._to;
    f.records.reserve(d._records.size());
    for (const auto& r : d._records) {
        f.records.push_back(to_ak(r));
    }
    if (d._signature) {
        std::ranges::copy(*d._signature, f.signature.begin());
    }
    return ak::proto::encode_vpc_stream(f);
}

/// The snapshot's parts, in order: signed once committed, else blank.
[[nodiscard]] inline auto build_snapshot_frames(const vpc_stream& s, std::uint16_t key_id)
    -> std::expected<std::vector<std::vector<std::byte>>, ak::proto::DecodeError> {
    std::vector<std::vector<std::byte>> out;
    if (!s._snapshot) {
        return out;
    }
    const auto& snap = *s._snapshot;
    std::vector<const std::pair<const stream_key, std::vector<std::byte>>*> all;
    all.reserve(snap._records.size());
    for (const auto& kv : snap._records) {
        all.push_back(&kv);
    }
    for (std::size_t p = 0; p < snap._parts.size(); ++p) {
        auto f = stream_frames_detail::header(s, snap.signed_() ? snap._key_id : key_id);
        f.kind = ak::proto::StreamKind::snapshot;
        f.part = static_cast<std::uint16_t>(p);
        f.part_count = static_cast<std::uint16_t>(snap._parts.size());
        f.snapshot_id = snap._id;
        f.to_sequence = snap._sequence;
        for (auto i = snap._parts[p].first; i < snap._parts[p].second; ++i) {
            f.records.push_back(
                {.type = static_cast<ak::proto::StreamRecordType>(all[i]->first.first),
                 .op = ak::proto::StreamOp::put,
                 .body = all[i]->second});
        }
        if (snap.signed_()) {
            std::ranges::copy(snap._signatures.at(p), f.signature.begin());
        }
        auto bytes = ak::proto::encode_vpc_stream(f);
        if (!bytes) {
            return std::unexpected(bytes.error());
        }
        out.push_back(std::move(*bytes));
    }
    return out;
}

/// The signed frames a member can be sent: the delta ending at `to`, if
/// it is retained and signed.
[[nodiscard]] inline auto signed_delta_frame(const vpc_stream& s, std::uint64_t to)
    -> std::optional<std::vector<std::byte>> {
    for (const auto& d : s._deltas) {
        if (d._to == to && d._signature) {
            auto f = build_delta_frame(s, d, d._key_id);
            if (f) {
                return std::move(*f);
            }
        }
    }
    return std::nullopt;
}

/// Signs one delta: the command to commit, or nullopt when the signer
/// refused or answered something the public key does not verify.
[[nodiscard]] inline auto sign_stream_delta(signer& sig, const signing_key& key,
                                            const vpc_stream& s, const stream_delta& d)
    -> std::optional<sign_stream_delta_command> {
    stream_delta blank = d;
    blank._signature.reset();
    auto frame = build_delta_frame(s, blank, key._key_id);
    if (!frame) {
        return std::nullopt;
    }
    const auto out = checked_sign(sig, key, ak::proto::vpc_stream_signed_bytes(*frame));
    if (!out) {
        return std::nullopt;
    }
    sign_stream_delta_command c{._vpc_id = s._vpc_id, ._to = d._to, ._key_id = key._key_id};
    std::ranges::copy(*out, c._signature.begin());
    return c;
}

/// Signs every part of the stream's snapshot (one signature a part).
[[nodiscard]] inline auto sign_stream_snapshot(signer& sig, const signing_key& key,
                                               const vpc_stream& s)
    -> std::optional<sign_stream_snapshot_command> {
    if (!s._snapshot) {
        return std::nullopt;
    }
    vpc_stream unsigned_copy = s;
    unsigned_copy._snapshot->_signatures.clear();
    auto frames = build_snapshot_frames(unsigned_copy, key._key_id);
    if (!frames) {
        return std::nullopt;
    }
    sign_stream_snapshot_command c{
        ._vpc_id = s._vpc_id, ._snapshot_id = s._snapshot->_id, ._key_id = key._key_id};
    for (const auto& f : *frames) {
        const auto out = checked_sign(sig, key, ak::proto::vpc_stream_signed_bytes(f));
        if (!out) {
            return std::nullopt;
        }
        stream_signature one{};
        std::ranges::copy(*out, one.begin());
        c._signatures.push_back(one);
    }
    return c;
}

// ---- the leader's cutter ------------------------------------------------------------

struct vpc_stream_cutter_config {
    std::int64_t _window_ms = 100;  ///< clamped to 1 .. 1000
    std::uint32_t _max_records = 4096;
    std::size_t _snapshot_every = 1024;
    std::uint32_t _part_budget = static_cast<std::uint32_t>(k_stream_part_budget);
};

struct vpc_stream_step {
    std::size_t _cuts = 0;
    std::size_t _skips = 0;
    std::size_t _stale = 0;
    std::size_t _signatures = 0;  ///< signer calls that were committed
    std::size_t _sign_failures = 0;
    std::size_t _snapshots = 0;
};

class vpc_stream_cutter {
public:
    /// Proposes a command to the network group and answers its committed
    /// result (an empty answer when the proposal was lost).
    using propose_fn = std::function<std::vector<std::byte>(std::vector<std::byte>)>;

    explicit vpc_stream_cutter(vpc_stream_cutter_config cfg = {}) : _cfg(cfg) {
        _cfg._window_ms = std::clamp<std::int64_t>(_cfg._window_ms, 1, 1000);
    }

    /// A workflow barrier: cut this VPC on the next step whatever the
    /// window (e.g. after the subnet, before the instance that needs it).
    auto barrier(std::uint64_t vpc_id) -> void { _barriers.insert(vpc_id); }

    auto step(const vpc_stream_group& g, const propose_fn& propose, signer& sig,
              const signing_key& key, std::int64_t now_ms) -> vpc_stream_step {
        vpc_stream_step out;
        // 1. Cuts.
        std::vector<std::pair<std::uint64_t, std::uint64_t>> cuts;  // vpc, expected sequence
        for (const auto& [id, s] : g.streams()) {
            if (!g.cut_due(s)) {
                _first_seen.erase(id);
                _barriers.erase(id);
                continue;
            }
            const auto [it, fresh] = _first_seen.try_emplace(id, now_ms);
            const auto* v = g.network().find_vpc(id);
            const auto moved = (v->_config_version - s._cut_config_version) +
                               (v->_map_version - s._cut_map_version);
            if (_barriers.contains(id) || moved >= _cfg._max_records ||
                now_ms - it->second >= _cfg._window_ms) {
                cuts.emplace_back(id, s._sequence);
            }
        }
        for (const auto& [id, seq] : cuts) {
            const auto r = commit(
                propose, cut_stream_command{
                             ._vpc_id = id, ._expect = seq, ._max_records = _cfg._max_records});
            if (!r) {
                continue;
            }
            _first_seen.erase(id);
            _barriers.erase(id);
            out._cuts += r->_cut ? 1 : 0;
            out._skips += r->_skipped ? 1 : 0;
            out._stale += r->_status == stream_status::stale ? 1 : 0;
        }
        // 2. Snapshots wanted, then signatures. Collected first: the
        // proposals change the group under the loop.
        std::vector<std::pair<std::uint64_t, std::uint64_t>> snapshots;
        for (const auto& [id, s] : g.streams()) {
            if (!s._on) {
                continue;
            }
            const bool have = s._snapshot && s._snapshot->_sequence == s._sequence;
            if (!have && (s._need_snapshot || s._deltas.size() >= _cfg._snapshot_every)) {
                snapshots.emplace_back(id, s._sequence);
            }
        }
        for (const auto& [id, seq] : snapshots) {
            const auto r = commit(
                propose, snapshot_stream_command{
                             ._vpc_id = id, ._expect = seq, ._part_budget = _cfg._part_budget});
            out._snapshots += (r && r->_status == stream_status::ok) ? 1 : 0;
        }
        std::vector<std::uint64_t> ids;
        for (const auto& [id, s] : g.streams()) {
            if (s._on) {
                ids.push_back(id);
            }
        }
        for (const auto id : ids) {
            const auto* s = g.find_stream(id);
            if (s == nullptr) {
                continue;
            }
            std::vector<std::uint64_t> unsigned_deltas;
            for (const auto& d : s->_deltas) {
                if (!d._signature) {
                    unsigned_deltas.push_back(d._to);
                }
            }
            for (const auto to : unsigned_deltas) {
                s = g.find_stream(id);
                if (s == nullptr) {
                    break;
                }
                const auto it = std::ranges::find(s->_deltas, to, &stream_delta::_to);
                if (it == s->_deltas.end()) {
                    continue;
                }
                auto c = sign_stream_delta(sig, key, *s, *it);
                if (!c) {
                    ++out._sign_failures;
                    break;  // keep order: a later delta waits for this one
                }
                if (commit(propose, *c)) {
                    ++out._signatures;
                }
            }
            s = g.find_stream(id);
            if (s != nullptr && s->_snapshot && !s->_snapshot->signed_()) {
                auto c = sign_stream_snapshot(sig, key, *s);
                if (!c) {
                    ++out._sign_failures;
                } else if (commit(propose, *c)) {
                    out._signatures += c->_signatures.size();
                }
            }
        }
        return out;
    }

private:
    vpc_stream_cutter_config _cfg;
    std::map<std::uint64_t, std::int64_t> _first_seen{};
    std::set<std::uint64_t> _barriers{};

    static auto commit(const propose_fn& propose, const stream_command& c)
        -> std::optional<stream_result> {
        const auto bytes = propose(encode_command(c));
        if (bytes.empty()) {
            return std::nullopt;
        }
        try {
            return decode_stream_result(bytes);
        } catch (const ec2_codec_error&) {
            return std::nullopt;
        }
    }
};

}  // namespace kythira::ec2
