// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// khold_controller's committed state as records (task 21, Requirement
// 18.1): what the EC2 module's volume group commits for khold, in khold's
// own record space, by the rules of raft/committed_records.hpp. A new
// leader decodes the records back into the registered servers and the
// controller's exported state, and restores the controller from them.
//
// Keys are a prefix letter, '/' and the ID in 16 lower-case hex digits:
//
//   h/<server>     a registered storage server (identity, failure domains,
//                  drives as registered); measured use and IOPS come from
//                  capacity reports and stay in the leader's memory
//   v/<volume>     a VolumeRecord: its layout (VolumeLayout encoding,
//                  unsigned), preferred leaders, retired generations,
//                  next generation, attachments' epochs, retiring replicas
//   e/<lineage>    an erased lineage (empty value)
//   d/<server>     draining (empty)
//   l/<server>     declared lost (empty)
//   c/<server>     cordoned (empty)
//   m/<migration>  a MigrationRecord, with the attachments it started with
//   s/<snapshot>   a SnapshotRecord (task 27f)
//   n/0            the next free cut ID (u64), absent while it is 1
//   f/<volume>     the volume's part floor: its newest completed cut (u64)
//   o/<lineage>    the store may hold objects of the lineage (empty)
//
// Values are little-endian with a leading format byte, decoded strictly
// with ak::wire: every field in range, nothing left over, a key that
// matches its value's ID, and no unknown prefix. A decode failure means
// the group's state is corrupt, and the controller is not rebuilt from it.

#include <kythira/khold/controller/controller.hpp>
#include <kythira/khold/controller/placement.hpp>

#include <raft/committed_records.hpp>

#include "common/wire.hpp"

#include <algorithm>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace kythira::khold::controller {

inline constexpr std::uint8_t record_format = 1;

enum class RecordError : std::uint8_t {
    truncated,    // a value ended early
    trailing,     // bytes after the last field
    bad_format,   // an unknown format byte
    bad_value,    // a field out of range
    bad_layout,   // the layout does not encode or decode
    bad_key,      // an unknown prefix, a malformed ID, or a key that does not match
    host_taken,   // two registered servers on one metal host
    unencodable,  // export produced a layout its own encoder refuses
};

[[nodiscard]] constexpr auto to_string(RecordError e) noexcept -> const char* {
    switch (e) {
        case RecordError::truncated:
            return "truncated";
        case RecordError::trailing:
            return "trailing";
        case RecordError::bad_format:
            return "bad_format";
        case RecordError::bad_value:
            return "bad_value";
        case RecordError::bad_layout:
            return "bad_layout";
        case RecordError::bad_key:
            return "bad_key";
        case RecordError::host_taken:
            return "host_taken";
        case RecordError::unencodable:
            return "unencodable";
    }
    return "unknown";
}

// What the records hold: the servers the host registered and the
// controller's exported state.
struct HostedState {
    std::vector<StorageServer> servers;  // ascending server_id
    ControllerState controller;
    friend auto operator==(const HostedState&, const HostedState&) -> bool = default;
};

namespace records_detail {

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

[[nodiscard]] inline auto id_of(std::string_view k) -> std::optional<std::uint64_t> {
    if (k.size() != 2 + hex_digits || k[1] != '/') {
        return std::nullopt;
    }
    std::uint64_t id = 0;
    const auto* first = k.data() + 2;
    const auto* last = k.data() + k.size();
    const auto [end, ec] = std::from_chars(first, last, id, 16);
    if (ec != std::errc{} || end != last || key(k[0], id) != k) {
        return std::nullopt;
    }
    return id;
}

// Reads fields in order, remembering the first failure.
class Fields {
public:
    explicit Fields(std::span<const std::byte> bytes) : _r{bytes} {}

    auto u8() -> std::uint8_t { return take(_r.u8()); }
    auto u16() -> std::uint16_t { return take(_r.le16()); }
    auto u32() -> std::uint32_t { return take(_r.le32()); }
    auto u64() -> std::uint64_t { return take(_r.le64()); }
    auto span(std::size_t n) -> std::span<const std::byte> {
        auto b = _r.bytes(n);
        if (!b) {
            _error = _error.value_or(RecordError::truncated);
            return {};
        }
        return *b;
    }
    // A count of items at least `min_bytes` each, bounded by what is left.
    auto count16(std::size_t min_bytes) -> std::uint16_t {
        const auto n = u16();
        if (static_cast<std::size_t>(n) * min_bytes > _r.remaining()) {
            _error = _error.value_or(RecordError::truncated);
            return 0;
        }
        return n;
    }
    auto boolean() -> bool {
        const auto v = u8();
        if (v > 1) {
            fail(RecordError::bad_value);
        }
        return v == 1;
    }
    auto fail(RecordError e) -> void { _error = _error.value_or(e); }
    [[nodiscard]] auto ok() const -> bool { return !_error; }
    // The first failure, or trailing bytes.
    [[nodiscard]] auto finish() const -> std::expected<void, RecordError> {
        if (_error) {
            return std::unexpected(*_error);
        }
        if (_r.remaining() != 0) {
            return std::unexpected(RecordError::trailing);
        }
        return {};
    }

private:
    template<typename T, typename E> auto take(std::expected<T, E> v) -> T {
        if (!v) {
            _error = _error.value_or(RecordError::truncated);
            return T{};
        }
        return *v;
    }

    ak::wire::Reader _r;
    std::optional<RecordError> _error;
};

inline auto put_endpoint(ak::wire::Writer& w, const proto::StorageEndpoint& e) -> void {
    w.bytes(std::span<const std::byte>{e.data(), e.size()});
}
inline auto get_endpoint(Fields& f) -> proto::StorageEndpoint {
    proto::StorageEndpoint e{};
    const auto b = f.span(e.size());
    if (b.size() == e.size()) {
        std::ranges::copy(b, e.begin());
    }
    return e;
}

inline auto put_member(ak::wire::Writer& w, const MemberPlacement& m) -> void {
    w.le64(m.server_id);
    w.u8(static_cast<std::uint8_t>(m.kind));
    w.u8(m.drive);
}
inline auto get_member(Fields& f) -> MemberPlacement {
    MemberPlacement m;
    m.server_id = f.u64();
    const auto kind = static_cast<proto::MemberKind>(f.u8());
    if (!proto::detail::known(kind)) {
        f.fail(RecordError::bad_value);
    }
    m.kind = kind;
    m.drive = f.u8();
    return m;
}

inline auto put_end(ak::wire::Writer& w, const MirrorEnd& e) -> void {
    w.u8(static_cast<std::uint8_t>(e.backend));
    w.le64(e.volume_id);
}
inline auto get_end(Fields& f) -> MirrorEnd {
    MirrorEnd e;
    const auto b = static_cast<proto::MirrorBackend>(f.u8());
    if (!proto::detail::known(b)) {
        f.fail(RecordError::bad_value);
    }
    e.backend = b;
    e.volume_id = f.u64();
    return e;
}

}  // namespace records_detail

// ---- one record each -----------------------------------------------------

[[nodiscard]] inline auto encode_server(const StorageServer& s) -> std::vector<std::byte> {
    std::vector<std::byte> out;
    ak::wire::Writer w{out};
    w.u8(record_format);
    w.le64(s.server_id);
    records_detail::put_endpoint(w, s.endpoint);
    w.le16(s.port);
    w.le64(s.host_id);
    w.le32(s.rack);
    w.le32(s.spine);
    w.le32(s.power);
    w.u8(static_cast<std::uint8_t>(s.placement));
    w.u8(static_cast<std::uint8_t>(s.sharing));
    w.le32(s.link_mbps);
    w.le16(static_cast<std::uint16_t>(s.drives.size()));
    for (const auto& d : s.drives) {
        w.u8(d.index);
        w.le64(d.capacity_bytes);
        w.le64(d.used_bytes);
        w.le32(d.read_iops);
        w.le32(d.write_iops);
        w.u8(d.failed ? 1 : 0);
    }
    w.u8(s.accepts ? 1 : 0);
    return out;
}

[[nodiscard]] inline auto decode_server(std::span<const std::byte> bytes)
    -> std::expected<StorageServer, RecordError> {
    records_detail::Fields f{bytes};
    if (f.u8() != record_format && f.ok()) {
        return std::unexpected(RecordError::bad_format);
    }
    StorageServer s;
    s.server_id = f.u64();
    s.endpoint = records_detail::get_endpoint(f);
    s.port = f.u16();
    s.host_id = f.u64();
    s.rack = f.u32();
    s.spine = f.u32();
    s.power = f.u32();
    const auto placement = f.u8();
    const auto sharing = f.u8();
    if (placement > static_cast<std::uint8_t>(NodePlacement::service_vm) ||
        sharing > static_cast<std::uint8_t>(HostSharing::mixed)) {
        f.fail(RecordError::bad_value);
    }
    s.placement = static_cast<NodePlacement>(placement);
    s.sharing = static_cast<HostSharing>(sharing);
    s.link_mbps = f.u32();
    constexpr std::size_t drive_bytes = 1 + 8 + 8 + 4 + 4 + 1;
    for (auto n = f.count16(drive_bytes); n > 0 && f.ok(); --n) {
        StorageDrive d;
        d.index = f.u8();
        d.capacity_bytes = f.u64();
        d.used_bytes = f.u64();
        d.read_iops = f.u32();
        d.write_iops = f.u32();
        d.failed = f.boolean();
        if (!s.drives.empty() && s.drives.back().index >= d.index) {
            f.fail(RecordError::bad_value);  // ascending, as the inventory keeps them
        }
        s.drives.push_back(d);
    }
    s.accepts = f.boolean();
    if (auto done = f.finish(); !done) {
        return std::unexpected(done.error());
    }
    return s;
}

[[nodiscard]] inline auto encode_volume(const VolumeRecord& v)
    -> std::expected<std::vector<std::byte>, RecordError> {
    auto layout = proto::encode_volume_layout(v.layout);
    if (!layout) {
        return std::unexpected(RecordError::unencodable);
    }
    std::vector<std::byte> out;
    ak::wire::Writer w{out};
    w.u8(record_format);
    w.le32(static_cast<std::uint32_t>(layout->size()));
    w.bytes(*layout);
    w.le16(static_cast<std::uint16_t>(v.leaders.size()));
    for (const auto l : v.leaders) {
        w.le64(l);
    }
    w.le16(static_cast<std::uint16_t>(v.retired.size()));
    for (const auto& [generation, epoch] : v.retired) {
        w.le32(generation);
        w.le64(epoch);
    }
    w.le32(v.next_generation);
    w.le16(static_cast<std::uint16_t>(v.attached_at.size()));
    for (const auto& [attachment, epoch] : v.attached_at) {
        w.le64(attachment);
        w.le64(epoch);
    }
    w.le16(static_cast<std::uint16_t>(v.retiring.size()));
    for (const auto& r : v.retiring) {
        w.le16(r.group);
        records_detail::put_member(w, r.member);
        w.le64(r.replacement);
        w.le64(r.source);
        w.le64(r.epoch);
    }
    return out;
}

[[nodiscard]] inline auto decode_volume(std::span<const std::byte> bytes)
    -> std::expected<VolumeRecord, RecordError> {
    records_detail::Fields f{bytes};
    if (f.u8() != record_format && f.ok()) {
        return std::unexpected(RecordError::bad_format);
    }
    VolumeRecord v;
    const auto layout_size = f.u32();
    const auto layout_bytes = f.span(layout_size);
    if (!f.ok()) {
        return std::unexpected(RecordError::truncated);
    }
    auto layout = proto::decode_volume_layout(layout_bytes);
    if (!layout) {
        return std::unexpected(RecordError::bad_layout);
    }
    v.layout = std::move(*layout);
    for (auto n = f.count16(8); n > 0 && f.ok(); --n) {
        v.leaders.push_back(f.u64());
    }
    if (v.leaders.size() != v.layout.groups.size()) {
        f.fail(RecordError::bad_value);  // one preferred leader per group
    }
    for (auto n = f.count16(12); n > 0 && f.ok(); --n) {
        const auto generation = f.u32();
        const auto epoch = f.u64();
        if (!v.retired.emplace(generation, epoch).second) {
            f.fail(RecordError::bad_value);
        }
    }
    v.next_generation = f.u32();
    for (auto n = f.count16(16); n > 0 && f.ok(); --n) {
        const auto attachment = f.u64();
        const auto epoch = f.u64();
        if (!v.attached_at.emplace(attachment, epoch).second) {
            f.fail(RecordError::bad_value);
        }
    }
    constexpr std::size_t retiring_bytes = 2 + 10 + 8 + 8 + 8;
    for (auto n = f.count16(retiring_bytes); n > 0 && f.ok(); --n) {
        Retiring r;
        r.group = f.u16();
        r.member = records_detail::get_member(f);
        r.replacement = f.u64();
        r.source = f.u64();
        r.epoch = f.u64();
        if (r.group >= v.layout.groups.size()) {
            f.fail(RecordError::bad_value);
        }
        v.retiring.push_back(r);
    }
    if (auto done = f.finish(); !done) {
        return std::unexpected(done.error());
    }
    return v;
}

[[nodiscard]] inline auto encode_migration(const MigrationRecord& m) -> std::vector<std::byte> {
    std::vector<std::byte> out;
    ak::wire::Writer w{out};
    w.u8(record_format);
    w.le64(m.id);
    records_detail::put_end(w, m.source);
    records_detail::put_end(w, m.target);
    w.u8(static_cast<std::uint8_t>(m.state));
    w.u8(m.attached ? 1 : 0);
    w.le64(m.capacity_blocks);
    w.le64(m.copied_blocks);
    w.le16(static_cast<std::uint16_t>(m.attachments.size()));
    for (const auto& a : m.attachments) {
        w.le64(a.attachment_id);
        w.le64(a.server_id);
        w.le32(a.generation);
        w.u8(static_cast<std::uint8_t>(a.mode));
    }
    return out;
}

[[nodiscard]] inline auto decode_migration(std::span<const std::byte> bytes)
    -> std::expected<MigrationRecord, RecordError> {
    records_detail::Fields f{bytes};
    if (f.u8() != record_format && f.ok()) {
        return std::unexpected(RecordError::bad_format);
    }
    MigrationRecord m;
    m.id = f.u64();
    m.source = records_detail::get_end(f);
    m.target = records_detail::get_end(f);
    const auto state = f.u8();
    if (state < static_cast<std::uint8_t>(MigrationState::prepare) ||
        state > static_cast<std::uint8_t>(MigrationState::stop)) {
        f.fail(RecordError::bad_value);
    }
    m.state = static_cast<MigrationState>(state);
    m.attached = f.boolean();
    m.capacity_blocks = f.u64();
    m.copied_blocks = f.u64();
    if (f.ok() && m.copied_blocks > m.capacity_blocks) {
        f.fail(RecordError::bad_value);
    }
    // The attachments: at most a volume's, IDs ascending, each a valid one.
    constexpr std::size_t attachment_bytes = 8 + 8 + 4 + 1;
    const auto n = f.count16(attachment_bytes);
    if (n > proto::max_volume_attachments) {
        f.fail(RecordError::bad_value);
    }
    for (std::uint16_t i = 0; i < n && f.ok(); ++i) {
        proto::VolumeAttachment a;
        a.attachment_id = f.u64();
        a.server_id = f.u64();
        a.generation = f.u32();
        const auto mode = f.u8();
        if (mode != static_cast<std::uint8_t>(proto::AttachMode::rw) &&
            mode != static_cast<std::uint8_t>(proto::AttachMode::ro)) {
            f.fail(RecordError::bad_value);
        }
        a.mode = static_cast<proto::AttachMode>(mode);
        if (a.attachment_id == 0 || a.server_id == 0 || a.generation == 0 ||
            (!m.attachments.empty() && m.attachments.back().attachment_id >= a.attachment_id)) {
            f.fail(RecordError::bad_value);
        }
        m.attachments.push_back(a);
    }
    if (f.ok() && m.attached != !m.attachments.empty()) {
        f.fail(RecordError::bad_value);
    }
    if (auto done = f.finish(); !done) {
        return std::unexpected(done.error());
    }
    return m;
}

[[nodiscard]] inline auto encode_snapshot(const SnapshotRecord& r)
    -> std::expected<std::vector<std::byte>, RecordError> {
    std::vector<std::byte> out;
    ak::wire::Writer w{out};
    w.u8(record_format);
    w.le64(r.id);
    w.le64(r.volume_id);
    w.le64(r.lineage_id);
    w.le64(r.set_id);
    w.u8(static_cast<std::uint8_t>(r.state));
    w.le64(r.cut_id);
    w.le32(r.attempts);
    w.le64(r.geometry.capacity_blocks);
    w.le32(r.geometry.block_size);
    w.le32(r.geometry.stripe_unit);
    w.le16(r.geometry.width);
    w.u8(r.geometry.chunk_shift);
    w.bytes(std::span<const std::byte>{r.parent.data(), r.parent.size()});
    w.bytes(std::span<const std::byte>{r.name.data(), r.name.size()});
    w.u8(r.clone ? 1 : 0);
    if (r.clone) {
        auto layout = proto::encode_volume_layout(r.clone->layout);
        if (!layout) {
            return std::unexpected(RecordError::unencodable);
        }
        w.le32(static_cast<std::uint32_t>(layout->size()));
        w.bytes(*layout);
        w.le16(static_cast<std::uint16_t>(r.clone->leaders.size()));
        for (const auto l : r.clone->leaders) {
            w.le64(l);
        }
        w.le32(r.clone->hydrate_mib_per_s);
        w.u8(r.clone->fast ? 1 : 0);
    }
    return out;
}

// Refused unless the fields fit the state: a cut from cutting on, a
// geometry exactly from uploading on (a snapshot that failed at its cut
// has none), a name exactly when completed (and kept when deleting).
[[nodiscard]] inline auto decode_snapshot(std::span<const std::byte> bytes)
    -> std::expected<SnapshotRecord, RecordError> {
    records_detail::Fields f{bytes};
    if (f.u8() != record_format && f.ok()) {
        return std::unexpected(RecordError::bad_format);
    }
    SnapshotRecord r;
    r.id = f.u64();
    r.volume_id = f.u64();
    r.lineage_id = f.u64();
    r.set_id = f.u64();
    const auto state = f.u8();
    r.cut_id = f.u64();
    r.attempts = f.u32();
    r.geometry.capacity_blocks = f.u64();
    r.geometry.block_size = f.u32();
    r.geometry.stripe_unit = f.u32();
    r.geometry.width = f.u16();
    r.geometry.chunk_shift = f.u8();
    const auto parent = f.span(r.parent.size());
    const auto name = f.span(r.name.size());
    if (f.boolean()) {
        const auto layout_size = f.u32();
        const auto layout_bytes = f.span(layout_size);
        if (!f.ok()) {
            return std::unexpected(RecordError::truncated);
        }
        auto layout = proto::decode_volume_layout(layout_bytes);
        if (!layout) {
            return std::unexpected(RecordError::bad_layout);
        }
        CloneTarget c;
        c.layout = std::move(*layout);
        for (auto n = f.count16(8); n > 0 && f.ok(); --n) {
            c.leaders.push_back(f.u64());
        }
        c.hydrate_mib_per_s = f.u32();
        c.fast = f.boolean();
        r.clone = std::move(c);
    }
    if (auto done = f.finish(); !done) {
        return std::unexpected(done.error());
    }
    std::ranges::copy(parent, r.parent.begin());
    std::ranges::copy(name, r.name.begin());
    if (state < static_cast<std::uint8_t>(SnapshotState::queued) ||
        state > static_cast<std::uint8_t>(SnapshotState::cloning)) {
        return std::unexpected(RecordError::bad_value);
    }
    r.state = static_cast<SnapshotState>(state);
    using S = SnapshotState;
    // A clone's cut (task 28d): its ID is the clone's with the clone bit,
    // its first layout unsourced (the source goes in when the cut
    // commits), one leader per group, a non-zero rate, and only the
    // states of a cut that is never uploaded. Snapshots are never cloning.
    if (r.clone) {
        const auto& c = *r.clone;
        const auto st = r.state;
        if (r.id != clone_record_id(c.layout.volume_id) || r.set_id != r.id ||
            (r.id & ~clone_record_bit) == 0 || c.layout.source.has_value() ||
            c.leaders.size() != c.layout.groups.size() || c.hydrate_mib_per_s == 0 ||
            r.attempts != 0 || r.geometry != SnapshotGeometry{} ||
            r.parent != proto::ManifestName{} || r.name != proto::ManifestName{} ||
            (r.cut_id == 0) != (st == S::queued) ||
            (st != S::queued && st != S::cutting && st != S::cloning && st != S::failing &&
             st != S::failed)) {
            return std::unexpected(RecordError::bad_value);
        }
        return r;
    }
    if (r.state == S::cloning || (r.id & clone_record_bit) != 0) {
        return std::unexpected(RecordError::bad_value);
    }
    const bool queued = r.state == S::queued;
    const bool before_upload = queued || r.state == S::cutting;
    const bool has_geometry = r.geometry != SnapshotGeometry{};
    const bool named = r.name != proto::ManifestName{};
    const bool geometry_ok =
        !has_geometry ||
        SnapshotGeometry::make(r.geometry.capacity_blocks, r.geometry.block_size,
                               r.geometry.stripe_unit, r.geometry.width, r.geometry.chunk_shift)
            .has_value();
    if (r.id == 0 || r.volume_id == 0 || r.lineage_id == 0 || r.set_id == 0 ||
        (r.cut_id == 0) != queued || r.attempts > 31 || !geometry_ok ||
        (before_upload && has_geometry) ||
        ((r.state == S::uploading || r.state == S::completed) && !has_geometry) ||
        (before_upload && r.parent != proto::ManifestName{}) ||
        (r.state == S::completed && !named) ||
        (r.state != S::completed && r.state != S::deleting && named)) {
        return std::unexpected(RecordError::bad_value);
    }
    return r;
}

[[nodiscard]] inline auto encode_u64(std::uint64_t v) -> std::vector<std::byte> {
    std::vector<std::byte> out;
    ak::wire::Writer w{out};
    w.u8(record_format);
    w.le64(v);
    return out;
}

[[nodiscard]] inline auto decode_u64(std::span<const std::byte> bytes)
    -> std::expected<std::uint64_t, RecordError> {
    records_detail::Fields f{bytes};
    if (f.u8() != record_format && f.ok()) {
        return std::unexpected(RecordError::bad_format);
    }
    const auto v = f.u64();
    if (auto done = f.finish(); !done) {
        return std::unexpected(done.error());
    }
    return v;
}

// ---- the whole state -----------------------------------------------------

// The records of `s`. Refused only when a layout does not encode, which
// the controller never produces.
[[nodiscard]] inline auto hosted_records(const HostedState& s)
    -> std::expected<kythira::record_map, RecordError> {
    using records_detail::key;
    kythira::record_map out;
    for (const auto& server : s.servers) {
        out.emplace(key('h', server.server_id), encode_server(server));
    }
    for (const auto& v : s.controller.volumes) {
        auto value = encode_volume(v);
        if (!value) {
            return std::unexpected(value.error());
        }
        out.emplace(key('v', v.layout.volume_id), std::move(*value));
    }
    for (const auto e : s.controller.erased) {
        out.emplace(key('e', e), std::vector<std::byte>{});
    }
    for (const auto d : s.controller.draining) {
        out.emplace(key('d', d), std::vector<std::byte>{});
    }
    for (const auto l : s.controller.lost) {
        out.emplace(key('l', l), std::vector<std::byte>{});
    }
    for (const auto c : s.controller.cordoned) {
        out.emplace(key('c', c), std::vector<std::byte>{});
    }
    for (const auto& m : s.controller.migrations) {
        out.emplace(key('m', m.id), encode_migration(m));
    }
    for (const auto& r : s.controller.snapshots) {
        auto value = encode_snapshot(r);
        if (!value) {
            return std::unexpected(value.error());
        }
        out.emplace(key('s', r.id), std::move(*value));
    }
    if (s.controller.next_cut_id > 1) {
        out.emplace(key('n', 0), encode_u64(s.controller.next_cut_id));
    }
    for (const auto& [volume, cut] : s.controller.part_floors) {
        out.emplace(key('f', volume), encode_u64(cut));
    }
    for (const auto lineage : s.controller.stored) {
        out.emplace(key('o', lineage), std::vector<std::byte>{});
    }
    return out;
}

// The state the records describe. Record maps iterate in key order, which
// is ID order within each prefix, so every list comes out ascending.
[[nodiscard]] inline auto hosted_state_of(const kythira::record_map& records)
    -> std::expected<HostedState, RecordError> {
    HostedState s;
    for (const auto& [k, value] : records) {
        const auto id = records_detail::id_of(k);
        if (!id) {
            return std::unexpected(RecordError::bad_key);
        }
        const auto flag =
            [&](std::vector<std::uint64_t>& into) -> std::expected<void, RecordError> {
            if (!value.empty()) {
                return std::unexpected(RecordError::trailing);
            }
            into.push_back(*id);
            return {};
        };
        std::expected<void, RecordError> ok{};
        switch (k[0]) {
            case 'h': {
                auto r = decode_server(value);
                if (!r) {
                    return std::unexpected(r.error());
                }
                if (r->server_id != *id) {
                    return std::unexpected(RecordError::bad_key);
                }
                if (r->host_id != 0 && std::ranges::any_of(s.servers, [&](const auto& o) {
                        return o.host_id == r->host_id;
                    })) {
                    return std::unexpected(RecordError::host_taken);
                }
                s.servers.push_back(std::move(*r));
                break;
            }
            case 'v': {
                auto r = decode_volume(value);
                if (!r) {
                    return std::unexpected(r.error());
                }
                if (r->layout.volume_id != *id) {
                    return std::unexpected(RecordError::bad_key);
                }
                s.controller.volumes.push_back(std::move(*r));
                break;
            }
            case 'e':
                ok = flag(s.controller.erased);
                break;
            case 'd':
                ok = flag(s.controller.draining);
                break;
            case 'l':
                ok = flag(s.controller.lost);
                break;
            case 'c':
                ok = flag(s.controller.cordoned);
                break;
            case 'm': {
                auto r = decode_migration(value);
                if (!r) {
                    return std::unexpected(r.error());
                }
                if (r->id != *id) {
                    return std::unexpected(RecordError::bad_key);
                }
                s.controller.migrations.push_back(*r);
                break;
            }
            case 's': {
                auto r = decode_snapshot(value);
                if (!r) {
                    return std::unexpected(r.error());
                }
                if (r->id != *id) {
                    return std::unexpected(RecordError::bad_key);
                }
                s.controller.snapshots.push_back(*r);
                break;
            }
            case 'n': {
                auto r = decode_u64(value);
                if (!r) {
                    return std::unexpected(r.error());
                }
                if (*id != 0) {
                    return std::unexpected(RecordError::bad_key);
                }
                if (*r <= 1) {
                    return std::unexpected(RecordError::bad_value);  // 1 is written as absence
                }
                s.controller.next_cut_id = *r;
                break;
            }
            case 'f': {
                auto r = decode_u64(value);
                if (!r) {
                    return std::unexpected(r.error());
                }
                if (*r == 0) {
                    return std::unexpected(RecordError::bad_value);
                }
                s.controller.part_floors.emplace_back(*id, *r);
                break;
            }
            case 'o':
                ok = flag(s.controller.stored);
                break;
            default:
                return std::unexpected(RecordError::bad_key);
        }
        if (!ok) {
            return std::unexpected(ok.error());
        }
    }
    // Cut IDs are taken below next_cut_id; floors belong to volumes.
    const auto& c = s.controller;
    if (std::ranges::any_of(c.snapshots,
                            [&](const SnapshotRecord& r) { return r.cut_id >= c.next_cut_id; }) ||
        std::ranges::any_of(c.part_floors, [&](const auto& f) {
            return f.second >= c.next_cut_id ||
                   std::ranges::none_of(c.volumes, [&](const VolumeRecord& v) {
                       return v.layout.volume_id == f.first;
                   });
        })) {
        return std::unexpected(RecordError::bad_value);
    }
    return s;
}

}  // namespace kythira::khold::controller
