// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_data_groups.hpp
/// @brief The data layer's Raft groups: their kinds, their IDs, and the one
///        state machine every group runs (`.kiro/specs/ec2-compatible-api/`
///        task 12a-1, design "Partitioning", Requirement 15.6).
///
/// ### Kinds and IDs
///
/// A group's kind is the top byte of its local group ID (the module's own
/// numbering, before `group_space` puts the module number above it), and
/// the rest is the group's index within the kind. The data layer starts
/// with one group of each kind, index 1; the design's partitioning (many
/// server or volume groups by hash) adds indexes of the same kind, so no
/// group ever changes number and a member's Raft directory never moves.
///
/// | Kind | Parts | Holds |
/// |---|---|---|
/// | catalog | catalog, key table, images | allocators, ClientTokens, default VPCs; the
/// controller's signing keys; AMIs | | account | settings, key pairs | per-account defaults and key
/// pairs | | network | network | VPCs, subnets, route tables, ENIs | | server | server group | each
/// antikythera server: registration, link, reports, outbox |
///
/// The volume kind (task 12a-3) joins the table with its parts. Images
/// (task 12) are a part of the catalog kind: they are regional and
/// account-wide, and DescribeImages reads across owners, so the one
/// regional group holds them rather than a kind of their own.
///
/// ### One state machine of parts
///
/// Each kind's state is one or more of the module's state machines
/// (`catalog_state_machine`, `network_state_machine`, ...), its parts. A
/// group's `data_state_machine` holds the parts of its kind; a command is
/// one byte naming the part, then that part's own command, and its result
/// is the part's result unchanged. So the services' stores send the
/// encodings the local stores already apply, and a kind gains a part
/// without a new group. A command for a part the group does not hold, or
/// with no part byte, answers an empty result: no part applies it, on
/// every replica alike.
///
/// The snapshot is a version, the kind, and each part's own snapshot,
/// tagged. Restoring a snapshot that lacks a part the kind now has starts
/// that part empty (a group made before the part existed), which every
/// replica of the same build does alike; a part the kind does not hold is
/// refused.
///
/// Built only under `KYTHIRA_EC2_FLEET`, like everything the data layer
/// hosts, so every replica of a group holds the same parts.

#include <kythira/ec2/ec2_account_settings.hpp>
#include <kythira/ec2/ec2_catalog.hpp>
#include <kythira/ec2/ec2_codec.hpp>
#include <kythira/ec2/ec2_images.hpp>
#include <kythira/ec2/ec2_key_pairs.hpp>
#include <kythira/ec2/ec2_network_group.hpp>
#include <kythira/ec2/ec2_server_group.hpp>
#include <kythira/ec2/ec2_signer.hpp>
#include <kythira/ec2/ec2_volume_group.hpp>
#include <kythira/ec2/ec2_volumes.hpp>
#include <kythira/ec2/ec2_vpc_service.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::ec2 {

/// A group's kind: the top byte of its local group ID.
enum class group_kind : std::uint8_t {
    none = 0,
    catalog = 1,
    account = 2,
    network = 3,
    server = 4,
    volume = 5,
};

/// The state machines a group may hold. Numbers are on the wire and in
/// snapshots: never reuse one.
enum class data_part : std::uint8_t {
    catalog = 1,
    settings = 2,
    key_pairs = 3,
    network = 4,
    server_group = 5,
    key_table = 6,
    /// The volume-record group (ec2_volumes.hpp): volume records and
    /// their lineages' keys.
    volume_records = 7,
    /// The volume master's (and khold's) committed records
    /// (ec2_volume_group.hpp), one space per backend.
    volume_master = 8,
    /// The AMIs (ec2_images.hpp), in the catalog group.
    images = 9,
};

inline constexpr unsigned k_group_kind_shift = 48;
inline constexpr std::uint64_t k_group_index_mask = (std::uint64_t{1} << k_group_kind_shift) - 1;

/// The local group ID of index `index` of `kind`.
[[nodiscard]] constexpr auto data_group_id(group_kind kind, std::uint64_t index = 1)
    -> std::uint64_t {
    return (static_cast<std::uint64_t>(kind) << k_group_kind_shift) | (index & k_group_index_mask);
}

/// The kind of a local group ID; `none` for one the data layer never made.
[[nodiscard]] constexpr auto kind_of_group(std::uint64_t local_group) -> group_kind {
    const auto k = local_group >> k_group_kind_shift;
    return k >= 1 && k <= 5 ? static_cast<group_kind>(k) : group_kind::none;
}

[[nodiscard]] constexpr auto group_kind_name(group_kind k) -> std::string_view {
    switch (k) {
        case group_kind::catalog:
            return "catalog";
        case group_kind::account:
            return "account";
        case group_kind::network:
            return "network";
        case group_kind::server:
            return "server";
        case group_kind::volume:
            return "volume";
        case group_kind::none:
            break;
    }
    return "none";
}

/// The groups the data layer opens, in the order it opens them.
inline constexpr std::array<group_kind, 5> k_data_group_kinds{
    group_kind::catalog, group_kind::account, group_kind::network, group_kind::server,
    group_kind::volume};

/// The parts each kind holds.
[[nodiscard]] constexpr auto holds_part(group_kind k, data_part p) -> bool {
    switch (k) {
        case group_kind::catalog:
            return p == data_part::catalog || p == data_part::key_table || p == data_part::images;
        case group_kind::account:
            return p == data_part::settings || p == data_part::key_pairs;
        case group_kind::network:
            return p == data_part::network;
        case group_kind::server:
            return p == data_part::server_group;
        case group_kind::volume:
            return p == data_part::volume_records || p == data_part::volume_master;
        case group_kind::none:
            break;
    }
    return false;
}

/// A part's command, as a group applies it.
[[nodiscard]] inline auto part_command(data_part p, std::span<const std::byte> command)
    -> std::vector<std::byte> {
    std::vector<std::byte> out;
    out.reserve(command.size() + 1);
    out.push_back(static_cast<std::byte>(p));
    out.insert(out.end(), command.begin(), command.end());
    return out;
}

/// The state machine of every data-layer group: the parts of its kind.
class data_state_machine {
public:
    inline static constexpr std::uint8_t k_snapshot_version = 1;

    /// A group of no kind holds nothing; restoring a snapshot gives it the
    /// snapshot's kind.
    data_state_machine() = default;
    explicit data_state_machine(group_kind kind) : _kind(kind) {}

    // ---- kythira::state_machine -------------------------------------------

    auto apply(const std::vector<std::byte>& command, std::uint64_t index)
        -> std::vector<std::byte> {
        _last_applied = index;
        if (command.empty()) {
            return {};
        }
        const auto part = static_cast<data_part>(command.front());
        if (!holds_part(_kind, part)) {
            return {};
        }
        // The parts take a vector; a copy without the tag byte.
        const std::vector<std::byte> inner(command.begin() + 1, command.end());
        switch (part) {
            case data_part::catalog:
                return _catalog.apply(inner, index);
            case data_part::settings:
                return _settings.apply(inner, index);
            case data_part::key_pairs:
                return _key_pairs.apply(inner, index);
            case data_part::network:
                return _network.apply(inner, index);
            case data_part::server_group:
                return _servers.apply(inner, index);
            case data_part::key_table:
                return _key_table.apply(inner, index);
            case data_part::volume_records:
                return _volume_records.apply(inner, index);
            case data_part::volume_master:
                return _volume_master.apply(inner, index);
            case data_part::images:
                return _images.apply(inner, index);
        }
        return {};
    }

    [[nodiscard]] auto get_state() const -> std::vector<std::byte> {
        codec::writer w;
        w.u8(k_snapshot_version).u8(static_cast<std::uint8_t>(_kind));
        std::vector<std::pair<data_part, std::vector<std::byte>>> parts;
        for (const auto p : all_parts()) {
            if (holds_part(_kind, p)) {
                parts.emplace_back(p, part_state(p));
            }
        }
        w.u32(static_cast<std::uint32_t>(parts.size()));
        for (const auto& [p, bytes] : parts) {
            w.u8(static_cast<std::uint8_t>(p)).bytes(bytes);
        }
        return w.take();
    }

    auto restore_from_snapshot(const std::vector<std::byte>& data, std::uint64_t index) -> void {
        codec::reader r(data);
        if (r.u8() != k_snapshot_version) {
            throw ec2_codec_error("ec2 codec: unknown data group snapshot version");
        }
        const auto kind = static_cast<group_kind>(r.u8());
        if (kind_of_group(data_group_id(kind)) == group_kind::none) {
            throw ec2_codec_error("ec2 codec: unknown data group kind in a snapshot");
        }
        if (_kind != group_kind::none && kind != _kind) {
            throw ec2_codec_error("ec2 codec: a snapshot of another group kind");
        }
        // Into fresh parts, so a snapshot that fails halfway changes nothing.
        data_state_machine next(kind);
        for (auto n = r.count(5); n > 0; --n) {
            const auto p = static_cast<data_part>(r.u8());
            const auto bytes = r.bytes();
            if (!holds_part(kind, p)) {
                throw ec2_codec_error("ec2 codec: a data group snapshot with a foreign part");
            }
            next.restore_part(p, bytes, index);
        }
        r.expect_end("data group snapshot");
        next._last_applied = index;
        *this = std::move(next);
    }

    // ---- queries -------------------------------------------------------------

    [[nodiscard]] auto kind() const -> group_kind { return _kind; }
    [[nodiscard]] auto last_applied_index() const -> std::uint64_t { return _last_applied; }
    [[nodiscard]] auto catalog() const -> const catalog_state_machine& { return _catalog; }
    [[nodiscard]] auto settings() const -> const settings_state_machine& { return _settings; }
    [[nodiscard]] auto key_pairs() const -> const key_pair_state_machine& { return _key_pairs; }
    [[nodiscard]] auto network() const -> const network_state_machine& { return _network; }
    [[nodiscard]] auto servers() const -> const server_group_state_machine& { return _servers; }
    [[nodiscard]] auto key_table() const -> const key_table_state_machine& { return _key_table; }
    [[nodiscard]] auto volume_records() const -> const volume_record_state_machine& {
        return _volume_records;
    }
    [[nodiscard]] auto volume_master() const -> const volume_master_state_machine& {
        return _volume_master;
    }
    [[nodiscard]] auto images() const -> const image_state_machine& { return _images; }

private:
    [[nodiscard]] static constexpr auto all_parts() -> std::array<data_part, 9> {
        return {data_part::catalog,        data_part::settings,      data_part::key_pairs,
                data_part::network,        data_part::server_group,  data_part::key_table,
                data_part::volume_records, data_part::volume_master, data_part::images};
    }

    [[nodiscard]] auto part_state(data_part p) const -> std::vector<std::byte> {
        switch (p) {
            case data_part::catalog:
                return _catalog.get_state();
            case data_part::settings:
                return _settings.get_state();
            case data_part::key_pairs:
                return _key_pairs.get_state();
            case data_part::network:
                return _network.get_state();
            case data_part::server_group:
                return _servers.get_state();
            case data_part::key_table:
                return _key_table.get_state();
            case data_part::volume_records:
                return _volume_records.get_state();
            case data_part::volume_master:
                return _volume_master.get_state();
            case data_part::images:
                return _images.get_state();
        }
        return {};
    }

    auto restore_part(data_part p, const std::vector<std::byte>& bytes, std::uint64_t index)
        -> void {
        switch (p) {
            case data_part::catalog:
                _catalog.restore_from_snapshot(bytes, index);
                return;
            case data_part::settings:
                _settings.restore_from_snapshot(bytes, index);
                return;
            case data_part::key_pairs:
                _key_pairs.restore_from_snapshot(bytes, index);
                return;
            case data_part::network:
                _network.restore_from_snapshot(bytes, index);
                return;
            case data_part::server_group:
                _servers.restore_from_snapshot(bytes, index);
                return;
            case data_part::key_table:
                _key_table.restore_from_snapshot(bytes, index);
                return;
            case data_part::volume_records:
                _volume_records.restore_from_snapshot(bytes, index);
                return;
            case data_part::volume_master:
                _volume_master.restore_from_snapshot(bytes, index);
                return;
            case data_part::images:
                _images.restore_from_snapshot(bytes, index);
                return;
        }
        throw ec2_codec_error("ec2 codec: unknown part in a data group snapshot");
    }

    group_kind _kind{group_kind::none};
    std::uint64_t _last_applied{0};
    catalog_state_machine _catalog;
    settings_state_machine _settings;
    key_pair_state_machine _key_pairs;
    network_state_machine _network;
    server_group_state_machine _servers;
    key_table_state_machine _key_table;
    volume_record_state_machine _volume_records;
    volume_master_state_machine _volume_master;
    image_state_machine _images;
};

// ---- access ---------------------------------------------------------------------

/// One data group as this node reaches it: proposals through the group's
/// leader, reads from this node's replica. The daemon implements it over
/// its multi-raft host (forwarding to the leader where it does not lead);
/// `local_data_group` holds a state machine in process.
class data_group {
public:
    data_group() = default;
    data_group(const data_group&) = delete;
    data_group(data_group&&) = delete;
    auto operator=(const data_group&) -> data_group& = delete;
    auto operator=(data_group&&) -> data_group& = delete;
    virtual ~data_group() = default;

    /// Commits `command` (a part's command, `part_command`) and answers
    /// what it applied to. Nothing when it could not be committed in time;
    /// the command may still commit later, which is why every service's
    /// command is idempotent (a ClientToken, an ID allocated first, a
    /// version).
    virtual auto propose(const std::vector<std::byte>& command)
        -> std::optional<std::vector<std::byte>> = 0;

    /// Runs `f` on this node's replica, which holds at least every command
    /// this node's `propose` answered.
    virtual auto read(const std::function<void(const data_state_machine&)>& f) const -> void = 0;
};

/// A group in process: the state machine behind a mutex, each command
/// applied at the next index. For tests and single-process use.
class local_data_group final : public data_group {
public:
    explicit local_data_group(group_kind kind) : _sm(kind) {}

    auto propose(const std::vector<std::byte>& command)
        -> std::optional<std::vector<std::byte>> override {
        const std::scoped_lock lock(_mutex);
        return _sm.apply(command, ++_index);
    }
    auto read(const std::function<void(const data_state_machine&)>& f) const -> void override {
        const std::scoped_lock lock(_mutex);
        f(_sm);
    }

private:
    mutable std::mutex _mutex;
    data_state_machine _sm;
    std::uint64_t _index = 0;
};

// ---- the services' stores over the groups ----------------------------------------

/// The VPC operations' store over the catalog and network groups.
class replicated_network_store final : public network_store {
public:
    replicated_network_store(data_group& catalog, data_group& network)
        : _catalog(catalog), _network(network) {}

    auto catalog(const catalog_command& c) -> std::optional<catalog_result> override {
        const auto bytes = _catalog.propose(part_command(data_part::catalog, encode_command(c)));
        if (!bytes || bytes->empty()) {
            return std::nullopt;
        }
        return decode_result(*bytes);
    }

    [[nodiscard]] auto default_vpc(std::string_view account) const -> std::uint64_t override {
        std::uint64_t id = 0;
        _catalog.read(
            [&](const data_state_machine& sm) { id = sm.catalog().default_vpc(account); });
        return id;
    }

    [[nodiscard]] auto find_token(std::string_view account, std::string_view operation,
                                  std::string_view token, std::int64_t now_ms) const
        -> std::optional<token_record> override {
        std::optional<token_record> out;
        _catalog.read([&](const data_state_machine& sm) {
            if (const auto* t = sm.catalog().find_token(account, operation, token, now_ms)) {
                out = *t;
            }
        });
        return out;
    }

    auto submit(const network_command& c) -> std::optional<network_result> override {
        const auto bytes = _network.propose(part_command(data_part::network, encode_command(c)));
        if (!bytes || bytes->empty()) {
            return std::nullopt;
        }
        return decode_network_result(*bytes);
    }

    auto read(const std::function<void(const network_state_machine&)>& f) const -> void override {
        _network.read([&](const data_state_machine& sm) { f(sm.network()); });
    }

private:
    data_group& _catalog;
    data_group& _network;
};

/// Key pairs over the account group.
class replicated_key_pair_store final : public key_pair_store {
public:
    explicit replicated_key_pair_store(data_group& account) : _account(account) {}

    auto submit(const key_pair_command& c) -> std::optional<key_pair_result> override {
        const auto bytes = _account.propose(part_command(data_part::key_pairs, encode_command(c)));
        if (!bytes || bytes->empty()) {
            return std::nullopt;
        }
        return decode_key_pair_result(*bytes);
    }

    auto read(const std::function<void(const key_pair_state_machine&)>& f) const -> void override {
        _account.read([&](const data_state_machine& sm) { f(sm.key_pairs()); });
    }

private:
    data_group& _account;
};

/// Account settings over the account group.
class replicated_settings_store final : public settings_store {
public:
    explicit replicated_settings_store(data_group& account) : _account(account) {}

    auto submit(const settings_command& c) -> std::optional<bool> override {
        const auto bytes = _account.propose(part_command(data_part::settings, encode_command(c)));
        if (!bytes || bytes->size() != 1) {
            return std::nullopt;
        }
        return bytes->front() == std::byte{0};
    }

    [[nodiscard]] auto get(std::string_view account, std::string_view name) const
        -> std::optional<std::string> override {
        std::optional<std::string> out;
        _account.read(
            [&](const data_state_machine& sm) { out = sm.settings().get(account, name); });
        return out;
    }

private:
    data_group& _account;
};

/// The volume operations' record store over the volume group: volume
/// records and lineages, the encodings `local_volume_record_store`
/// applies (task 12a-3b).
class replicated_volume_record_store final : public volume_record_store {
public:
    explicit replicated_volume_record_store(data_group& volume) : _volume(volume) {}

    auto submit(const volume_record_command& c) -> std::optional<volume_record_status> override {
        const auto r = submit_bytes(c);
        if (!r) {
            return std::nullopt;
        }
        return static_cast<volume_record_status>(*r);
    }

    auto submit_lineage(const lineage_command& c) -> std::optional<lineage_status> override {
        const auto r =
            std::visit([this](const auto& v) { return submit_bytes(volume_record_command{v}); }, c);
        if (!r) {
            return std::nullopt;
        }
        return static_cast<lineage_status>(*r);
    }

    auto read(const std::function<void(const volume_record_state_machine&)>& f) const
        -> void override {
        _volume.read([&](const data_state_machine& sm) { f(sm.volume_records()); });
    }

private:
    auto submit_bytes(const volume_record_command& c) -> std::optional<std::uint8_t> {
        const auto bytes =
            _volume.propose(part_command(data_part::volume_records, encode_command(c)));
        if (!bytes || bytes->empty()) {
            return std::nullopt;
        }
        return std::to_integer<std::uint8_t>(bytes->front());
    }

    data_group& _volume;
};

/// The image operations' store over the catalog group's images part
/// (task 12), the encodings `local_image_store` applies.
class replicated_image_store final : public image_store {
public:
    explicit replicated_image_store(data_group& catalog) : _catalog(catalog) {}

    auto submit(const image_command& c) -> std::optional<image_status> override {
        const auto bytes = _catalog.propose(part_command(data_part::images, encode_command(c)));
        if (!bytes || bytes->empty()) {
            return std::nullopt;
        }
        return static_cast<image_status>(std::to_integer<std::uint8_t>(bytes->front()));
    }

    auto read(const std::function<void(const image_state_machine&)>& f) const -> void override {
        _catalog.read([&](const data_state_machine& sm) { f(sm.images()); });
    }

private:
    data_group& _catalog;
};

/// What the volume master's (and khold's) hosts commit their batches with:
/// the volume group's `volume_master` part, one record space per backend.
[[nodiscard]] inline auto volume_records_commit(data_group& volume)
    -> std::function<std::optional<std::vector<std::byte>>(std::vector<std::byte>)> {
    return [&volume](std::vector<std::byte> command) {
        return volume.propose(part_command(data_part::volume_master, command));
    };
}

/// One backend's commit into its record space of the volume group, as
/// core's record_commit (khold's hosted controller takes one): the batch
/// proposed to the group's leader, its apply status, or nothing when the
/// proposal failed or its answer does not decode.
[[nodiscard]] inline auto space_records_commit(data_group& volume, volume_backend_space space)
    -> kythira::record_commit {
    return
        [&volume, space](const kythira::record_batch& b) -> std::optional<kythira::record_status> {
            const auto answer = volume.propose(
                part_command(data_part::volume_master, encode_volume_group_batch(space, b)));
            if (!answer) {
                return std::nullopt;
            }
            try {
                return volume_master_state_machine::decode_result(*answer);
            } catch (const ec2_codec_error&) {
                return std::nullopt;
            }
        };
}

/// The committed records of `space` on this node's replica.
[[nodiscard]] inline auto volume_records_read(const data_group& volume, volume_backend_space space)
    -> std::function<std::optional<volume_master_view>()> {
    return [&volume, space]() -> std::optional<volume_master_view> {
        std::optional<volume_master_view> out;
        volume.read([&](const data_state_machine& sm) { out = sm.volume_master().view(space); });
        return out;
    };
}

}  // namespace kythira::ec2
