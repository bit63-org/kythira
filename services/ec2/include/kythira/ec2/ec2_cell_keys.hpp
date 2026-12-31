// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_cell_keys.hpp
/// @brief Delegated cell keys: the regional registry of cell key
///        certificates and the root's revocation list, the root-signing
///        step, and the rotation planner (`.kiro/specs/fleet-cells/` task
///        4, Requirements 5.1, 5.3-5.5; design "Keys and certificates").
///
/// ### What the registry holds
///
/// The registry is regional (a part of the catalog group, beside the
/// signing key table). It records every certificate a root key has
/// issued: the cell, the certified key's ID and public half, where the
/// private half lives (a KMS key or an HSM object, by reference: the
/// private half never enters this module, as with the key table), the
/// validity window, the serial, and the root's signature once it is
/// stored. It also holds the one `CellKeyRevocations` list, and which key
/// each cell signs with, per purpose:
///
/// - the **root** signer, the key table's signing key, as today: the
///   default for every cell, so a one-cell deployment never looks at the
///   registry (Requirement 5.5);
/// - a **certified** key, by certificate serial;
/// - **halted**, after the signing certificate was revoked: nothing signs
///   for that cell until an operator switches it to another key.
///
/// The frames themselves are antikythera's (`src/proto/cell_key.hpp`):
/// `certificate_frame` and `revocations_frame` are exactly what the
/// controller sends helm as link records 40 and 41.
///
/// ### Signing before publishing
///
/// `certify` allocates the serial and records the fields; the root
/// signature arrives in a second command, `store_cell_key_signature`,
/// which `sign_cell_key_work` builds on the leader by having the root key
/// sign the frame's bytes `[0x00, 0x4C)`. The state machine checks every
/// stored signature against the root public key the certify command
/// named (Ed25519 verification is deterministic, so every replica agrees),
/// and a certificate is delivered only once signed. A leader change between
/// the two commits leaves a certificate unsigned; the next leader signs it
/// again, and Ed25519 is deterministic, so the bytes match. The revocation
/// list works the same way: each change bumps `list_version` and clears the
/// signature, and `store_revocations_signature` names the version it
/// signed, so a signature of an older list is refused.
///
/// The leader checks `certify` against the key table before proposing it
/// (`check_certify`): the root must be a key in the table with the same
/// public half, and the certified key ID must not be one (a certified key
/// ID never equals a root key ID, design "Acceptance"). Within the
/// registry, a key ID that was ever certified is never certified again,
/// and never used as a root.
///
/// ### Rotation and moving to delegated keys and back (Requirements 5.4, 5.5)
///
/// `plan_cell_key_rotation` returns the next step towards "cell C signs
/// purpose P with key K" (K = 0 for the root signer):
///
/// 1. `certify` K (the operator created it in KMS; the planner cannot
///    invent a public key), 2. `sign` its certificate, 3. `push` it to every
///    server (the fleet layer reports when every helm link has
///    acknowledged record 40), 4. `switch_signer`, 5. `wait` until every
///    server that is not lost has accepted a command under K
///    (`last_command_seq` under the new key, the server group's
///    `_accepted_keys`), 6. `retire` every other certificate of that cell
///    and purpose, 7. `done`.
///
/// Moving a one-cell deployment to delegated keys is a rotation of cell 0
/// from the root signer to a certified key; moving back is a rotation to
/// K = 0, which skips steps 1-3 because every server already trusts its
/// roots. Servers keep running throughout: each step only adds trust
/// before it is needed or removes it after it is no longer used.
///
/// Retiring is not revoking: a retired certificate stops being delivered
/// and can no longer become a signer, but stays valid on servers that hold
/// it until its window ends. Revocation is for a key that must stop
/// working now; revoking the signing key halts the cell's signing.
///
/// Uses antikythera's codecs (`std::expected`), so it is built only under
/// `KYTHIRA_EC2_FLEET`.

#include <kythira/ec2/ec2_cells.hpp>
#include <kythira/ec2/ec2_codec.hpp>
#include <kythira/ec2/ec2_ed25519.hpp>

#include "proto/cell_key.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <utility>
#include <variant>
#include <vector>

namespace kythira::ec2 {

using cell_key_purpose = ak::proto::CellKeyPurpose;

/// Where a certified key's private half lives; the values match
/// `key_backend` in ec2_signer.hpp, so the cell signer can build a
/// `signing_key` from a record.
enum class cell_key_store : std::uint8_t {
    kms = 1,
    hsm = 2,
    local = 3,  ///< tests and the simulated backend only
};

enum class cell_key_state : std::uint8_t {
    pending = 1,    ///< recorded; the root signature is not stored yet
    certified = 2,  ///< signed and delivered
    retired = 3,    ///< no longer delivered or usable as a signer
    revoked = 4,    ///< on the revocation list
};

struct cell_key_record {
    std::uint16_t _root_key_id = 0;
    ed25519_public _root_public{};
    cell_id _cell = k_default_cell;
    std::uint16_t _cell_key_id = 0;
    cell_key_purpose _purpose = cell_key_purpose::cell;
    ed25519_public _public{};
    cell_key_store _store = cell_key_store::kms;
    std::string _ref{};  ///< KMS key ARN or id, or HSM object label
    std::uint64_t _not_before = 0;
    std::uint64_t _not_after = 0;
    std::uint64_t _serial = 0;
    std::optional<ed25519_signature> _signature{};
    cell_key_state _state = cell_key_state::pending;
    friend auto operator==(const cell_key_record&, const cell_key_record&) -> bool = default;
};

enum class cell_signer_kind : std::uint8_t {
    root = 0,       ///< the key table's signing key (the default)
    certified = 1,  ///< the certified key with serial `_serial`
    halted = 2,     ///< its certified key was revoked; nothing signs
};

struct cell_signer {
    cell_signer_kind _kind = cell_signer_kind::root;
    std::uint64_t _serial = 0;
    friend auto operator==(const cell_signer&, const cell_signer&) -> bool = default;
};

// ---- commands -----------------------------------------------------------------

struct certify_cell_key_command {
    std::uint16_t _root_key_id = 0;
    ed25519_public _root_public{};
    cell_id _cell = k_default_cell;
    std::uint16_t _cell_key_id = 0;
    cell_key_purpose _purpose = cell_key_purpose::cell;
    ed25519_public _public{};
    cell_key_store _store = cell_key_store::kms;
    std::string _ref{};
    std::uint64_t _not_before = 0;
    std::uint64_t _not_after = 0;
};
struct store_cell_key_signature_command {
    std::uint64_t _serial = 0;
    ed25519_signature _signature{};
};
/// `_serial` 0 switches back to the root signer. `_now` (Unix seconds,
/// from the leader) checks the certificate's window.
struct switch_cell_signer_command {
    cell_id _cell = k_default_cell;
    cell_key_purpose _purpose = cell_key_purpose::cell;
    std::uint64_t _serial = 0;
    std::uint64_t _now = 0;
};
struct retire_cell_key_command {
    std::uint64_t _serial = 0;
};
/// The list is signed under `_root_key_id` from this change on.
struct revoke_cell_key_command {
    std::uint64_t _serial = 0;
    std::uint16_t _root_key_id = 0;
    ed25519_public _root_public{};
};
struct store_revocations_signature_command {
    std::uint64_t _list_version = 0;
    ed25519_signature _signature{};
};
/// Drops revocation entries and retired or revoked certificates whose
/// window ended at or before `_now`.
struct prune_cell_keys_command {
    std::uint64_t _now = 0;
};

using cell_key_command =
    std::variant<certify_cell_key_command, store_cell_key_signature_command,
                 switch_cell_signer_command, retire_cell_key_command, revoke_cell_key_command,
                 store_revocations_signature_command, prune_cell_keys_command>;

enum class cell_key_status : std::uint8_t {
    ok,
    invalid,         ///< does not decode, or a field antikythera's encoder refuses
    exists,          ///< the key ID was certified before, or is a root
    unknown,         ///< no certificate with that serial
    wrong_state,     ///< not pending / not certified / already retired or revoked
    in_use,          ///< the cell's signing certificate cannot be retired
    outside_window,  ///< the certificate is not valid at `_now`
    full,            ///< the revocation list holds max_cell_key_revocations entries
    bad_signature,   ///< the signature does not verify under the root key
    stale,           ///< a signature of a list version that is not current
};
inline constexpr std::uint8_t k_max_cell_key_status =
    static_cast<std::uint8_t>(cell_key_status::stale);

struct cell_key_result {
    cell_key_status _status = cell_key_status::invalid;
    std::uint64_t _serial = 0;  ///< certify: the certificate's serial
    friend auto operator==(const cell_key_result&, const cell_key_result&) -> bool = default;
};

inline constexpr std::uint8_t k_cell_key_command_version = 1;
inline constexpr std::uint8_t k_cell_key_snapshot_version = 1;

namespace detail {

[[nodiscard]] inline auto read_public(codec::reader& r) -> ed25519_public {
    ed25519_public out{};
    std::ranges::copy(r.take(out.size()), out.begin());
    return out;
}

[[nodiscard]] inline auto read_signature(codec::reader& r) -> ed25519_signature {
    ed25519_signature out{};
    std::ranges::copy(r.take(out.size()), out.begin());
    return out;
}

[[nodiscard]] inline auto read_purpose(codec::reader& r) -> cell_key_purpose {
    const auto p = r.enumeration<cell_key_purpose>(
        static_cast<std::uint8_t>(cell_key_purpose::regional_network));
    if (static_cast<std::uint8_t>(p) == 0) {
        throw ec2_codec_error("ec2 codec: bad cell key purpose");
    }
    return p;
}

[[nodiscard]] inline auto read_store(codec::reader& r) -> cell_key_store {
    const auto s = r.enumeration<cell_key_store>(static_cast<std::uint8_t>(cell_key_store::local));
    if (static_cast<std::uint8_t>(s) == 0) {
        throw ec2_codec_error("ec2 codec: bad cell key store");
    }
    return s;
}

}  // namespace detail

[[nodiscard]] inline auto encode_command(const cell_key_command& c) -> std::vector<std::byte> {
    codec::writer w;
    w.u8(k_cell_key_command_version).u8(static_cast<std::uint8_t>(c.index()));
    std::visit(
        [&w](const auto& v) {
            using T = std::decay_t<decltype(v)>;
            if constexpr (std::is_same_v<T, certify_cell_key_command>) {
                w.u16(v._root_key_id).raw(v._root_public).u32(v._cell).u16(v._cell_key_id);
                w.u8(static_cast<std::uint8_t>(v._purpose)).raw(v._public);
                w.u8(static_cast<std::uint8_t>(v._store)).str(v._ref);
                w.u64(v._not_before).u64(v._not_after);
            } else if constexpr (std::is_same_v<T, store_cell_key_signature_command>) {
                w.u64(v._serial).raw(v._signature);
            } else if constexpr (std::is_same_v<T, switch_cell_signer_command>) {
                w.u32(v._cell).u8(static_cast<std::uint8_t>(v._purpose)).u64(v._serial);
                w.u64(v._now);
            } else if constexpr (std::is_same_v<T, retire_cell_key_command>) {
                w.u64(v._serial);
            } else if constexpr (std::is_same_v<T, revoke_cell_key_command>) {
                w.u64(v._serial).u16(v._root_key_id).raw(v._root_public);
            } else if constexpr (std::is_same_v<T, store_revocations_signature_command>) {
                w.u64(v._list_version).raw(v._signature);
            } else {
                w.u64(v._now);
            }
        },
        c);
    return w.take();
}

[[nodiscard]] inline auto decode_cell_key_command(std::span<const std::byte> bytes)
    -> cell_key_command {
    codec::reader r(bytes);
    if (r.u8() != k_cell_key_command_version) {
        throw ec2_codec_error("ec2 codec: unknown cell key command version");
    }
    cell_key_command out;
    switch (r.u8()) {
        case 0: {
            certify_cell_key_command c;
            c._root_key_id = r.u16();
            c._root_public = detail::read_public(r);
            c._cell = r.u32();
            c._cell_key_id = r.u16();
            c._purpose = detail::read_purpose(r);
            c._public = detail::read_public(r);
            c._store = detail::read_store(r);
            c._ref = r.str();
            c._not_before = r.u64();
            c._not_after = r.u64();
            out = std::move(c);
            break;
        }
        case 1: {
            store_cell_key_signature_command c;
            c._serial = r.u64();
            c._signature = detail::read_signature(r);
            out = c;
            break;
        }
        case 2: {
            switch_cell_signer_command c;
            c._cell = r.u32();
            c._purpose = detail::read_purpose(r);
            c._serial = r.u64();
            c._now = r.u64();
            out = c;
            break;
        }
        case 3:
            out = retire_cell_key_command{._serial = r.u64()};
            break;
        case 4: {
            revoke_cell_key_command c;
            c._serial = r.u64();
            c._root_key_id = r.u16();
            c._root_public = detail::read_public(r);
            out = c;
            break;
        }
        case 5: {
            store_revocations_signature_command c;
            c._list_version = r.u64();
            c._signature = detail::read_signature(r);
            out = c;
            break;
        }
        case 6:
            out = prune_cell_keys_command{._now = r.u64()};
            break;
        default:
            throw ec2_codec_error("ec2 codec: unknown cell key command");
    }
    r.expect_end("cell key command");
    return out;
}

/// The antikythera certificate a record describes (with its signature, or
/// zeros before it is stored).
[[nodiscard]] inline auto to_certificate(const cell_key_record& r)
    -> ak::proto::CellKeyCertificate {
    ak::proto::CellKeyCertificate c;
    c.key_id = r._root_key_id;
    c.cell_id = r._cell;
    c.cell_key_id = r._cell_key_id;
    c.purpose = r._purpose;
    c.public_key = r._public;
    c.not_before = r._not_before;
    c.not_after = r._not_after;
    c.serial = r._serial;
    if (r._signature) {
        c.signature = *r._signature;
    }
    return c;
}

/// The bytes the root signs for a certificate: `[0x00, 0x4C)` of the frame.
[[nodiscard]] inline auto certificate_signed_bytes(const cell_key_record& r)
    -> std::optional<std::vector<std::byte>> {
    auto c = to_certificate(r);
    c.signature = {};
    auto frame = ak::proto::encode_cell_key_certificate(c);
    if (!frame) {
        return std::nullopt;
    }
    const auto signed_part = ak::proto::cell_key_signed_bytes(*frame);
    return std::vector<std::byte>(signed_part.begin(), signed_part.end());
}

/// The leader's check of a certify command against the key table's
/// verifying keys (`key_table_state_machine::verifying_keys()`): the root
/// is a table key with the same public half, the certified key ID is not.
[[nodiscard]] inline auto check_certify(const certify_cell_key_command& c,
                                        const std::map<std::uint16_t, ed25519_public>& table)
    -> bool {
    const auto root = table.find(c._root_key_id);
    return root != table.end() && root->second == c._root_public && !table.contains(c._cell_key_id);
}

/// The regional registry of cell key certificates, the revocation list and
/// each cell's signer, in the module's state machine shape.
class cell_key_registry_state_machine {
public:
    using signer_key = std::pair<cell_id, cell_key_purpose>;

    auto apply(const std::vector<std::byte>& command, std::uint64_t index)
        -> std::vector<std::byte> {
        _last_applied = index;
        cell_key_result res;
        try {
            const auto c = decode_cell_key_command(command);
            res = std::visit([this](const auto& v) { return apply_one(v); }, c);
        } catch (const ec2_codec_error&) {
            res = {._status = cell_key_status::invalid};
        }
        codec::writer w;
        w.u8(static_cast<std::uint8_t>(res._status)).u64(res._serial);
        return w.take();
    }

    [[nodiscard]] static auto decode_result(std::span<const std::byte> bytes) -> cell_key_result {
        codec::reader r(bytes);
        cell_key_result out;
        out._status = r.enumeration<cell_key_status>(k_max_cell_key_status);
        out._serial = r.u64();
        r.expect_end("cell key result");
        return out;
    }

    [[nodiscard]] auto get_state() const -> std::vector<std::byte> {
        codec::writer w;
        w.u8(k_cell_key_snapshot_version).u64(_next_serial);
        w.u32(static_cast<std::uint32_t>(_records.size()));
        for (const auto& [serial, r] : _records) {
            w.u64(serial).u16(r._root_key_id).raw(r._root_public).u32(r._cell);
            w.u16(r._cell_key_id).u8(static_cast<std::uint8_t>(r._purpose)).raw(r._public);
            w.u8(static_cast<std::uint8_t>(r._store)).str(r._ref);
            w.u64(r._not_before).u64(r._not_after).u8(static_cast<std::uint8_t>(r._state));
            w.boolean(r._signature.has_value());
            if (r._signature) {
                w.raw(*r._signature);
            }
        }
        w.u32(static_cast<std::uint32_t>(_used_key_ids.size()));
        for (const auto id : _used_key_ids) {
            w.u16(id);
        }
        w.u32(static_cast<std::uint32_t>(_root_ids.size()));
        for (const auto id : _root_ids) {
            w.u16(id);
        }
        w.u32(static_cast<std::uint32_t>(_signers.size()));
        for (const auto& [k, s] : _signers) {
            w.u32(k.first).u8(static_cast<std::uint8_t>(k.second));
            w.u8(static_cast<std::uint8_t>(s._kind)).u64(s._serial);
        }
        w.u16(_list_root_key_id).raw(_list_root_public).u64(_list_version);
        w.u32(static_cast<std::uint32_t>(_revoked.size()));
        for (const auto& e : _revoked) {
            w.u64(e.serial).u64(e.not_after);
        }
        w.boolean(_list_signature.has_value());
        if (_list_signature) {
            w.raw(*_list_signature);
        }
        return w.take();
    }

    auto restore_from_snapshot(const std::vector<std::byte>& data, std::uint64_t index) -> void {
        codec::reader r(data);
        if (r.u8() != k_cell_key_snapshot_version) {
            throw ec2_codec_error("ec2 codec: unknown cell key snapshot version");
        }
        cell_key_registry_state_machine s;
        s._next_serial = r.u64();
        // serial, root id + public, cell, key id, purpose, public, store,
        // ref length, window, state, has signature
        for (auto n = r.count(8 + 2 + 32 + 4 + 2 + 1 + 32 + 1 + 4 + 16 + 1 + 1); n > 0; --n) {
            cell_key_record rec;
            rec._serial = r.u64();
            rec._root_key_id = r.u16();
            rec._root_public = detail::read_public(r);
            rec._cell = r.u32();
            rec._cell_key_id = r.u16();
            rec._purpose = detail::read_purpose(r);
            rec._public = detail::read_public(r);
            rec._store = detail::read_store(r);
            rec._ref = r.str();
            rec._not_before = r.u64();
            rec._not_after = r.u64();
            rec._state =
                r.enumeration<cell_key_state>(static_cast<std::uint8_t>(cell_key_state::revoked));
            if (static_cast<std::uint8_t>(rec._state) == 0 || rec._serial == 0) {
                throw ec2_codec_error("ec2 codec: bad cell key record");
            }
            if (r.boolean()) {
                rec._signature = detail::read_signature(r);
            }
            s._records.insert_or_assign(rec._serial, std::move(rec));
        }
        for (auto n = r.count(2); n > 0; --n) {
            s._used_key_ids.insert(r.u16());
        }
        for (auto n = r.count(2); n > 0; --n) {
            s._root_ids.insert(r.u16());
        }
        for (auto n = r.count(4 + 1 + 1 + 8); n > 0; --n) {
            const auto cell = r.u32();
            const auto purpose = detail::read_purpose(r);
            cell_signer sg;
            sg._kind = r.enumeration<cell_signer_kind>(
                static_cast<std::uint8_t>(cell_signer_kind::halted));
            sg._serial = r.u64();
            s._signers.insert_or_assign(signer_key{cell, purpose}, sg);
        }
        s._list_root_key_id = r.u16();
        s._list_root_public = detail::read_public(r);
        s._list_version = r.u64();
        for (auto n = r.count(16); n > 0; --n) {
            ak::proto::CellKeyRevocation e;
            e.serial = r.u64();
            e.not_after = r.u64();
            s._revoked.push_back(e);
        }
        if (r.boolean()) {
            s._list_signature = detail::read_signature(r);
        }
        r.expect_end("cell key snapshot");
        s._last_applied = index;
        *this = std::move(s);
    }

    [[nodiscard]] auto last_applied_index() const noexcept -> std::uint64_t {
        return _last_applied;
    }

    [[nodiscard]] auto records() const -> const std::map<std::uint64_t, cell_key_record>& {
        return _records;
    }

    [[nodiscard]] auto record(std::uint64_t serial) const -> const cell_key_record* {
        const auto it = _records.find(serial);
        return it == _records.end() ? nullptr : &it->second;
    }

    /// The certificate for certified key ID `key_id`, if any is held.
    [[nodiscard]] auto by_key_id(std::uint16_t key_id) const -> const cell_key_record* {
        for (const auto& [serial, r] : _records) {
            if (r._cell_key_id == key_id) {
                return &r;
            }
        }
        return nullptr;
    }

    /// Which key `cell` signs `purpose` frames with.
    [[nodiscard]] auto signer(cell_id cell, cell_key_purpose purpose) const -> cell_signer {
        const auto it = _signers.find(signer_key{cell, purpose});
        return it == _signers.end() ? cell_signer{} : it->second;
    }

    /// The signed certificate frame (link record 40) for `serial`, once its
    /// root signature is stored and while it is neither retired nor revoked.
    [[nodiscard]] auto certificate_frame(std::uint64_t serial) const
        -> std::optional<std::vector<std::byte>> {
        const auto* r = record(serial);
        if (r == nullptr || r->_state != cell_key_state::certified) {
            return std::nullopt;
        }
        auto frame = ak::proto::encode_cell_key_certificate(to_certificate(*r));
        if (!frame) {
            return std::nullopt;
        }
        return std::move(frame).value();
    }

    /// Every certificate frame helm should hold, oldest serial first.
    [[nodiscard]] auto delivery_frames() const -> std::vector<std::vector<std::byte>> {
        std::vector<std::vector<std::byte>> out;
        for (const auto& [serial, r] : _records) {
            if (auto f = certificate_frame(serial)) {
                out.push_back(std::move(*f));
            }
        }
        return out;
    }

    /// The revocation list as it stands (signature zero until stored).
    [[nodiscard]] auto revocations() const -> ak::proto::CellKeyRevocations {
        ak::proto::CellKeyRevocations l;
        l.key_id = _list_root_key_id;
        l.list_version = _list_version;
        l.entries = _revoked;
        if (_list_signature) {
            l.signature = *_list_signature;
        }
        return l;
    }

    /// The signed revocation list frame (link record 41), once there is a
    /// list and its signature is stored.
    [[nodiscard]] auto revocations_frame() const -> std::optional<std::vector<std::byte>> {
        if (_list_version == 0 || !_list_signature) {
            return std::nullopt;
        }
        auto frame = ak::proto::encode_cell_key_revocations(revocations());
        if (!frame) {
            return std::nullopt;
        }
        return std::move(frame).value();
    }

    /// The bytes the list's root signs, when the current list is unsigned.
    [[nodiscard]] auto revocations_to_sign() const -> std::optional<std::vector<std::byte>> {
        if (_list_version == 0 || _list_signature) {
            return std::nullopt;
        }
        auto l = revocations();
        l.signature = {};
        auto frame = ak::proto::encode_cell_key_revocations(l);
        if (!frame) {
            return std::nullopt;
        }
        const auto part = ak::proto::cell_key_signed_bytes(*frame);
        return std::vector<std::byte>(part.begin(), part.end());
    }

    [[nodiscard]] auto list_version() const noexcept -> std::uint64_t { return _list_version; }
    [[nodiscard]] auto list_root_key_id() const noexcept -> std::uint16_t {
        return _list_root_key_id;
    }
    [[nodiscard]] auto list_root_public() const noexcept -> const ed25519_public& {
        return _list_root_public;
    }

private:
    [[nodiscard]] static auto same_fields(const cell_key_record& r,
                                          const certify_cell_key_command& c) -> bool {
        return r._root_key_id == c._root_key_id && r._root_public == c._root_public &&
               r._cell == c._cell && r._cell_key_id == c._cell_key_id && r._purpose == c._purpose &&
               r._public == c._public && r._store == c._store && r._ref == c._ref &&
               r._not_before == c._not_before && r._not_after == c._not_after;
    }

    auto apply_one(const certify_cell_key_command& c) -> cell_key_result {
        if (const auto* prior = by_key_id(c._cell_key_id);
            prior != nullptr && same_fields(*prior, c)) {
            return {._status = cell_key_status::ok, ._serial = prior->_serial};  // a retry
        }
        if (c._ref.empty() || c._cell > k_max_cell) {
            return {._status = cell_key_status::invalid};
        }
        cell_key_record r;
        r._root_key_id = c._root_key_id;
        r._root_public = c._root_public;
        r._cell = c._cell;
        r._cell_key_id = c._cell_key_id;
        r._purpose = c._purpose;
        r._public = c._public;
        r._store = c._store;
        r._ref = c._ref;
        r._not_before = c._not_before;
        r._not_after = c._not_after;
        r._serial = _next_serial;
        // antikythera's encoder applies every rule its receivers check
        // (key IDs, purpose and cell, serial, public key, window).
        if (!certificate_signed_bytes(r) || all_zero(c._root_public)) {
            return {._status = cell_key_status::invalid};
        }
        if (_used_key_ids.contains(c._cell_key_id) || _root_ids.contains(c._cell_key_id) ||
            _used_key_ids.contains(c._root_key_id)) {
            return {._status = cell_key_status::exists};
        }
        ++_next_serial;
        _used_key_ids.insert(c._cell_key_id);
        _root_ids.insert(c._root_key_id);
        const auto serial = r._serial;
        _records.insert_or_assign(serial, std::move(r));
        return {._status = cell_key_status::ok, ._serial = serial};
    }

    auto apply_one(const store_cell_key_signature_command& c) -> cell_key_result {
        const auto it = _records.find(c._serial);
        if (it == _records.end()) {
            return {._status = cell_key_status::unknown};
        }
        auto& r = it->second;
        if (r._signature) {
            return {._status = r._signature == c._signature ? cell_key_status::ok
                                                            : cell_key_status::wrong_state};
        }
        if (r._state != cell_key_state::pending) {
            return {._status = cell_key_status::wrong_state};
        }
        const auto bytes = certificate_signed_bytes(r);
        if (!bytes || !ed25519_verify(r._root_public, *bytes, c._signature)) {
            return {._status = cell_key_status::bad_signature};
        }
        r._signature = c._signature;
        r._state = cell_key_state::certified;
        return {._status = cell_key_status::ok, ._serial = c._serial};
    }

    auto apply_one(const switch_cell_signer_command& c) -> cell_key_result {
        if (c._purpose == cell_key_purpose::regional_network && c._cell != k_default_cell) {
            return {._status = cell_key_status::invalid};
        }
        const signer_key k{c._cell, c._purpose};
        if (c._serial == 0) {
            _signers.erase(k);  // the root signer is the default
            return {._status = cell_key_status::ok};
        }
        const auto* r = record(c._serial);
        if (r == nullptr) {
            return {._status = cell_key_status::unknown};
        }
        if (r->_state != cell_key_state::certified || r->_cell != c._cell ||
            r->_purpose != c._purpose) {
            return {._status = cell_key_status::wrong_state};
        }
        if (c._now < r->_not_before || c._now >= r->_not_after) {
            return {._status = cell_key_status::outside_window};
        }
        _signers.insert_or_assign(k, cell_signer{cell_signer_kind::certified, c._serial});
        return {._status = cell_key_status::ok, ._serial = c._serial};
    }

    [[nodiscard]] auto signs(const cell_key_record& r) const -> bool {
        const auto s = signer(r._cell, r._purpose);
        return s._kind == cell_signer_kind::certified && s._serial == r._serial;
    }

    auto apply_one(const retire_cell_key_command& c) -> cell_key_result {
        const auto it = _records.find(c._serial);
        if (it == _records.end()) {
            return {._status = cell_key_status::unknown};
        }
        auto& r = it->second;
        if (r._state == cell_key_state::retired) {
            return {._status = cell_key_status::ok, ._serial = c._serial};
        }
        if (r._state == cell_key_state::revoked) {
            return {._status = cell_key_status::wrong_state};
        }
        if (signs(r)) {
            return {._status = cell_key_status::in_use};
        }
        r._state = cell_key_state::retired;
        return {._status = cell_key_status::ok, ._serial = c._serial};
    }

    auto list_changed() -> void {
        ++_list_version;
        _list_signature.reset();
    }

    auto apply_one(const revoke_cell_key_command& c) -> cell_key_result {
        const auto it = _records.find(c._serial);
        if (it == _records.end()) {
            return {._status = cell_key_status::unknown};
        }
        auto& r = it->second;
        if (r._state == cell_key_state::revoked) {
            return {._status = cell_key_status::ok, ._serial = c._serial};
        }
        if (c._root_key_id == 0 || all_zero(c._root_public)) {
            return {._status = cell_key_status::invalid};
        }
        if (_revoked.size() >= ak::proto::max_cell_key_revocations) {
            return {._status = cell_key_status::full};
        }
        const auto pos = std::ranges::lower_bound(_revoked, c._serial, {},
                                                  &ak::proto::CellKeyRevocation::serial);
        _revoked.insert(pos, ak::proto::CellKeyRevocation{c._serial, r._not_after});
        _list_root_key_id = c._root_key_id;
        _list_root_public = c._root_public;
        list_changed();
        if (signs(r)) {
            _signers.insert_or_assign(signer_key{r._cell, r._purpose},
                                      cell_signer{cell_signer_kind::halted, r._serial});
        }
        r._state = cell_key_state::revoked;
        return {._status = cell_key_status::ok, ._serial = c._serial};
    }

    auto apply_one(const store_revocations_signature_command& c) -> cell_key_result {
        if (c._list_version != _list_version || _list_version == 0) {
            return {._status = cell_key_status::stale};
        }
        if (_list_signature) {
            return {._status = _list_signature == c._signature ? cell_key_status::ok
                                                               : cell_key_status::wrong_state};
        }
        const auto bytes = revocations_to_sign();
        if (!bytes || !ed25519_verify(_list_root_public, *bytes, c._signature)) {
            return {._status = cell_key_status::bad_signature};
        }
        _list_signature = c._signature;
        return {._status = cell_key_status::ok};
    }

    auto apply_one(const prune_cell_keys_command& c) -> cell_key_result {
        const auto dropped = std::erase_if(_revoked, [&c](const ak::proto::CellKeyRevocation& e) {
            return e.not_after <= c._now;
        });
        if (dropped > 0) {
            list_changed();
        }
        std::erase_if(_records, [&c](const auto& kv) {
            const auto& r = kv.second;
            return r._not_after <= c._now &&
                   (r._state == cell_key_state::retired || r._state == cell_key_state::revoked);
        });
        return {._status = cell_key_status::ok};
    }

    [[nodiscard]] static auto all_zero(const ed25519_public& k) -> bool {
        return std::ranges::all_of(k, [](std::byte b) { return b == std::byte{0}; });
    }

    std::map<std::uint64_t, cell_key_record> _records{};
    std::uint64_t _next_serial = 1;
    std::set<std::uint16_t> _used_key_ids{};  ///< every key ID ever certified
    std::set<std::uint16_t> _root_ids{};      ///< every root that issued one
    std::map<signer_key, cell_signer> _signers{};
    std::uint16_t _list_root_key_id = 0;
    ed25519_public _list_root_public{};
    std::uint64_t _list_version = 0;
    std::vector<ak::proto::CellKeyRevocation> _revoked{};
    std::optional<ed25519_signature> _list_signature{};
    std::uint64_t _last_applied = 0;
};

// ---- the root-signing step ------------------------------------------------------

/// Signs with root key `root_key_id` through KMS or the HSM (the daemon
/// wires it to the key table's signer); nullopt when the backend refused.
using root_sign_fn = std::function<std::optional<ed25519_signature>(
    std::uint16_t root_key_id, std::span<const std::byte> message)>;

/// The commands the leader proposes after a certify or a list change: one
/// `store_cell_key_signature` per unsigned certificate and one
/// `store_revocations_signature` for an unsigned list. Every signature is
/// checked against the root's public half first, so a misrouted key or a
/// faulty backend proposes nothing (the state machine would refuse it
/// anyway).
[[nodiscard]] inline auto sign_cell_key_work(const cell_key_registry_state_machine& reg,
                                             const root_sign_fn& sign)
    -> std::vector<cell_key_command> {
    std::vector<cell_key_command> out;
    if (!sign) {
        return out;
    }
    for (const auto& [serial, r] : reg.records()) {
        if (r._state != cell_key_state::pending) {
            continue;
        }
        const auto bytes = certificate_signed_bytes(r);
        if (!bytes) {
            continue;
        }
        const auto sig = sign(r._root_key_id, *bytes);
        if (sig && ed25519_verify(r._root_public, *bytes, *sig)) {
            out.emplace_back(
                store_cell_key_signature_command{._serial = serial, ._signature = *sig});
        }
    }
    if (const auto bytes = reg.revocations_to_sign()) {
        const auto sig = sign(reg.list_root_key_id(), *bytes);
        if (sig && ed25519_verify(reg.list_root_public(), *bytes, *sig)) {
            out.emplace_back(store_revocations_signature_command{
                ._list_version = reg.list_version(), ._signature = *sig});
        }
    }
    return out;
}

// ---- rotation ---------------------------------------------------------------------

enum class rotation_step : std::uint8_t {
    certify,        ///< certify the target key (the operator supplies its public half)
    sign,           ///< store the root signature of `_serial`
    push,           ///< deliver `_serial`'s certificate to every server
    switch_signer,  ///< switch the cell to `_serial` (0 = the root signer)
    wait,           ///< wait for every server to accept a command under the new key
    retire,         ///< retire `_serial`
    done,
    blocked,  ///< the target key was retired or revoked: pick another
};

/// What the fleet layer knows about this rotation's progress.
struct rotation_progress {
    bool _delivered = false;       ///< every helm link acknowledged the new certificate
    bool _servers_on_new = false;  ///< every server not lost accepted a command under it
};

struct rotation_plan {
    rotation_step _step = rotation_step::done;
    std::uint64_t _serial = 0;
    friend auto operator==(const rotation_plan&, const rotation_plan&) -> bool = default;
};

/// The next step towards `cell` signing `purpose` frames with certified
/// key ID `target_key_id`, or with the root signer when it is 0.
[[nodiscard]] inline auto plan_cell_key_rotation(const cell_key_registry_state_machine& reg,
                                                 cell_id cell, cell_key_purpose purpose,
                                                 std::uint16_t target_key_id,
                                                 const rotation_progress& progress)
    -> rotation_plan {
    std::uint64_t target = 0;  // 0 = the root signer
    if (target_key_id != 0) {
        const auto* r = reg.by_key_id(target_key_id);
        if (r == nullptr) {
            return {._step = rotation_step::certify};
        }
        if (r->_cell != cell || r->_purpose != purpose || r->_state == cell_key_state::retired ||
            r->_state == cell_key_state::revoked) {
            return {._step = rotation_step::blocked, ._serial = r->_serial};
        }
        if (r->_state == cell_key_state::pending) {
            return {._step = rotation_step::sign, ._serial = r->_serial};
        }
        target = r->_serial;
    }
    const auto current = reg.signer(cell, purpose);
    const bool on_target =
        target == 0 ? current._kind == cell_signer_kind::root
                    : current._kind == cell_signer_kind::certified && current._serial == target;
    if (!on_target) {
        if (target != 0 && !progress._delivered) {
            return {._step = rotation_step::push, ._serial = target};
        }
        return {._step = rotation_step::switch_signer, ._serial = target};
    }
    for (const auto& [serial, r] : reg.records()) {
        if (serial == target || r._cell != cell || r._purpose != purpose ||
            (r._state != cell_key_state::pending && r._state != cell_key_state::certified)) {
            continue;
        }
        if (!progress._servers_on_new) {
            return {._step = rotation_step::wait, ._serial = target};
        }
        return {._step = rotation_step::retire, ._serial = serial};
    }
    return {._step = rotation_step::done, ._serial = target};
}

}  // namespace kythira::ec2
