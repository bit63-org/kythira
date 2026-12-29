// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_credentials.hpp
/// @brief VTEP credentials and their revocation list
///        (`.kiro/specs/ec2-controller-scale/` task 5, Requirement 4.1,
///        design "Credentials, revocations and edge groups").
///
/// A network role asks for a credential for its static tunnel key with a
/// `credential_request` report; the controller answers with a signed
/// `VtepCredential` (antikythera `fleet-scale-networking` Requirements 2
/// and 3) in the server's outbox, and keeps one signed
/// `CredentialRevocations` list per cell that every server of the cell
/// holds.
///
/// `credential_state_machine` is the cell's committed state (a part of the
/// cell's catalog group once fleet cells exist; one per cell, cell 0
/// without cells):
///
/// - serials: a per-cell counter handed out in blocks, so a leader issues
///   many credentials per commit of the counter;
/// - issued credentials until their `not_after`, by serial and by server,
///   so a server's credentials can be revoked;
/// - the revocation list: serial and `not_after` of each credential
///   revoked before it expired, its version (starting at 1, raised by
///   every change) and the leader's signature for that version. An entry
///   leaves the list once its credential has expired, so with 24-hour
///   credentials the list holds at most a day of revocations, under
///   antikythera's 16,384 (a revocation that would pass it is refused and
///   counted: the operator shortens lifetimes or splits the cell).
///
/// Triggers (Requirement 4.1): a server declared lost or drained for
/// decommission has every credential revoked (`revoke_server`); a request
/// with a newer key epoch for a slot (the key was rotated) revokes the
/// slot's older credentials when the new one is recorded.
///
/// `credential_issuer` is the leader's worker. It answers a request only
/// for a VTEP and key the server's own inventory reports (the link
/// authenticates the server, the inventory binds its VTEPs and keys), and
/// re-sends the same credential while it has more than `_renew_before_s`
/// left: Ed25519 is deterministic and the bytes are rebuilt from the
/// committed record, so a retry or a new leader stores identical bytes.
/// Credentials are signed singly until antikythera defines their batch
/// form (Requirement 2.4; the frame has no room for a proof today).
///
/// Built only under `KYTHIRA_EC2_FLEET`.

#include <kythira/ec2/ec2_codec.hpp>
#include <kythira/ec2/ec2_fleet.hpp>
#include <kythira/ec2/ec2_server_group.hpp>
#include <kythira/ec2/ec2_signer.hpp>

#include "proto/link.hpp"
#include "proto/report.hpp"
#include "proto/vtep_credential.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <variant>
#include <vector>

namespace kythira::ec2 {

using vtep_bytes = std::array<std::byte, 16>;
using tunnel_key_bytes = std::array<std::byte, 32>;
using credential_signature = std::array<std::byte, 64>;

struct issued_credential {
    std::uint64_t _serial = 0;
    std::uint64_t _server_id = 0;
    std::uint8_t _slot = 0;
    std::uint16_t _key_epoch = 0;
    std::uint8_t _modes = 1;  ///< TunnelModes: WireGuard
    vtep_bytes _vtep{};
    tunnel_key_bytes _public_key{};
    std::uint64_t _not_before = 0;  ///< Unix seconds
    std::uint64_t _not_after = 0;
    std::uint16_t _key_id = 0;  ///< the key that signs it
    friend auto operator==(const issued_credential&, const issued_credential&) -> bool = default;
};

/// Why a server's credentials were revoked (for the operator's record).
enum class revoke_reason : std::uint8_t {
    lost = 1,
    decommission = 2,
    rotation = 3,
    operator_request = 4,
};

// ---- commands -------------------------------------------------------------------

struct allocate_serials_command {
    std::uint32_t _count = 1024;
};
struct record_credential_command {
    issued_credential _credential{};
};
struct revoke_server_command {
    std::uint64_t _server_id = 0;
    revoke_reason _reason = revoke_reason::lost;
};
struct sign_revocations_command {
    std::uint64_t _list_version = 0;
    std::uint16_t _key_id = 0;
    credential_signature _signature{};
};
/// Drops credentials and revocations whose `not_after` has passed.
struct expire_credentials_command {
    std::uint64_t _now_s = 0;
};

using credential_command =
    std::variant<allocate_serials_command, record_credential_command, revoke_server_command,
                 sign_revocations_command, expire_credentials_command>;

enum class credential_status : std::uint8_t {
    ok = 0,
    invalid = 1,
    stale = 2,  ///< a signature for a list version that is not current
    full = 3,   ///< the revocation list would pass antikythera's limit
};

struct credential_result {
    credential_status _status = credential_status::ok;
    std::uint64_t _first = 0;  ///< allocate_serials: [_first, _end)
    std::uint64_t _end = 0;
    std::uint64_t _list_version = 0;
    std::uint32_t _revoked = 0;  ///< credentials revoked by this command
    friend auto operator==(const credential_result&, const credential_result&) -> bool = default;
};

namespace credential_codec {

template<std::size_t N> auto put(codec::writer& w, const std::array<std::byte, N>& a) -> void {
    w.raw(a);
}
template<std::size_t N> auto get(codec::reader& r) -> std::array<std::byte, N> {
    std::array<std::byte, N> a{};
    std::ranges::copy(r.take(N), a.begin());
    return a;
}
inline auto put(codec::writer& w, const issued_credential& c) -> void {
    w.u64(c._serial).u64(c._server_id).u8(c._slot).u16(c._key_epoch).u8(c._modes);
    put(w, c._vtep);
    put(w, c._public_key);
    w.u64(c._not_before).u64(c._not_after).u16(c._key_id);
}
inline auto get_credential(codec::reader& r) -> issued_credential {
    issued_credential c;
    c._serial = r.u64();
    c._server_id = r.u64();
    c._slot = r.u8();
    c._key_epoch = r.u16();
    c._modes = r.u8();
    c._vtep = get<16>(r);
    c._public_key = get<32>(r);
    c._not_before = r.u64();
    c._not_after = r.u64();
    c._key_id = r.u16();
    return c;
}

}  // namespace credential_codec

[[nodiscard]] inline auto encode_command(const credential_command& c) -> std::vector<std::byte> {
    using namespace credential_codec;
    codec::writer w;
    w.u8(1).u8(static_cast<std::uint8_t>(c.index()));
    std::visit(
        [&w](const auto& v) {
            using T = std::decay_t<decltype(v)>;
            if constexpr (std::is_same_v<T, allocate_serials_command>) {
                w.u32(v._count);
            } else if constexpr (std::is_same_v<T, record_credential_command>) {
                put(w, v._credential);
            } else if constexpr (std::is_same_v<T, revoke_server_command>) {
                w.u64(v._server_id).u8(static_cast<std::uint8_t>(v._reason));
            } else if constexpr (std::is_same_v<T, sign_revocations_command>) {
                w.u64(v._list_version).u16(v._key_id);
                put(w, v._signature);
            } else {
                w.u64(v._now_s);
            }
        },
        c);
    return w.take();
}

[[nodiscard]] inline auto decode_credential_command(std::span<const std::byte> bytes)
    -> credential_command {
    using namespace credential_codec;
    codec::reader r{bytes};
    if (r.u8() != 1) {
        throw ec2_codec_error("unknown credential command version");
    }
    credential_command out;
    switch (r.u8()) {
        case 0:
            out = allocate_serials_command{r.u32()};
            break;
        case 1:
            out = record_credential_command{get_credential(r)};
            break;
        case 2: {
            revoke_server_command c;
            c._server_id = r.u64();
            c._reason = r.enumeration<revoke_reason>(4);
            out = c;
            break;
        }
        case 3: {
            sign_revocations_command c;
            c._list_version = r.u64();
            c._key_id = r.u16();
            c._signature = get<64>(r);
            out = c;
            break;
        }
        case 4:
            out = expire_credentials_command{r.u64()};
            break;
        default:
            throw ec2_codec_error("unknown credential command");
    }
    r.expect_end("credential command");
    return out;
}

[[nodiscard]] inline auto encode_credential_result(const credential_result& c)
    -> std::vector<std::byte> {
    codec::writer w;
    w.u8(static_cast<std::uint8_t>(c._status)).u64(c._first).u64(c._end).u64(c._list_version);
    w.u32(c._revoked);
    return w.take();
}

[[nodiscard]] inline auto decode_credential_result(std::span<const std::byte> b)
    -> credential_result {
    codec::reader r{b};
    credential_result c;
    c._status = r.enumeration<credential_status>(3);
    c._first = r.u64();
    c._end = r.u64();
    c._list_version = r.u64();
    c._revoked = r.u32();
    r.expect_end("credential result");
    return c;
}

// ---- the cell's state ------------------------------------------------------------

class credential_state_machine {
public:
    explicit credential_state_machine(std::uint32_t cell_id = 0) : _cell_id{cell_id} {}

    auto apply(const std::vector<std::byte>& command, std::uint64_t index)
        -> std::vector<std::byte> {
        _last_applied = index;
        credential_command c;
        try {
            c = decode_credential_command(command);
        } catch (const ec2_codec_error&) {
            return encode_credential_result({._status = credential_status::invalid});
        }
        return encode_credential_result(
            std::visit([this](const auto& v) { return apply_one(v); }, c));
    }

    [[nodiscard]] auto get_state() const -> std::vector<std::byte>;
    auto restore_from_snapshot(const std::vector<std::byte>& data, std::uint64_t index) -> void;

    [[nodiscard]] auto cell_id() const -> std::uint32_t { return _cell_id; }
    [[nodiscard]] auto issued() const -> const std::map<std::uint64_t, issued_credential>& {
        return _issued;
    }
    [[nodiscard]] auto revoked() const -> const std::map<std::uint64_t, std::uint64_t>& {
        return _revoked;
    }
    [[nodiscard]] auto list_version() const -> std::uint64_t { return _list_version; }
    [[nodiscard]] auto list_signature() const -> const std::optional<credential_signature>& {
        return _list_signature;
    }
    [[nodiscard]] auto list_key_id() const -> std::uint16_t { return _list_key_id; }
    [[nodiscard]] auto refused_full() const -> std::uint64_t { return _refused_full; }
    /// The server's credentials still recorded, by serial.
    [[nodiscard]] auto of_server(std::uint64_t server) const -> std::vector<issued_credential> {
        std::vector<issued_credential> out;
        if (const auto it = _by_server.find(server); it != _by_server.end()) {
            for (const auto serial : it->second) {
                out.push_back(_issued.at(serial));
            }
        }
        return out;
    }
    [[nodiscard]] auto last_applied_index() const -> std::uint64_t { return _last_applied; }

private:
    static constexpr std::uint8_t k_snapshot_version = 1;

    std::uint32_t _cell_id = 0;
    std::uint64_t _next_serial = 1;
    std::map<std::uint64_t, issued_credential> _issued{};
    std::map<std::uint64_t, std::set<std::uint64_t>> _by_server{};  // derived
    std::map<std::uint64_t, std::uint64_t> _revoked{};              // serial -> not_after
    std::uint64_t _list_version = 1;
    std::uint16_t _list_key_id = 0;
    std::optional<credential_signature> _list_signature{};
    std::uint64_t _refused_full = 0;
    std::uint64_t _last_applied = 0;

    auto bump() -> void {
        ++_list_version;
        _list_signature.reset();
        _list_key_id = 0;
    }

    auto forget(std::uint64_t serial) -> void {
        const auto it = _issued.find(serial);
        if (it == _issued.end()) {
            return;
        }
        auto& set = _by_server[it->second._server_id];
        set.erase(serial);
        if (set.empty()) {
            _by_server.erase(it->second._server_id);
        }
        _issued.erase(it);
    }

    /// Revokes the serials; false (and nothing revoked) when the list
    /// would pass its limit.
    auto revoke(const std::vector<std::uint64_t>& serials) -> bool {
        if (serials.empty()) {
            return true;
        }
        if (_revoked.size() + serials.size() > ak::proto::max_revocations) {
            ++_refused_full;
            return false;
        }
        for (const auto s : serials) {
            _revoked[s] = _issued.at(s)._not_after;
            forget(s);
        }
        bump();
        return true;
    }

    auto apply_one(const allocate_serials_command& c) -> credential_result {
        if (c._count == 0 || c._count > 65536) {
            return {._status = credential_status::invalid};
        }
        const auto first = _next_serial;
        _next_serial += c._count;
        return {._first = first, ._end = _next_serial, ._list_version = _list_version};
    }

    auto apply_one(const record_credential_command& c) -> credential_result {
        const auto& cred = c._credential;
        if (cred._serial == 0 || cred._serial >= _next_serial || cred._server_id == 0 ||
            cred._key_epoch == 0 || cred._not_before >= cred._not_after) {
            return {._status = credential_status::invalid, ._list_version = _list_version};
        }
        if (_revoked.contains(cred._serial)) {
            return {._status = credential_status::invalid, ._list_version = _list_version};
        }
        if (const auto it = _issued.find(cred._serial); it != _issued.end()) {
            return {
                ._status = it->second == cred ? credential_status::ok : credential_status::invalid,
                ._list_version = _list_version};  // a retry
        }
        // A newer key epoch on the slot: the key was rotated, so the older
        // credentials of that slot are revoked.
        std::vector<std::uint64_t> older;
        if (const auto it = _by_server.find(cred._server_id); it != _by_server.end()) {
            for (const auto serial : it->second) {
                const auto& had = _issued.at(serial);
                if (had._slot == cred._slot && had._key_epoch < cred._key_epoch) {
                    older.push_back(serial);
                }
            }
        }
        if (!revoke(older)) {
            return {._status = credential_status::full, ._list_version = _list_version};
        }
        _issued.emplace(cred._serial, cred);
        _by_server[cred._server_id].insert(cred._serial);
        return {._list_version = _list_version,
                ._revoked = static_cast<std::uint32_t>(older.size())};
    }

    auto apply_one(const revoke_server_command& c) -> credential_result {
        std::vector<std::uint64_t> serials;
        if (const auto it = _by_server.find(c._server_id); it != _by_server.end()) {
            serials.assign(it->second.begin(), it->second.end());
        }
        if (!revoke(serials)) {
            return {._status = credential_status::full, ._list_version = _list_version};
        }
        return {._list_version = _list_version,
                ._revoked = static_cast<std::uint32_t>(serials.size())};
    }

    auto apply_one(const sign_revocations_command& c) -> credential_result {
        if (c._list_version != _list_version || c._key_id == 0) {
            return {._status = credential_status::stale, ._list_version = _list_version};
        }
        if (!_list_signature) {
            _list_key_id = c._key_id;
            _list_signature = c._signature;
        }
        return {._list_version = _list_version};
    }

    auto apply_one(const expire_credentials_command& c) -> credential_result {
        std::vector<std::uint64_t> gone;
        for (const auto& [serial, cred] : _issued) {
            if (cred._not_after <= c._now_s) {
                gone.push_back(serial);
            }
        }
        for (const auto s : gone) {
            forget(s);
        }
        const auto before = _revoked.size();
        std::erase_if(_revoked, [&](const auto& kv) { return kv.second <= c._now_s; });
        if (_revoked.size() != before) {
            bump();
        }
        return {._list_version = _list_version};
    }
};

inline auto credential_state_machine::get_state() const -> std::vector<std::byte> {
    using namespace credential_codec;
    codec::writer w;
    w.u8(k_snapshot_version).u32(_cell_id).u64(_next_serial);
    w.u32(static_cast<std::uint32_t>(_issued.size()));
    for (const auto& [_, c] : _issued) {
        put(w, c);
    }
    w.u32(static_cast<std::uint32_t>(_revoked.size()));
    for (const auto& [s, t] : _revoked) {
        w.u64(s).u64(t);
    }
    w.u64(_list_version).u16(_list_key_id).boolean(_list_signature.has_value());
    if (_list_signature) {
        put(w, *_list_signature);
    }
    w.u64(_refused_full);
    return w.take();
}

inline auto credential_state_machine::restore_from_snapshot(const std::vector<std::byte>& data,
                                                            std::uint64_t index) -> void {
    using namespace credential_codec;
    codec::reader r{data};
    if (r.u8() != k_snapshot_version) {
        throw ec2_codec_error("unknown credential snapshot version");
    }
    credential_state_machine out{r.u32()};
    out._next_serial = r.u64();
    for (auto n = r.count(90); n > 0; --n) {
        auto c = get_credential(r);
        out._by_server[c._server_id].insert(c._serial);
        out._issued.emplace(c._serial, c);
    }
    for (auto n = r.count(16); n > 0; --n) {
        const auto s = r.u64();
        out._revoked[s] = r.u64();
    }
    out._list_version = r.u64();
    out._list_key_id = r.u16();
    if (r.boolean()) {
        out._list_signature = get<64>(r);
    }
    out._refused_full = r.u64();
    r.expect_end("credential snapshot");
    out._last_applied = index;
    *this = std::move(out);
}

// ---- frames -------------------------------------------------------------------

[[nodiscard]] inline auto build_vtep_credential(const issued_credential& c, std::uint32_t cell)
    -> ak::proto::VtepCredential {
    ak::proto::VtepCredential f;
    f.key_id = c._key_id;
    f.server_id = c._server_id;
    f.cell_id = cell;
    f.modes = c._modes;
    f.slot = c._slot;
    f.key_epoch = c._key_epoch;
    std::ranges::copy(c._vtep, f.vtep.begin());
    std::ranges::copy(c._public_key, f.public_key.begin());
    f.not_before = c._not_before;
    f.not_after = c._not_after;
    f.serial = c._serial;
    return f;
}

/// The cell's revocation list as it stands, with its committed signature
/// or blank.
[[nodiscard]] inline auto build_revocations(const credential_state_machine& sm,
                                            std::uint16_t key_id)
    -> std::expected<std::vector<std::byte>, ak::proto::DecodeError> {
    ak::proto::CredentialRevocations l;
    l.key_id = sm.list_signature() ? sm.list_key_id() : key_id;
    l.cell_id = sm.cell_id();
    l.list_version = sm.list_version();
    for (const auto& [serial, not_after] : sm.revoked()) {
        l.entries.push_back({.serial = serial, .not_after = not_after});
    }
    if (sm.list_signature()) {
        std::ranges::copy(*sm.list_signature(), l.signature.begin());
    }
    return ak::proto::encode_credential_revocations(l);
}

/// Outbox keys: a slot's credential, the cell's revocation list.
[[nodiscard]] inline auto credential_frame_key(std::uint8_t slot) -> std::string {
    return "c/" + std::to_string(slot);
}
[[nodiscard]] inline auto revocations_frame_key(std::uint32_t cell) -> std::string {
    return "r/" + std::to_string(cell);
}

// ---- the leader's issuer ----------------------------------------------------------

struct credential_config {
    std::uint64_t _lifetime_s = 24 * 60 * 60;
    std::uint64_t _renew_before_s = 12 * 60 * 60;
    std::uint32_t _serial_block = 1024;
};

enum class credential_answer : std::uint8_t {
    issued,       ///< a new credential, stored in the server's outbox
    reused,       ///< the current one still has long enough: stored again (same bytes)
    unknown_key,  ///< the server's inventory does not report this VTEP and key
    refused,      ///< not committed, or no signing key / signature: try again
    full,         ///< the revocation list is full (rotation could not revoke)
};

class credential_issuer {
public:
    /// Proposes to the cell's credential group; empty when not committed.
    using cell_propose = std::function<std::vector<std::byte>(std::vector<std::byte>)>;
    using cell_read = std::function<const credential_state_machine&()>;

    credential_issuer(cell_propose propose, cell_read read, server_group_propose servers,
                      signer& sig, std::function<std::optional<signing_key>()> key,
                      credential_config cfg = {})
        : _propose{std::move(propose)},
          _read{std::move(read)},
          _servers{std::move(servers)},
          _signer{&sig},
          _key{std::move(key)},
          _cfg{cfg} {}

    /// Answers one `credential_request`.
    auto handle(std::uint64_t server, const ak::proto::CredentialRequest& req,
                const std::optional<ak::proto::Inventory>& inventory, std::uint64_t now_s)
        -> credential_answer {
        if (!reported(inventory, req)) {
            return credential_answer::unknown_key;
        }
        const auto key = _key ? _key() : std::nullopt;
        if (!key) {
            return credential_answer::refused;
        }
        vtep_bytes vtep{};
        std::ranges::copy(req.vtep, vtep.begin());
        tunnel_key_bytes pub{};
        std::ranges::copy(req.public_key, pub.begin());
        const auto epoch = static_cast<std::uint16_t>(req.key_epoch);
        for (const auto& had : _read().of_server(server)) {
            if (had._slot == req.slot && had._key_epoch == epoch && had._vtep == vtep &&
                had._public_key == pub && had._not_after > now_s + _cfg._renew_before_s) {
                return store(had) ? credential_answer::reused : credential_answer::refused;
            }
        }
        if (_next == _end) {
            const auto r = run(allocate_serials_command{_cfg._serial_block});
            if (!r || r->_status != credential_status::ok) {
                return credential_answer::refused;
            }
            _next = r->_first;
            _end = r->_end;
        }
        issued_credential c{._serial = _next++,
                            ._server_id = server,
                            ._slot = req.slot,
                            ._key_epoch = epoch,
                            ._modes = ak::proto::tunnel_mode_bit(ak::proto::TunnelMode::wireguard),
                            ._vtep = vtep,
                            ._public_key = pub,
                            ._not_before = now_s,
                            ._not_after = now_s + _cfg._lifetime_s,
                            ._key_id = key->_key_id};
        const auto r = run(record_credential_command{c});
        if (!r) {
            return credential_answer::refused;
        }
        if (r->_status == credential_status::full) {
            return credential_answer::full;
        }
        if (r->_status != credential_status::ok) {
            return credential_answer::refused;
        }
        return store(c) ? credential_answer::issued : credential_answer::refused;
    }

    /// A lost or decommissioned server: every credential revoked.
    auto revoke_server(std::uint64_t server, revoke_reason why)
        -> std::optional<credential_result> {
        return run(revoke_server_command{._server_id = server, ._reason = why});
    }

    auto expire(std::uint64_t now_s) -> void { (void)run(expire_credentials_command{now_s}); }

    /// Signs the list's current version if it is not signed and stores it
    /// in each server's outbox (newest version wins). Returns the servers
    /// it could not reach.
    auto publish_revocations(const std::vector<std::uint64_t>& servers)
        -> std::vector<std::uint64_t> {
        const auto key = _key ? _key() : std::nullopt;
        if (!key) {
            return servers;
        }
        if (!_read().list_signature()) {
            auto bytes = build_revocations(_read(), key->_key_id);
            if (!bytes) {
                return servers;
            }
            const auto signed_len = bytes->size() - k_ed25519_signature_size;
            const auto sig = checked_sign(*_signer, *key, std::span{*bytes}.first(signed_len));
            if (!sig) {
                return servers;
            }
            sign_revocations_command c{._list_version = _read().list_version(),
                                       ._key_id = key->_key_id};
            std::ranges::copy(*sig, c._signature.begin());
            (void)run(c);
        }
        const auto& sm = _read();
        auto bytes = build_revocations(sm, sm.list_key_id());
        std::vector<std::uint64_t> missed;
        if (!bytes || !sm.list_signature()) {
            return servers;
        }
        for (const auto s : servers) {
            if (!store_frame(s, revocations_frame_key(sm.cell_id()),
                             ak::proto::RecordType::credential_revocations, sm.list_version(),
                             sm.list_key_id(), *bytes)) {
                missed.push_back(s);
            }
        }
        return missed;
    }

private:
    cell_propose _propose;
    cell_read _read;
    server_group_propose _servers;
    signer* _signer;
    std::function<std::optional<signing_key>()> _key;
    credential_config _cfg;
    std::uint64_t _next = 0;  ///< this leader's serial block
    std::uint64_t _end = 0;

    auto run(const credential_command& c) -> std::optional<credential_result> {
        const auto b = _propose(encode_command(c));
        if (b.empty()) {
            return std::nullopt;
        }
        try {
            return decode_credential_result(b);
        } catch (const ec2_codec_error&) {
            return std::nullopt;
        }
    }

    /// The request's VTEP and key are the server's, by its own inventory.
    static auto reported(const std::optional<ak::proto::Inventory>& inv,
                         const ak::proto::CredentialRequest& req) -> bool {
        if (!inv) {
            return false;
        }
        const auto wg = ak::proto::tunnel_mode_bit(ak::proto::TunnelMode::wireguard);
        for (std::size_t n = 0; n < inv->vteps.size() && n < inv->tunnels.size(); ++n) {
            if (std::ranges::equal(inv->vteps[n], req.vtep)) {
                const auto& t = inv->tunnels[n];
                return (t.modes & wg) != 0 && t.public_key == req.public_key;
            }
        }
        return false;
    }

    auto store(const issued_credential& c) -> bool {
        const auto key = _key ? _key() : std::nullopt;
        if (!key || key->_key_id != c._key_id) {
            return false;  // signed by a key no longer in use: issue anew
        }
        auto bytes = ak::proto::encode_vtep_credential(build_vtep_credential(c, _read().cell_id()));
        if (!bytes) {
            return false;
        }
        auto signed_frame = sign_frame(*_signer, *key, std::move(*bytes));
        if (!signed_frame) {
            return false;
        }
        return store_frame(c._server_id, credential_frame_key(c._slot),
                           ak::proto::RecordType::vtep_credential, c._serial, c._key_id,
                           std::move(*signed_frame));
    }

    auto store_frame(std::uint64_t server, std::string key, ak::proto::RecordType type,
                     std::uint64_t version, std::uint16_t key_id, std::vector<std::byte> payload)
        -> bool {
        const auto r = _servers(server, encode_command(server_command{store_frame_command{
                                            ._server_id = server,
                                            ._key = std::move(key),
                                            ._type = static_cast<std::uint16_t>(type),
                                            ._version = version,
                                            ._key_id = key_id,
                                            ._payload = std::move(payload)}}));
        if (!r) {
            return false;
        }
        const auto st = decode_server_result(*r)._status;
        return st == server_group_status::ok;
    }
};

}  // namespace kythira::ec2
