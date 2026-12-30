// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_signer.hpp
/// @brief Signing for the controller: the signing key table, signers over
///        KMS or the virtual HSM, envelope and frame signing, and the outbox
///        step that signs recorded commands
///        (`.kiro/specs/ec2-compatible-api/` task 6, design "Only the data
///        layer signs, and signs before it sends", Requirements 5.5 and
///        6.1-6.4).
///
/// ### Where keys live
///
/// The private halves never enter this module (Requirement 6.1): a key is
/// a reference to a Kythira KMS key (`ECC_NIST_EDWARDS25519`, `Sign` with
/// `ED25519_SHA_512` over the raw message) or a virtual HSM object, and a
/// `remote_signer` calls out through a function the daemon wires to its
/// KMS or HSM client. The key table, which the catalog group holds, keeps
/// only each key's `key_id`, public key, backend and reference. Every
/// signature that comes back is checked against the table's public key
/// before anything is committed, so a misrouted key or a faulty backend
/// cannot put a bad envelope in an outbox. `local_signer` holds raw
/// secrets and exists for tests and the simulated backend only.
///
/// ### Rotation (Requirement 6.2)
///
/// 1. `add_signing_key`: the new key, verify-only. The operator configures
///    hull and helm on every server to accept it (antikythera
///    `AK_HULL_CONTROLLER_KEYS`, helm's `controller-keys`, or a cell key
///    certificate).
/// 2. `use_signing_key`: signing moves to it; the old key stays verify-only.
/// 3. `retire_signing_key`: only once every server that is not lost has
///    accepted a command signed by the signing key (the server group's
///    `_accepted_keys`, from command outcomes), which `retire_ready`
///    checks; the command carries how many servers were checked, for the
///    record. A retired key_id is never used again.
///
/// ### Signing an outbox command
///
/// `sign_pending` runs on the server group's leader after
/// `record_command` committed: for each recorded command not signed yet,
/// in sequence order, it builds the slot image with antikythera's encoder,
/// has the signing key sign bytes `[0x00, 0xC0)`, checks the signature and
/// commits the envelope with `store_envelope`. A leader change between the
/// two commits leaves a recorded command without an envelope; the next
/// leader's `sign_pending` signs the same command again, and Ed25519 is
/// deterministic, so the bytes match.
///
/// Fleet nodes get no signer at all (Requirement 6.4): `fleet_backend`
/// only relays what the outbox holds.
///
/// Built only under `KYTHIRA_EC2_FLEET`.

#include <kythira/ec2/ec2_codec.hpp>
#include <kythira/ec2/ec2_ed25519.hpp>
#include <kythira/ec2/ec2_fleet.hpp>
#include <kythira/ec2/ec2_server_group.hpp>

#include "helm/mailbox.hpp"
#include "proto/envelope.hpp"
#include "proto/host_lifecycle.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <variant>
#include <vector>

namespace kythira::ec2 {

// ---- the key table --------------------------------------------------------

enum class key_backend : std::uint8_t {
    kms = 1,    ///< Kythira KMS, `ECC_NIST_EDWARDS25519`
    hsm = 2,    ///< the virtual HSM (PKCS#11 `CKM_EDDSA`)
    local = 3,  ///< a raw secret in memory: tests and the simulated backend only
};

enum class key_state : std::uint8_t {
    verify_only = 1,
    signing = 2,
    retired = 3,
};

struct signing_key {
    std::uint16_t _key_id = 0;
    ed25519_public _public{};
    key_backend _backend = key_backend::kms;
    std::string _ref{};  ///< KMS key ARN or id, or HSM object label
    key_state _state = key_state::verify_only;
    friend auto operator==(const signing_key&, const signing_key&) -> bool = default;
};

struct add_signing_key_command {
    std::uint16_t _key_id = 0;
    ed25519_public _public{};
    key_backend _backend = key_backend::kms;
    std::string _ref{};
};
struct use_signing_key_command {
    std::uint16_t _key_id = 0;
};
struct retire_signing_key_command {
    std::uint16_t _key_id = 0;
    std::uint32_t _servers_checked = 0;  ///< how many servers had accepted the signing key
};

using key_table_command =
    std::variant<add_signing_key_command, use_signing_key_command, retire_signing_key_command>;

enum class key_table_status : std::uint8_t {
    ok,
    invalid,      ///< does not decode, key_id 0, an empty reference
    exists,       ///< that key_id is (or was) in the table
    unknown_key,  ///< no such key_id
    retired,      ///< the key is retired
    in_use,       ///< the signing key cannot be retired
};
inline constexpr std::uint8_t k_max_key_table_status =
    static_cast<std::uint8_t>(key_table_status::in_use);

inline constexpr std::uint8_t k_key_table_command_version = 1;
inline constexpr std::uint8_t k_key_table_snapshot_version = 1;

[[nodiscard]] inline auto encode_command(const key_table_command& c) -> std::vector<std::byte> {
    codec::writer w;
    w.u8(k_key_table_command_version).u8(static_cast<std::uint8_t>(c.index()));
    std::visit(
        [&w](const auto& v) {
            using T = std::decay_t<decltype(v)>;
            if constexpr (std::is_same_v<T, add_signing_key_command>) {
                w.u16(v._key_id).raw(v._public).u8(static_cast<std::uint8_t>(v._backend));
                w.str(v._ref);
            } else if constexpr (std::is_same_v<T, use_signing_key_command>) {
                w.u16(v._key_id);
            } else {
                w.u16(v._key_id).u32(v._servers_checked);
            }
        },
        c);
    return w.take();
}

[[nodiscard]] inline auto decode_key_table_command(std::span<const std::byte> bytes)
    -> key_table_command {
    codec::reader r(bytes);
    if (r.u8() != k_key_table_command_version) {
        throw ec2_codec_error("ec2 codec: unknown key table command version");
    }
    key_table_command out;
    switch (r.u8()) {
        case 0: {
            add_signing_key_command c;
            c._key_id = r.u16();
            std::ranges::copy(r.take(c._public.size()), c._public.begin());
            c._backend = r.enumeration<key_backend>(static_cast<std::uint8_t>(key_backend::local));
            c._ref = r.str();
            out = std::move(c);
            break;
        }
        case 1:
            out = use_signing_key_command{._key_id = r.u16()};
            break;
        case 2: {
            retire_signing_key_command c;
            c._key_id = r.u16();
            c._servers_checked = r.u32();
            out = c;
            break;
        }
        default:
            throw ec2_codec_error("ec2 codec: unknown key table command");
    }
    r.expect_end("key table command");
    return out;
}

/// The signing key table, held by the catalog group (design
/// "Partitioning"), in the module's state machine shape.
class key_table_state_machine {
public:
    auto apply(const std::vector<std::byte>& command, std::uint64_t index)
        -> std::vector<std::byte> {
        _last_applied = index;
        key_table_status st = key_table_status::invalid;
        try {
            const auto c = decode_key_table_command(command);
            st = std::visit([this](const auto& v) { return apply_one(v); }, c);
        } catch (const ec2_codec_error&) {
            st = key_table_status::invalid;
        }
        codec::writer w;
        w.u8(static_cast<std::uint8_t>(st));
        return w.take();
    }

    [[nodiscard]] static auto decode_result(std::span<const std::byte> bytes) -> key_table_status {
        codec::reader r(bytes);
        const auto st = r.enumeration<key_table_status>(k_max_key_table_status);
        r.expect_end("key table result");
        return st;
    }

    [[nodiscard]] auto get_state() const -> std::vector<std::byte> {
        codec::writer w;
        w.u8(k_key_table_snapshot_version).u32(static_cast<std::uint32_t>(_keys.size()));
        for (const auto& [id, k] : _keys) {
            w.u16(id).raw(k._public).u8(static_cast<std::uint8_t>(k._backend)).str(k._ref);
            w.u8(static_cast<std::uint8_t>(k._state));
        }
        return w.take();
    }

    auto restore_from_snapshot(const std::vector<std::byte>& data, std::uint64_t index) -> void {
        codec::reader r(data);
        if (r.u8() != k_key_table_snapshot_version) {
            throw ec2_codec_error("ec2 codec: unknown key table snapshot version");
        }
        std::map<std::uint16_t, signing_key> keys;
        for (auto n = r.count(40); n > 0; --n) {
            signing_key k;
            k._key_id = r.u16();
            std::ranges::copy(r.take(k._public.size()), k._public.begin());
            k._backend = r.enumeration<key_backend>(static_cast<std::uint8_t>(key_backend::local));
            k._ref = r.str();
            k._state = r.enumeration<key_state>(static_cast<std::uint8_t>(key_state::retired));
            keys[k._key_id] = std::move(k);
        }
        r.expect_end("key table snapshot");
        _keys = std::move(keys);
        _last_applied = index;
    }

    [[nodiscard]] auto last_applied_index() const noexcept -> std::uint64_t {
        return _last_applied;
    }

    /// The key that signs now, if one was chosen.
    [[nodiscard]] auto signing() const -> std::optional<signing_key> {
        for (const auto& [id, k] : _keys) {
            if (k._state == key_state::signing) {
                return k;
            }
        }
        return std::nullopt;
    }

    /// Every key hull and helm should accept: all but the retired ones.
    [[nodiscard]] auto verifying_keys() const -> std::map<std::uint16_t, ed25519_public> {
        std::map<std::uint16_t, ed25519_public> out;
        for (const auto& [id, k] : _keys) {
            if (k._state != key_state::retired) {
                out[id] = k._public;
            }
        }
        return out;
    }

    [[nodiscard]] auto keys() const -> const std::map<std::uint16_t, signing_key>& { return _keys; }

private:
    auto apply_one(const add_signing_key_command& c) -> key_table_status {
        if (c._key_id == 0 || c._ref.empty()) {
            return key_table_status::invalid;
        }
        if (_keys.contains(c._key_id)) {
            return key_table_status::exists;  // retired ids are never reused either
        }
        _keys[c._key_id] = signing_key{._key_id = c._key_id,
                                       ._public = c._public,
                                       ._backend = c._backend,
                                       ._ref = c._ref,
                                       ._state = key_state::verify_only};
        return key_table_status::ok;
    }

    auto apply_one(const use_signing_key_command& c) -> key_table_status {
        const auto it = _keys.find(c._key_id);
        if (it == _keys.end()) {
            return key_table_status::unknown_key;
        }
        if (it->second._state == key_state::retired) {
            return key_table_status::retired;
        }
        for (auto& [id, k] : _keys) {
            if (k._state == key_state::signing) {
                k._state = key_state::verify_only;
            }
        }
        it->second._state = key_state::signing;
        return key_table_status::ok;
    }

    auto apply_one(const retire_signing_key_command& c) -> key_table_status {
        const auto it = _keys.find(c._key_id);
        if (it == _keys.end()) {
            return key_table_status::unknown_key;
        }
        if (it->second._state == key_state::signing) {
            return key_table_status::in_use;
        }
        it->second._state = key_state::retired;
        return key_table_status::ok;
    }

    std::map<std::uint16_t, signing_key> _keys{};
    std::uint64_t _last_applied = 0;
};

/// Rotation step 3's check: whether every server not lost has accepted a
/// command signed by `signing_key_id`. `servers` are the records of every
/// server group.
[[nodiscard]] inline auto retire_ready(std::uint16_t signing_key_id,
                                       const std::vector<server_record>& servers) -> bool {
    return std::ranges::all_of(servers, [signing_key_id](const server_record& s) {
        return s._status == server_status::lost || s._accepted_keys.contains(signing_key_id);
    });
}

// ---- signers ----------------------------------------------------------------

/// Produces an Ed25519 signature with a key from the table.
class signer {
public:
    signer() = default;
    signer(const signer&) = delete;
    auto operator=(const signer&) -> signer& = delete;
    signer(signer&&) = delete;
    auto operator=(signer&&) -> signer& = delete;
    virtual ~signer() = default;

    /// The signature of `message` under `key`, or nullopt when the backend
    /// refused or failed.
    [[nodiscard]] virtual auto sign(const signing_key& key, std::span<const std::byte> message)
        -> std::optional<ed25519_signature> = 0;
};

/// KMS `Sign` (KeyId = ref, MessageType RAW, SigningAlgorithm
/// ED25519_SHA_512) or the HSM's `C_Sign` with `CKM_EDDSA`; returns the
/// raw 64-byte signature, or nullopt.
using remote_sign_fn = std::function<std::optional<std::vector<std::byte>>(
    key_backend backend, const std::string& ref, std::span<const std::byte> message)>;

/// Signs through KMS or the HSM; the private key never enters the process.
class remote_signer final : public signer {
public:
    explicit remote_signer(remote_sign_fn fn) : _fn{std::move(fn)} {}

    [[nodiscard]] auto sign(const signing_key& key, std::span<const std::byte> message)
        -> std::optional<ed25519_signature> override {
        if (key._backend == key_backend::local || !_fn) {
            return std::nullopt;
        }
        const auto raw = _fn(key._backend, key._ref, message);
        if (!raw || raw->size() != k_ed25519_signature_size) {
            return std::nullopt;
        }
        ed25519_signature sig{};
        std::ranges::copy(*raw, sig.begin());
        return sig;
    }

private:
    remote_sign_fn _fn;
};

/// Raw secrets in memory, by reference: tests and the simulated backend
/// only (Requirement 6.1 forbids it anywhere else).
class local_signer final : public signer {
public:
    auto add(std::string ref, const ed25519_secret& secret) -> bool {
        auto k = ed25519_key::from_secret(secret);
        if (!k) {
            return false;
        }
        _keys.insert_or_assign(std::move(ref), std::move(*k));
        return true;
    }

    [[nodiscard]] auto sign(const signing_key& key, std::span<const std::byte> message)
        -> std::optional<ed25519_signature> override {
        if (key._backend != key_backend::local) {
            return std::nullopt;
        }
        const auto it = _keys.find(key._ref);
        if (it == _keys.end()) {
            return std::nullopt;
        }
        return it->second.sign(message);
    }

private:
    std::map<std::string, ed25519_key> _keys{};
};

/// Signs and checks the result against the table's public key: whatever
/// the backend returned, nothing unverifiable goes further.
[[nodiscard]] inline auto checked_sign(signer& s, const signing_key& key,
                                       std::span<const std::byte> message)
    -> std::optional<ed25519_signature> {
    if (key._state == key_state::retired) {
        return std::nullopt;
    }
    auto sig = s.sign(key, message);
    if (!sig || !ed25519_verify(key._public, message, *sig)) {
        return std::nullopt;
    }
    return sig;
}

// ---- envelopes and frames -----------------------------------------------------

/// The `HostPower` frame for host power order `seq` of `server` (task
/// 16b), signed by `key` over `[0x00, 0x20)` as helm verifies it.
[[nodiscard]] inline auto sign_host_power(signer& s, const signing_key& key, std::uint64_t server,
                                          std::uint64_t seq, const outbox_command& c)
    -> std::optional<std::vector<std::byte>> {
    namespace p = ak::proto;
    const auto order = decode_host_power_body(c._body);
    if (!order) {
        return std::nullopt;
    }
    auto frame = p::encode_host_power({.key_id = key._key_id,
                                       .server_id = server,
                                       .seq = seq,
                                       .action = order->first,
                                       .force = order->second});
    if (!frame) {
        return std::nullopt;
    }
    const auto sig = checked_sign(s, key, p::host_lifecycle_signed_bytes(*frame));
    if (!sig) {
        return std::nullopt;
    }
    p::set_host_lifecycle_signature(*frame, *sig);
    return std::move(*frame);
}

/// The envelope for command `seq` of `server`, signed by `key`: the slot
/// image from antikythera's encoder, signed over `[0x00, 0xC0)`. A host
/// power order gets its `HostPower` frame instead (`sign_host_power`).
[[nodiscard]] inline auto sign_envelope(signer& s, const signing_key& key, std::uint64_t server,
                                        std::uint64_t seq, const outbox_command& c)
    -> std::optional<std::vector<std::byte>> {
    namespace mb = ak::helm::mailbox;
    if (c._type == k_host_power_command) {
        return sign_host_power(s, key, server, seq, c);
    }
    if (c._body.size() > mb::max_body) {
        return std::nullopt;
    }
    const mb::Header h{.type = static_cast<mb::Type>(c._type),
                       .seq = seq,
                       .body_len = static_cast<std::uint16_t>(c._body.size()),
                       .key_id = key._key_id,
                       .server_id = server};
    const std::array<std::byte, mb::signature_size> blank{};
    auto slot = mb::encode(h, c._body, blank);
    if (!slot) {
        return std::nullopt;
    }
    const auto sig =
        checked_sign(s, key, std::span<const std::byte>{*slot}.first<mb::signature_offset>());
    if (!sig) {
        return std::nullopt;
    }
    std::ranges::copy(*sig, slot->begin() + mb::signature_offset);
    auto env =
        ak::proto::encode_envelope({.server_id = server, .key_id = key._key_id, .slot = *slot});
    if (!env) {
        return std::nullopt;
    }
    return std::vector<std::byte>(env->begin(), env->end());
}

/// Offset of `key_id` (u16, little-endian) in every signed antikythera
/// frame (`MapUpdate`, `VpcConfig`, `GroupPolicy`, `SecurityPolicy`,
/// `TunnelPeers`, `ReplicaConfig`, ...), after magic and version.
inline constexpr std::size_t k_frame_key_id_offset = 6;

/// Offset of `key_id` in a `ReplicaConfig`, whose magic is eight bytes.
inline constexpr std::size_t k_replica_config_key_id_offset = 0x0A;

/// Offset of `key_id` in a khold `VolumeLayout`, whose magic is eight bytes
/// too.
inline constexpr std::size_t k_volume_layout_key_id_offset = 0x0A;

/// Signs an encoded frame in place: the frame names `key` at
/// `key_id_offset` (6 for every frame with a four-byte magic) and ends with
/// a blank 64-byte signature over every byte before it.
[[nodiscard]] inline auto sign_frame(signer& s, const signing_key& key,
                                     std::vector<std::byte> frame,
                                     std::size_t key_id_offset = k_frame_key_id_offset)
    -> std::optional<std::vector<std::byte>> {
    if (frame.size() < key_id_offset + 2 + k_ed25519_signature_size) {
        return std::nullopt;
    }
    const auto named =
        static_cast<std::uint16_t>(std::to_integer<unsigned>(frame[key_id_offset]) |
                                   (std::to_integer<unsigned>(frame[key_id_offset + 1]) << 8U));
    if (named != key._key_id) {
        return std::nullopt;
    }
    const auto signed_len = frame.size() - k_ed25519_signature_size;
    const auto sig = checked_sign(s, key, std::span<const std::byte>{frame}.first(signed_len));
    if (!sig) {
        return std::nullopt;
    }
    std::ranges::copy(*sig, frame.begin() + static_cast<std::ptrdiff_t>(signed_len));
    return frame;
}

// ---- the outbox step ------------------------------------------------------------

/// Signs every recorded, unsigned command of `server` in sequence order and
/// commits each envelope. Stops at the first failure (a later envelope
/// before an earlier one would make the earlier stale on hull). Returns how
/// many envelopes were committed.
inline auto sign_pending(signer& s, const signing_key& key, const server_record& server,
                         const server_group_propose& propose) -> std::size_t {
    // A copy: on an in-process group each commit changes `server`.
    const auto commands = server._commands;
    std::size_t committed = 0;
    for (const auto& [seq, c] : commands) {
        if (!c._envelope.empty()) {
            continue;
        }
        auto env = sign_envelope(s, key, server._server_id, seq, c);
        if (!env) {
            break;
        }
        const auto r =
            propose(server._server_id,
                    encode_command(store_envelope_command{._server_id = server._server_id,
                                                          ._seq = seq,
                                                          ._key_id = key._key_id,
                                                          ._envelope = std::move(*env)}));
        if (!r || decode_server_result(*r)._status != server_group_status::ok) {
            break;
        }
        ++committed;
    }
    return committed;
}

}  // namespace kythira::ec2
