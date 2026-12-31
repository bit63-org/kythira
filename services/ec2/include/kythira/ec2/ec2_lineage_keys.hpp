// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_lineage_keys.hpp
/// @brief Per-lineage KMS keys for network volumes
///        (`.kiro/specs/ec2-compatible-api/` task 11, Requirement 10.1,
///        10.2, 10.4 and 10.5; design "Keys: the controller never sees a
///        data key").
///
/// A lineage is a volume and everything later restored or copied from it
/// (one key, one data key, many volumes). For each one:
///
/// ```
/// provision:  L  = CreateKey (non-exportable, EC2 service principal only)
///             W  = GenerateDataKeyWithoutPlaintext(L, context)
///             [tenant key T: grant on T for the EC2 principal,
///              W' = Encrypt(T, W, context)]          stored: W, or W'
/// volume_key: [W = Decrypt(T, W', context) under the grant]
///             frame = Decrypt(L, W, context, Recipient = helm's X25519
///                     key, aad = the attachment's fields)
/// retire:     RetireGrant(T), ScheduleKeyDeletion(L, shortest window)
/// ```
///
/// The controller only ever holds KMS ciphertexts: `W` is one, so peeling
/// the tenant layer gives it nothing usable, and the VolumeKey leaves KMS
/// sealed to one helm for one attachment generation. When a tenant key
/// is present, only `W'` is kept, so disabling `T` or revoking the grant
/// makes every later attach of the lineage fail, as EBS does.
///
/// ### Committed intent, then the calls
///
/// `CreateKey` takes no client token. `provision` first commits the
/// lineage as `provisioning`, then calls KMS, then commits the result as
/// `ready`. A retry of a provisioning lineage calls KMS again; a key left
/// by a lost answer carries the lineage in its description
/// (`k_key_description_prefix`), so an operator sweep can find and
/// schedule it. Retiring commits `retiring` before the KMS calls and
/// `retired` after, so a sweep after a lost answer finishes the job;
/// `ScheduleKeyDeletion` of a key already pending deletion counts as done.
///
/// A lineage is in use while any of its volumes is not deleted or any of
/// its snapshots (task 12) is still held, a deleted one until its backend
/// swept the data (`volume_record_state_machine::lineage_in_use`).
///
/// Error codes for KMS failures are this module's choice for task 19 to
/// confirm: a missing, disabled or refused tenant key answers
/// `InvalidKMSKey.InvalidState` (EBS's state reason for the same case).

#include <kythira/ec2/ec2_codec.hpp>

#include <raft/aws_ec2_protocol.hpp>
#include <raft/aws_request_authorizer.hpp>

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace kythira::ec2 {

/// Why a KMS call failed.
enum class kms_failure : std::uint8_t {
    not_found,      ///< NotFoundException
    disabled,       ///< DisabledException, KMSInvalidStateException
    access_denied,  ///< AccessDeniedException, an invalid or retired grant
    unavailable,    ///< anything a retry may fix
};

template<class T> struct kms_result {
    std::variant<T, kms_failure> _v;
    kms_result(T v) : _v(std::move(v)) {}  // NOLINT(google-explicit-constructor)
    kms_result(kms_failure f) : _v(f) {}   // NOLINT(google-explicit-constructor)
    [[nodiscard]] explicit operator bool() const { return _v.index() == 0; }
    [[nodiscard]] auto operator*() const -> const T& { return std::get<0>(_v); }
    [[nodiscard]] auto failure() const -> kms_failure { return std::get<1>(_v); }
};

using kms_bytes = std::vector<std::byte>;
using kms_context = std::map<std::string, std::string, std::less<>>;

/// The Kythira KMS calls the controller makes, as the EC2 service
/// principal. `key` arguments are ARNs.
class kms_client {
public:
    kms_client() = default;
    kms_client(const kms_client&) = delete;
    kms_client(kms_client&&) = delete;
    auto operator=(const kms_client&) -> kms_client& = delete;
    auto operator=(kms_client&&) -> kms_client& = delete;
    virtual ~kms_client() = default;

    /// A symmetric, non-exportable key whose policy admits only the EC2
    /// service principal. Answers its ARN.
    virtual auto create_key(std::string_view description) -> kms_result<std::string> = 0;
    virtual auto generate_data_key_without_plaintext(std::string_view key,
                                                     const kms_context& context)
        -> kms_result<kms_bytes> = 0;
    /// A grant on the tenant's key for the EC2 principal to Encrypt and
    /// Decrypt under `context`, made with the rights of `caller`, the
    /// principal whose CreateVolume asked for the key (EBS's grant).
    /// Answers the grant ID.
    virtual auto create_grant(std::string_view key, const aws_auth::principal_context& caller,
                              const kms_context& context) -> kms_result<std::string> = 0;
    virtual auto encrypt(std::string_view key, std::span<const std::byte> plaintext,
                         const kms_context& context) -> kms_result<kms_bytes> = 0;
    virtual auto decrypt(std::string_view key, std::span<const std::byte> ciphertext,
                         const kms_context& context) -> kms_result<kms_bytes> = 0;
    /// Decrypt with the Kythira recipient extension (task 8): the data
    /// key sealed with HPKE to `recipient` (X25519) with `aad`.
    virtual auto decrypt_for_recipient(std::string_view key, std::span<const std::byte> ciphertext,
                                       const kms_context& context,
                                       std::span<const std::byte> recipient,
                                       std::span<const std::byte> aad) -> kms_result<kms_bytes> = 0;
    /// Retiring a grant that is already gone succeeds.
    virtual auto retire_grant(std::string_view key, std::string_view grant_id)
        -> kms_result<bool> = 0;
    /// Scheduling a key already pending deletion succeeds.
    virtual auto schedule_key_deletion(std::string_view key, std::uint32_t days)
        -> kms_result<bool> = 0;
};

inline constexpr std::string_view k_key_description_prefix = "kythira ec2 volume lineage ";

enum class lineage_state : std::uint8_t {
    provisioning,
    ready,
    retiring,
    retired
};

struct lineage_record {
    std::uint64_t _id = 0;
    std::string _account{};
    std::string _tenant_key{};  ///< ARN, empty for the AWS managed key
    lineage_state _state = lineage_state::provisioning;
    std::string _key{};    ///< L's ARN
    kms_bytes _wrapped{};  ///< W, or W' under the tenant key
    std::string _grant{};  ///< the grant on the tenant key
    friend auto operator==(const lineage_record&, const lineage_record&) -> bool = default;
};

struct put_lineage_command {
    lineage_record _record{};  ///< state provisioning
};
struct lineage_ready_command {
    std::string _account{};
    std::uint64_t _id = 0;
    std::string _key{};
    kms_bytes _wrapped{};
    std::string _grant{};
};
struct lineage_state_command {
    std::string _account{};
    std::uint64_t _id = 0;
    lineage_state _state = lineage_state::retiring;  ///< retiring or retired
};

/// The lineage commands' result: 0 applied, 1 unknown, 2 duplicate (a
/// retried put, or a ready that is already ready), 3 invalid, 4 refused
/// (out of order: ready after retiring, retired before retiring).
enum class lineage_status : std::uint8_t {
    ok,
    unknown,
    duplicate,
    invalid,
    refused
};

namespace lineage_codec {

inline auto put(codec::writer& w, const lineage_record& l) -> void {
    w.u64(l._id).str(l._account).str(l._tenant_key).u8(static_cast<std::uint8_t>(l._state));
    w.str(l._key).bytes(l._wrapped).str(l._grant);
}

inline auto get(codec::reader& r) -> lineage_record {
    lineage_record l;
    l._id = r.u64();
    l._account = r.str();
    l._tenant_key = r.str();
    const auto st = r.u8();
    if (st > static_cast<std::uint8_t>(lineage_state::retired)) {
        throw ec2_codec_error("ec2 codec: unknown lineage state");
    }
    l._state = static_cast<lineage_state>(st);
    l._key = r.str();
    l._wrapped = r.bytes();
    l._grant = r.str();
    return l;
}

}  // namespace lineage_codec

/// The lineage half of the volume-record group's state machine.
class lineage_table {
public:
    auto apply(const put_lineage_command& c) -> lineage_status {
        const auto& l = c._record;
        if (l._id == 0 || l._account.empty() || l._state != lineage_state::provisioning) {
            return lineage_status::invalid;
        }
        if (const auto it = _lineages.find(l._id); it != _lineages.end()) {
            return it->second._account == l._account ? lineage_status::duplicate
                                                     : lineage_status::invalid;
        }
        _lineages.emplace(l._id, l);
        return lineage_status::ok;
    }
    auto apply(const lineage_ready_command& c) -> lineage_status {
        auto* l = mutable_find(c._account, c._id);
        if (l == nullptr) {
            return lineage_status::unknown;
        }
        if (l->_state == lineage_state::ready) {
            return lineage_status::duplicate;
        }
        if (l->_state != lineage_state::provisioning || c._key.empty() || c._wrapped.empty()) {
            return lineage_status::refused;
        }
        l->_state = lineage_state::ready;
        l->_key = c._key;
        l->_wrapped = c._wrapped;
        l->_grant = c._grant;
        return lineage_status::ok;
    }
    auto apply(const lineage_state_command& c) -> lineage_status {
        auto* l = mutable_find(c._account, c._id);
        if (l == nullptr) {
            return lineage_status::unknown;
        }
        if (l->_state == c._state) {
            return lineage_status::duplicate;
        }
        if (c._state == lineage_state::retiring && l->_state != lineage_state::retired) {
            l->_state = lineage_state::retiring;
            return lineage_status::ok;
        }
        if (c._state == lineage_state::retired && l->_state == lineage_state::retiring) {
            l->_state = lineage_state::retired;
            l->_wrapped.clear();  // unreadable once L is gone; nothing to keep
            return lineage_status::ok;
        }
        return lineage_status::refused;
    }

    [[nodiscard]] auto find(std::string_view account, std::uint64_t id) const
        -> const lineage_record* {
        const auto it = _lineages.find(id);
        return it == _lineages.end() || it->second._account != account ? nullptr : &it->second;
    }
    [[nodiscard]] auto all() const -> const std::map<std::uint64_t, lineage_record>& {
        return _lineages;
    }

    auto put(codec::writer& w) const -> void {
        w.u32(static_cast<std::uint32_t>(_lineages.size()));
        for (const auto& [_, l] : _lineages) {
            lineage_codec::put(w, l);
        }
    }
    auto get(codec::reader& r) -> void {
        std::map<std::uint64_t, lineage_record> out;
        const auto n = r.count(16);
        for (std::uint32_t i = 0; i < n; ++i) {
            auto l = lineage_codec::get(r);
            const auto id = l._id;
            if (id == 0 || !out.emplace(id, std::move(l)).second) {
                throw ec2_codec_error("ec2 codec: bad lineage ID in snapshot");
            }
        }
        _lineages = std::move(out);
    }

private:
    auto mutable_find(std::string_view account, std::uint64_t id) -> lineage_record* {
        const auto it = _lineages.find(id);
        return it == _lineages.end() || it->second._account != account ? nullptr : &it->second;
    }

    std::map<std::uint64_t, lineage_record> _lineages;
};

/// The volume-record group, as the lineage keys reach it.
class lineage_store {
public:
    lineage_store() = default;
    lineage_store(const lineage_store&) = delete;
    lineage_store(lineage_store&&) = delete;
    auto operator=(const lineage_store&) -> lineage_store& = delete;
    auto operator=(lineage_store&&) -> lineage_store& = delete;
    virtual ~lineage_store() = default;

    using lineage_command =
        std::variant<put_lineage_command, lineage_ready_command, lineage_state_command>;
    virtual auto submit_lineage(const lineage_command& c) -> std::optional<lineage_status> = 0;
    [[nodiscard]] virtual auto lineage(std::string_view account, std::uint64_t id) const
        -> std::optional<lineage_record> = 0;
};

struct lineage_keys_config {
    /// The shortest deletion window the KMS module allows (KMS's 7).
    std::uint32_t _deletion_days = 7;
    /// The AWS managed key's alias: a volume under it has no tenant layer.
    std::string _managed_alias_suffix = ":alias/aws/ebs";
};

class lineage_keys {
public:
    lineage_keys(lineage_store& store, kms_client& kms, lineage_keys_config config = {})
        : _store(store), _kms(kms), _config(std::move(config)) {}

    /// The encryption context every call of a lineage uses.
    [[nodiscard]] static auto context(std::string_view account, std::uint64_t lineage)
        -> kms_context {
        return {{"kythira:ec2:account", std::string(account)},
                {"kythira:ec2:lineage", std::to_string(lineage)}};
    }

    [[nodiscard]] auto tenant_key(std::string_view kms_key) const -> std::string {
        const auto& s = _config._managed_alias_suffix;
        return kms_key.ends_with(s) ? std::string{} : std::string(kms_key);
    }

    /// Gives `lineage` its key and wrapped data key (once; a ready
    /// lineage answers at once). `kms_key` is the volume's KmsKeyId ARN;
    /// `caller` creates the grant on it.
    auto provision(std::string_view account, std::uint64_t lineage, std::string_view kms_key,
                   const aws_auth::principal_context& caller) -> std::optional<aws_ec2::error> {
        auto existing = _store.lineage(account, lineage);
        if (!existing) {
            lineage_record l;
            l._id = lineage;
            l._account = std::string(account);
            l._tenant_key = tenant_key(kms_key);
            const auto r = _store.submit_lineage(put_lineage_command{l});
            if (!r || (*r != lineage_status::ok && *r != lineage_status::duplicate)) {
                return unavailable();
            }
            existing = _store.lineage(account, lineage);
            if (!existing) {
                return unavailable();
            }
        }
        if (existing->_state == lineage_state::ready) {
            return std::nullopt;
        }
        if (existing->_state != lineage_state::provisioning) {
            return aws_ec2::make_error(aws_ec2::codes::internal_error,
                                       "The volume's lineage key has been retired.");
        }
        const auto ctx = context(account, lineage);
        const auto key =
            _kms.create_key(std::string(k_key_description_prefix) + std::to_string(lineage));
        if (!key) {
            return failed(key.failure());
        }
        auto wrapped = _kms.generate_data_key_without_plaintext(*key, ctx);
        if (!wrapped) {
            return failed(wrapped.failure());
        }
        kms_bytes stored = *wrapped;
        std::string grant;
        if (!existing->_tenant_key.empty()) {
            const auto g = _kms.create_grant(existing->_tenant_key, caller, ctx);
            if (!g) {
                return failed(g.failure());
            }
            grant = *g;
            const auto outer = _kms.encrypt(existing->_tenant_key, *wrapped, ctx);
            if (!outer) {
                return failed(outer.failure());
            }
            stored = *outer;
        }
        const auto r = _store.submit_lineage(lineage_ready_command{
            std::string(account), lineage, *key, std::move(stored), std::move(grant)});
        if (!r || (*r != lineage_status::ok && *r != lineage_status::duplicate)) {
            return unavailable();
        }
        return std::nullopt;
    }

    /// The VolumeKey frame body for one attachment: the data key sealed by
    /// KMS to `recipient` with `aad` (server, volume, attachment,
    /// generation, as the frame carries them).
    auto volume_key(std::string_view account, std::uint64_t lineage,
                    std::span<const std::byte> recipient, std::span<const std::byte> aad)
        -> std::variant<kms_bytes, aws_ec2::error> {
        const auto l = _store.lineage(account, lineage);
        if (!l || l->_state != lineage_state::ready) {
            return aws_ec2::make_error(aws_ec2::codes::internal_error,
                                       "The volume's lineage key is not ready.");
        }
        const auto ctx = context(account, lineage);
        kms_bytes inner = l->_wrapped;
        if (!l->_tenant_key.empty()) {
            auto opened = _kms.decrypt(l->_tenant_key, l->_wrapped, ctx);
            if (!opened) {
                return failed(opened.failure());
            }
            inner = *opened;
        }
        auto frame = _kms.decrypt_for_recipient(l->_key, inner, ctx, recipient, aad);
        if (!frame) {
            return failed(frame.failure());
        }
        return *frame;
    }

    /// Retires an unused lineage: the grant, then L's deletion. Safe to
    /// repeat; false while KMS cannot be reached (a later sweep retries).
    auto retire(std::string_view account, std::uint64_t lineage) -> bool {
        auto l = _store.lineage(account, lineage);
        if (!l || l->_state == lineage_state::retired) {
            return true;
        }
        if (l->_state != lineage_state::retiring) {
            const auto r = _store.submit_lineage(
                lineage_state_command{std::string(account), lineage, lineage_state::retiring});
            if (!r || (*r != lineage_status::ok && *r != lineage_status::duplicate)) {
                return false;
            }
        }
        if (!l->_grant.empty()) {
            const auto g = _kms.retire_grant(l->_tenant_key, l->_grant);
            if (!g && g.failure() == kms_failure::unavailable) {
                return false;
            }
        }
        if (!l->_key.empty()) {
            const auto d = _kms.schedule_key_deletion(l->_key, _config._deletion_days);
            if (!d && d.failure() != kms_failure::not_found) {
                return false;
            }
        }
        const auto r = _store.submit_lineage(
            lineage_state_command{std::string(account), lineage, lineage_state::retired});
        return r && (*r == lineage_status::ok || *r == lineage_status::duplicate);
    }

    [[nodiscard]] static auto failed(kms_failure f) -> aws_ec2::error {
        if (f == kms_failure::unavailable) {
            return unavailable();
        }
        return aws_ec2::make_error("InvalidKMSKey.InvalidState",
                                   "The KMS key provided is in an incorrect state, or the "
                                   "caller may not use it.");
    }

private:
    [[nodiscard]] static auto unavailable() -> aws_ec2::error {
        return aws_ec2::make_error(aws_ec2::codes::internal_error,
                                   "The volume's key could not be reached in time; retry it.");
    }

    lineage_store& _store;
    kms_client& _kms;
    lineage_keys_config _config;
};

}  // namespace kythira::ec2
