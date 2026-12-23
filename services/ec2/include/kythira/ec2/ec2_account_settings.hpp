// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_account_settings.hpp
/// @brief Per-account EC2 settings and the EBS encryption-by-default calls
///        (`.kiro/specs/ec2-compatible-api/` task 11, Requirement 10.6).
///
/// The settings group keeps a small string map per account (today only
/// `ebs/default-kms-key`), so account-wide switches that later tasks need
/// have one home instead of a field in some other group's snapshot.
///
/// ### Encryption by default
///
/// Every network volume is encrypted (Requirement 10.1), so encryption by
/// default is always on: `EnableEbsEncryptionByDefault` and
/// `GetEbsEncryptionByDefault` answer `true` and change nothing, and
/// `DisableEbsEncryptionByDefault` stays refused (listed in
/// `doc/unsupported.md`). The default KMS key is the account's setting:
/// `ModifyEbsDefaultKmsKeyId` stores it as the ARN EC2 answers (a key ID,
/// alias name, key ARN or alias ARN is accepted, as on EC2, which does not
/// check that the key exists until a volume uses it),
/// `ResetEbsDefaultKmsKeyId` drops it, and both Get and Reset answer the
/// AWS managed key's alias, `alias/aws/ebs`, when none is set. Task 11's
/// `CreateVolume` reads it for volumes created without `KmsKeyId`.

#include <kythira/ec2/ec2_codec.hpp>
#include <kythira/ec2/ec2_front_end.hpp>

#include <raft/aws_ec2_protocol.hpp>
#include <raft/aws_query_protocol.hpp>

#include <algorithm>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <ranges>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace kythira::ec2 {

inline constexpr std::string_view k_setting_ebs_default_key = "ebs/default-kms-key";
inline constexpr std::size_t k_max_setting_value = 2048;

struct set_setting_command {
    std::string _account{};
    std::string _name{};
    std::string _value{};
};
struct clear_setting_command {
    std::string _account{};
    std::string _name{};
};
using settings_command = std::variant<set_setting_command, clear_setting_command>;

inline constexpr std::uint8_t k_settings_command_version = 1;

[[nodiscard]] inline auto encode_command(const settings_command& c) -> std::vector<std::byte> {
    codec::writer w;
    w.u8(k_settings_command_version).u8(static_cast<std::uint8_t>(c.index()));
    if (const auto* s = std::get_if<set_setting_command>(&c)) {
        w.str(s->_account).str(s->_name).str(s->_value);
    } else {
        const auto& x = std::get<clear_setting_command>(c);
        w.str(x._account).str(x._name);
    }
    return w.take();
}

[[nodiscard]] inline auto decode_settings_command(std::span<const std::byte> bytes)
    -> settings_command {
    codec::reader r(bytes);
    if (r.u8() != k_settings_command_version) {
        throw ec2_codec_error("ec2 codec: unknown settings command version");
    }
    settings_command out;
    switch (r.u8()) {
        case 0: {
            set_setting_command c;
            c._account = r.str();
            c._name = r.str();
            c._value = r.str();
            out = std::move(c);
            break;
        }
        case 1: {
            clear_setting_command c;
            c._account = r.str();
            c._name = r.str();
            out = std::move(c);
            break;
        }
        default:
            throw ec2_codec_error("ec2 codec: unknown settings command");
    }
    r.expect_end("settings command");
    return out;
}

/// The settings group's state machine. Its result is one byte: 0 applied,
/// 1 refused (a command that does not decode, or an empty name or account).
class settings_state_machine {
public:
    auto apply(const std::vector<std::byte>& command, std::uint64_t index)
        -> std::vector<std::byte> {
        _last_applied = index;
        bool ok = false;
        try {
            const auto c = decode_settings_command(command);
            ok = std::visit([this](const auto& v) { return apply_one(v); }, c);
        } catch (const ec2_codec_error&) {
            ok = false;
        }
        return {std::byte{static_cast<unsigned char>(ok ? 0 : 1)}};
    }

    [[nodiscard]] auto get_state() const -> std::vector<std::byte> {
        codec::writer w;
        w.u8(k_snapshot_version).u32(static_cast<std::uint32_t>(_settings.size()));
        for (const auto& [account, m] : _settings) {
            w.str(account).strings(m);
        }
        return w.take();
    }

    auto restore_from_snapshot(const std::vector<std::byte>& data, std::uint64_t index) -> void {
        codec::reader r(data);
        if (r.u8() != k_snapshot_version) {
            throw ec2_codec_error("ec2 codec: unknown settings snapshot version");
        }
        std::map<std::string, std::map<std::string, std::string, std::less<>>, std::less<>> s;
        const auto n = r.count(8);
        for (std::uint32_t i = 0; i < n; ++i) {
            auto account = r.str();
            auto m = r.strings();
            if (account.empty() || m.empty() ||
                !s.emplace(std::move(account), std::move(m)).second) {
                throw ec2_codec_error("ec2 codec: bad settings snapshot");
            }
        }
        r.expect_end("settings snapshot");
        _settings = std::move(s);
        _last_applied = index;
    }

    [[nodiscard]] auto last_applied_index() const -> std::uint64_t { return _last_applied; }

    [[nodiscard]] auto get(std::string_view account, std::string_view name) const
        -> std::optional<std::string> {
        const auto a = _settings.find(account);
        if (a == _settings.end()) {
            return std::nullopt;
        }
        const auto v = a->second.find(name);
        return v == a->second.end() ? std::nullopt : std::optional{v->second};
    }

private:
    static constexpr std::uint8_t k_snapshot_version = 1;

    auto apply_one(const set_setting_command& c) -> bool {
        if (c._account.empty() || c._name.empty() || c._value.size() > k_max_setting_value) {
            return false;
        }
        _settings[c._account].insert_or_assign(c._name, c._value);
        return true;
    }

    auto apply_one(const clear_setting_command& c) -> bool {
        if (c._account.empty() || c._name.empty()) {
            return false;
        }
        if (const auto a = _settings.find(c._account); a != _settings.end()) {
            a->second.erase(c._name);
            if (a->second.empty()) {
                _settings.erase(a);
            }
        }
        return true;
    }

    std::map<std::string, std::map<std::string, std::string, std::less<>>, std::less<>> _settings;
    std::uint64_t _last_applied = 0;
};

/// The settings group, as the services reach it. `submit` answers whether
/// it applied, or nullopt when it could not be committed in time.
class settings_store {
public:
    settings_store() = default;
    settings_store(const settings_store&) = delete;
    settings_store(settings_store&&) = delete;
    auto operator=(const settings_store&) -> settings_store& = delete;
    auto operator=(settings_store&&) -> settings_store& = delete;
    virtual ~settings_store() = default;

    virtual auto submit(const settings_command& c) -> std::optional<bool> = 0;
    [[nodiscard]] virtual auto get(std::string_view account, std::string_view name) const
        -> std::optional<std::string> = 0;
};

class local_settings_store final : public settings_store {
public:
    auto submit(const settings_command& c) -> std::optional<bool> override {
        const std::scoped_lock lock(_mutex);
        const auto r = _sm.apply(encode_command(c), ++_index);
        return r.front() == std::byte{0};
    }
    [[nodiscard]] auto get(std::string_view account, std::string_view name) const
        -> std::optional<std::string> override {
        const std::scoped_lock lock(_mutex);
        return _sm.get(account, name);
    }

private:
    mutable std::mutex _mutex;
    settings_state_machine _sm;
    std::uint64_t _index = 0;
};

/// The KMS key ARN `key` names for an account in a region: a key ID or
/// alias name made into an ARN, an ARN kept; nullopt for anything else.
[[nodiscard]] inline auto kms_key_arn(std::string_view key, std::string_view partition,
                                      std::string_view region, std::string_view account)
    -> std::optional<std::string> {
    const auto prefix = "arn:" + std::string(partition) + ":kms:";
    if (key.starts_with("arn:")) {
        // arn:<partition>:kms:<region>:<account>:key/<id> or :alias/<name>
        if (!key.starts_with(prefix)) {
            return std::nullopt;
        }
        std::size_t colons = 0;
        std::size_t last = 0;
        for (std::size_t i = 0; i < key.size(); ++i) {
            if (key[i] == ':') {
                ++colons;
                last = i;
            }
        }
        const auto resource = key.substr(last + 1);
        if (colons != 5 || !(resource.starts_with("key/") || resource.starts_with("alias/")) ||
            resource.find('/') + 1 == resource.size()) {
            return std::nullopt;
        }
        return std::string(key);
    }
    const auto base = prefix + std::string(region) + ":" + std::string(account) + ":";
    if (key.starts_with("alias/")) {
        if (key.size() == 6 || key.size() > 256) {
            return std::nullopt;
        }
        return base + std::string(key);
    }
    // A key ID: a UUID, or a multi-Region key's mrk- form.
    const auto id = key.starts_with("mrk-") ? key.substr(4) : key;
    const bool uuid =
        key.starts_with("mrk-")
            ? id.size() == 32 &&
                  std::ranges::all_of(
                      id, [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); })
            : id.size() == 36 &&
                  std::ranges::all_of(std::views::iota(std::size_t{0}, id.size()),
                                      [&](std::size_t i) {
                                          const char c = id[i];
                                          if (i == 8 || i == 13 || i == 18 || i == 23) {
                                              return c == '-';
                                          }
                                          return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
                                                 (c >= 'A' && c <= 'F');
                                      });
    if (!uuid) {
        return std::nullopt;
    }
    return base + "key/" + std::string(key);
}

class ebs_defaults_service {
public:
    explicit ebs_defaults_service(settings_store& store) : _store(store) {}

    template<class FrontEnd> void register_with(FrontEnd& fe) {
        const auto op = [this](auto exec) -> operation_handler {
            return {[](call_context&, const aws_ec2::params&) -> aws_ec2::result<authz_plan> {
                        return authz_plan{};
                    },
                    [this, exec](call_context& c, const aws_ec2::params& p) {
                        return (this->*exec)(c, p);
                    }};
        };
        fe.on("EnableEbsEncryptionByDefault", op(&ebs_defaults_service::enable));
        fe.on("GetEbsEncryptionByDefault", op(&ebs_defaults_service::get_encryption));
        fe.on("GetEbsDefaultKmsKeyId", op(&ebs_defaults_service::get_key));
        fe.on("ModifyEbsDefaultKmsKeyId", op(&ebs_defaults_service::modify_key));
        fe.on("ResetEbsDefaultKmsKeyId", op(&ebs_defaults_service::reset_key));
    }

    /// The ARN of the account's default EBS key (the AWS managed alias when
    /// none is set), for CreateVolume without `KmsKeyId`.
    [[nodiscard]] auto default_key(const call_context& ctx) const -> std::string {
        if (auto k = _store.get(ctx._principal.account, k_setting_ebs_default_key)) {
            return std::move(*k);
        }
        return managed_key(ctx);
    }

private:
    settings_store& _store;

    using result_xml = aws_ec2::result<std::string>;

    [[nodiscard]] static auto managed_key(const call_context& ctx) -> std::string {
        return "arn:" + ctx._partition + ":kms:" + ctx._region + ":" + ctx._principal.account +
               ":alias/aws/ebs";
    }

    [[nodiscard]] static auto key_answer(const std::string& arn) -> std::string {
        aws_query::xml_writer w;
        w.element("kmsKeyId", arn);
        return w.str();
    }

    [[nodiscard]] static auto unavailable() -> aws_ec2::error {
        return aws_ec2::make_error(aws_ec2::codes::internal_error,
                                   "The request could not be committed in time; retry it.");
    }

    // NOLINTNEXTLINE(readability-convert-member-functions-to-static): bound as a member
    auto enable(call_context&, const aws_ec2::params&) -> result_xml {
        aws_query::xml_writer w;
        w.boolean("ebsEncryptionByDefault", true);
        return w.str();
    }

    // NOLINTNEXTLINE(readability-convert-member-functions-to-static): bound as a member
    auto get_encryption(call_context&, const aws_ec2::params&) -> result_xml {
        aws_query::xml_writer w;
        w.boolean("ebsEncryptionByDefault", true).element("sseType", "sse-ebs");
        return w.str();
    }

    auto get_key(call_context& ctx, const aws_ec2::params&) -> result_xml {
        return key_answer(default_key(ctx));
    }

    auto modify_key(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        const auto key = p.get("KmsKeyId");
        if (!key || key->empty()) {
            return aws_ec2::make_error(aws_ec2::codes::missing_parameter,
                                       "The request must contain the parameter KmsKeyId");
        }
        const auto arn = kms_key_arn(*key, ctx._partition, ctx._region, ctx._principal.account);
        if (!arn) {
            return aws_ec2::make_error(
                "InvalidParameterValue",
                "Invalid id: \"" + std::string(*key) + "\" (expecting \"key ID, alias or ARN\")");
        }
        const auto r = _store.submit(set_setting_command{
            ctx._principal.account, std::string(k_setting_ebs_default_key), *arn});
        if (!r) {
            return unavailable();
        }
        if (!*r) {
            return aws_ec2::make_error(aws_ec2::codes::invalid_parameter_value,
                                       "The KMS key ID is too long.");
        }
        return key_answer(*arn);
    }

    auto reset_key(call_context& ctx, const aws_ec2::params&) -> result_xml {
        const auto r = _store.submit(
            clear_setting_command{ctx._principal.account, std::string(k_setting_ebs_default_key)});
        if (!r) {
            return unavailable();
        }
        return key_answer(managed_key(ctx));
    }
};

}  // namespace kythira::ec2
