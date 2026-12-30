// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_kms_client.hpp
/// @brief The lineage keys' `kms_client` over Kythira's KMS
///        (`.kiro/specs/ec2-compatible-api/` task 12a-3a; design "Keys:
///        the controller never sees a data key"; Requirements 10.1-10.6).
///
/// ### Whose authority each call carries
///
/// A lineage key `L` lives in the EC2 service's own account, the account
/// of the credentials the data layer signs with, and its key policy
/// admits only that principal: tenants never see it, cannot disable or
/// delete it, and every copy of `W` in Raft snapshots dies with it. So
/// every call on `L` (CreateKey, GenerateDataKeyWithoutPlaintext, the
/// recipient Decrypt, ScheduleKeyDeletion) goes to the KMS listener as
/// EC2 itself (`self_call`).
///
/// A tenant key `T` (the volume's `KmsKeyId`) is the tenant's. EBS reaches
/// it through a grant the caller's own rights create, so a later attach
/// needs no caller: here CreateGrant goes through the KMS's forwarding
/// path (`caller_call`, `kms:ViaService` = `ec2.<region>.amazonaws.com`)
/// as the principal the EC2 call came from, never as the account's root.
/// The grant names EC2's principal as grantee and retiring principal,
/// for Encrypt and Decrypt under the lineage's encryption context, so the
/// outer Encrypt, every later Decrypt and RetireGrant are EC2's own calls.
///
/// ### Errors
///
/// `NotFoundException` is `not_found`; `DisabledException`,
/// `KMSInvalidStateException` and `KeyUnavailableException` are
/// `disabled`; `AccessDeniedException`, `InvalidGrantIdException`,
/// `InvalidGrantTokenException`, `IncorrectKeyException` and
/// `InvalidCiphertextException` are `access_denied`; anything else
/// (throttling, 5xx, no answer, an answer without the field asked for)
/// is `unavailable`, which the lineage keys retry. RetireGrant of a grant
/// already gone, and ScheduleKeyDeletion of a key already pending
/// deletion (checked with DescribeKey), succeed.
///
/// The transports are functions so the daemon can give either the
/// co-located KMS module's `kms.client` with its listener or
/// `kms_https_endpoint` (raft/kms_https_client.hpp, `call` and
/// `call_as_self`) to a KMS elsewhere, and a test a fake.

#include <kythira/ec2/ec2_lineage_keys.hpp>

#include <raft/aws_json_protocol.hpp>
#include <raft/aws_request_authorizer.hpp>
#include <raft/module_interfaces.hpp>

#include <boost/json.hpp>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::ec2 {

/// The HPKE info antikythera's helm opens a volume key with
/// (`proto/volume_key.hpp`'s `volume_key_info`).
inline constexpr std::string_view k_volume_key_hpke_info = "antikythera volume key v1";
/// Kythira KMS's recipient form of Decrypt (kms_crypto_api.hpp).
inline constexpr std::string_view k_kms_hpke_recipient = "KYTHIRA_HPKE_X25519_SHA256_AES256GCM";

/// One call as EC2 itself: the operation (no `TrentService.` prefix) and
/// its JSON body.
using kms_self_call =
    std::function<service_node::aws_json_response(std::string_view operation, std::string body)>;
/// One call for the caller EC2 serves (the KMS's forwarding path).
using kms_caller_call = std::function<service_node::aws_json_response(
    std::string_view operation, std::string body, const aws_auth::principal_context& caller)>;

struct kythira_kms_client_config {
    /// EC2's own principal ARN in its service account: the lineage keys'
    /// only policy principal, and every grant's grantee and retiring
    /// principal.
    std::string _service_arn;
};

class kythira_kms_client final : public kms_client {
public:
    kythira_kms_client(kms_self_call self, kms_caller_call caller, kythira_kms_client_config config)
        : _self(std::move(self)), _caller(std::move(caller)), _config(std::move(config)) {}

    auto create_key(std::string_view description) -> kms_result<std::string> override {
        boost::json::object req{{"Description", description},
                                {"KeyUsage", "ENCRYPT_DECRYPT"},
                                {"KeySpec", "SYMMETRIC_DEFAULT"},
                                {"Policy", key_policy()}};
        auto res = self("CreateKey", req);
        if (!res) {
            return res.failure();
        }
        const auto* meta = (*res).if_contains("KeyMetadata");
        if (meta == nullptr || !meta->is_object()) {
            return kms_failure::unavailable;
        }
        const auto arn = string_of(meta->get_object(), "Arn");
        if (!arn) {
            return kms_failure::unavailable;
        }
        return *arn;
    }

    auto generate_data_key_without_plaintext(std::string_view key, const kms_context& context)
        -> kms_result<kms_bytes> override {
        boost::json::object req{{"KeyId", key}, {"KeySpec", "AES_256"}};
        add_context(req, context);
        return blob_of(self("GenerateDataKeyWithoutPlaintext", req), "CiphertextBlob");
    }

    auto create_grant(std::string_view key, const aws_auth::principal_context& caller,
                      const kms_context& context) -> kms_result<std::string> override {
        if (caller.arn.empty() || caller.account.empty()) {
            return kms_failure::access_denied;  // never the module's own authority
        }
        boost::json::object constraints;
        boost::json::object subset;
        for (const auto& [k, v] : context) {
            subset[k] = v;
        }
        constraints["EncryptionContextSubset"] = std::move(subset);
        boost::json::object req{{"KeyId", key},
                                {"GranteePrincipal", _config._service_arn},
                                {"RetiringPrincipal", _config._service_arn},
                                {"Operations", boost::json::array{"Encrypt", "Decrypt"}},
                                {"Constraints", std::move(constraints)}};
        auto res = answer(_caller ? _caller("CreateGrant", boost::json::serialize(req), caller)
                                  : no_kms());
        if (!res) {
            return res.failure();
        }
        const auto id = string_of(*res, "GrantId");
        if (!id) {
            return kms_failure::unavailable;
        }
        return *id;
    }

    auto encrypt(std::string_view key, std::span<const std::byte> plaintext,
                 const kms_context& context) -> kms_result<kms_bytes> override {
        boost::json::object req{{"KeyId", key}, {"Plaintext", aws_json::base64_encode(plaintext)}};
        add_context(req, context);
        return blob_of(self("Encrypt", req), "CiphertextBlob");
    }

    auto decrypt(std::string_view key, std::span<const std::byte> ciphertext,
                 const kms_context& context) -> kms_result<kms_bytes> override {
        boost::json::object req{{"KeyId", key},
                                {"CiphertextBlob", aws_json::base64_encode(ciphertext)}};
        add_context(req, context);
        return blob_of(self("Decrypt", req), "Plaintext");
    }

    auto decrypt_for_recipient(std::string_view key, std::span<const std::byte> ciphertext,
                               const kms_context& context, std::span<const std::byte> recipient,
                               std::span<const std::byte> aad) -> kms_result<kms_bytes> override {
        const auto* info = reinterpret_cast<const std::byte*>(k_volume_key_hpke_info.data());
        boost::json::object r{{"KeyEncryptionAlgorithm", k_kms_hpke_recipient},
                              {"KythiraPublicKey", aws_json::base64_encode(recipient)},
                              {"KythiraAssociatedData", aws_json::base64_encode(aad)},
                              {"KythiraInfo", aws_json::base64_encode(std::span<const std::byte>(
                                                  info, k_volume_key_hpke_info.size()))}};
        boost::json::object req{{"KeyId", key},
                                {"CiphertextBlob", aws_json::base64_encode(ciphertext)},
                                {"Recipient", std::move(r)}};
        add_context(req, context);
        return blob_of(self("Decrypt", req), "CiphertextForRecipient");
    }

    auto retire_grant(std::string_view key, std::string_view grant_id)
        -> kms_result<bool> override {
        const boost::json::object req{{"KeyId", key}, {"GrantId", grant_id}};
        std::string type;
        auto res = self("RetireGrant", req, &type);
        if (!res && res.failure() != kms_failure::not_found && type != "InvalidGrantIdException") {
            return res.failure();
        }
        return true;
    }

    auto schedule_key_deletion(std::string_view key, std::uint32_t days)
        -> kms_result<bool> override {
        const boost::json::object req{{"KeyId", key}, {"PendingWindowInDays", days}};
        auto res = self("ScheduleKeyDeletion", req);
        if (res) {
            return true;
        }
        if (res.failure() != kms_failure::disabled) {
            return res.failure();
        }
        // KMSInvalidStateException: already pending deletion is done.
        const boost::json::object d{{"KeyId", key}};
        auto described = self("DescribeKey", d);
        if (!described) {
            return described.failure();
        }
        const auto* meta = (*described).if_contains("KeyMetadata");
        if (meta != nullptr && meta->is_object() &&
            string_of(meta->get_object(), "KeyState").value_or("") == "PendingDeletion") {
            return true;
        }
        return kms_failure::disabled;
    }

    /// The policy every lineage key is made with: EC2's principal only.
    [[nodiscard]] auto key_policy() const -> std::string {
        boost::json::object statement{
            {"Sid", "KythiraEc2LineageKey"},
            {"Effect", "Allow"},
            {"Principal", boost::json::object{{"AWS", _config._service_arn}}},
            {"Action", "kms:*"},
            {"Resource", "*"}};
        return boost::json::serialize(boost::json::object{
            {"Version", "2012-10-17"}, {"Statement", boost::json::array{std::move(statement)}}});
    }

    /// `__type` of a KMS error answer as the lineage keys see it.
    [[nodiscard]] static auto failure_of(std::string_view type) -> kms_failure {
        if (type == "NotFoundException") {
            return kms_failure::not_found;
        }
        if (type == "DisabledException" || type == "KMSInvalidStateException" ||
            type == "KeyUnavailableException") {
            return kms_failure::disabled;
        }
        if (type == "AccessDeniedException" || type == "InvalidGrantIdException" ||
            type == "InvalidGrantTokenException" || type == "IncorrectKeyException" ||
            type == "InvalidCiphertextException") {
            return kms_failure::access_denied;
        }
        return kms_failure::unavailable;
    }

private:
    [[nodiscard]] static auto no_kms() -> service_node::aws_json_response {
        return {503, R"({"__type":"DependencyTimeoutException","message":"no KMS"})"};
    }

    auto self(std::string_view operation, const boost::json::object& req,
              std::string* type = nullptr) const -> kms_result<boost::json::object> {
        return answer(_self ? _self(operation, boost::json::serialize(req)) : no_kms(), type);
    }

    /// The answer's body, or its failure; `type` gets the error's
    /// `__type` (RetireGrant tells "already gone" by it).
    [[nodiscard]] static auto answer(const service_node::aws_json_response& res,
                                     std::string* type_out = nullptr)
        -> kms_result<boost::json::object> {
        boost::json::object parsed;
        try {
            auto v = boost::json::parse(res.body);
            if (v.is_object()) {
                parsed = std::move(v.get_object());
            }
        } catch (const std::exception&) {
            // judged by the status below
        }
        if (res.status == 200) {
            return parsed;
        }
        std::string type = string_of(parsed, "__type").value_or("");
        // AWS's JSON protocol may prefix the type with its namespace.
        if (const auto hash = type.rfind('#'); hash != std::string::npos) {
            type = type.substr(hash + 1);
        }
        if (type_out != nullptr) {
            *type_out = type;
        }
        return failure_of(type);
    }

    [[nodiscard]] static auto string_of(const boost::json::object& o, std::string_view key)
        -> std::optional<std::string> {
        const auto* v = o.if_contains(key);
        if (v == nullptr || !v->is_string()) {
            return std::nullopt;
        }
        return std::string(v->get_string());
    }

    [[nodiscard]] static auto blob_of(const kms_result<boost::json::object>& res,
                                      std::string_view field) -> kms_result<kms_bytes> {
        if (!res) {
            return res.failure();
        }
        const auto text = string_of(*res, field);
        if (!text) {
            return kms_failure::unavailable;
        }
        auto bytes = aws_json::base64_decode(*text);
        if (!bytes) {
            return kms_failure::unavailable;
        }
        return std::move(*bytes);
    }

    static auto add_context(boost::json::object& req, const kms_context& context) -> void {
        if (context.empty()) {
            return;
        }
        boost::json::object c;
        for (const auto& [k, v] : context) {
            c[k] = v;
        }
        req["EncryptionContext"] = std::move(c);
    }

    kms_self_call _self;
    kms_caller_call _caller;
    kythira_kms_client_config _config;
};

}  // namespace kythira::ec2
