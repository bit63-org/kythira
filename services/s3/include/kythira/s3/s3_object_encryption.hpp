// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file s3_object_encryption.hpp
/// @brief `UpdateObjectEncryption` (.kiro/specs/s3-compatible-storage/
///        task 25, Requirements 2.1 and 11.1-11.3): change a stored
///        object's encryption to SSE-KMS without moving its bytes.
///
/// `PUT /bucket/key?encryption` with
///
///     <ObjectEncryption>
///       <SSE-KMS>
///         <KMSKeyArn>arn:aws:kms:region:account:key/id</KMSKeyArn>
///         <BucketKeyEnabled>true|false</BucketKeyEnabled>
///       </SSE-KMS>
///     </ObjectEncryption>
///
/// takes an SSE-S3 or SSE-KMS version (the current one, or `versionId`'s)
/// to SSE-KMS under the named key, with or without a bucket key. As on S3:
///
/// - SSE-KMS is the only target; the key must be a full key ARN (no key
///   id, no alias) in the bucket owner's account (`AccessDenied`
///   otherwise), and `BucketKeyEnabled` defaults to `false`.
/// - Unencrypted, SSE-C and DSSE-KMS versions are refused with
///   `InvalidRequest`. An endpoint with no SSE-S3 provider stores SSE-S3
///   objects unencrypted (`s3_encryption.hpp`), so on it every SSE-S3
///   object is one of these.
/// - A version under a legal hold or any retention (GOVERNANCE or
///   COMPLIANCE) is refused with `AccessDenied`: S3 asks for the lock to
///   be lifted first, which COMPLIANCE never allows.
/// - The body needs `Content-MD5` or a checksum header (the model marks the
///   operation `requestChecksumRequired`).
/// - Nothing else about the version changes: ETag, checksums, storage
///   class, modification time and metadata stay; bytes in a cloud tier
///   stay there.
///
/// **How.** Each object's chunks are sealed under its own data key
/// (`s3_chunk_cipher.hpp`), stored only wrapped. The change opens the data
/// key as the caller (the old key's `kms:Decrypt`), wraps it under the new
/// key (`kms:Encrypt`, or under a bucket key from `kms:GenerateDataKey`),
/// and replaces the version's stored key set in one index entry
/// (`set_object_state`) that only applies to the version read: a write
/// that replaced the current version meanwhile makes it start again on the
/// new one, so a key is never put on bytes it does not open. A read that
/// loaded the version before the entry still opens it under the old key;
/// one after needs only the new key.
///
/// The change writes no change record: S3 sends no event notification for
/// it and does not replicate it.

#include <kythira/s3/s3_buckets.hpp>
#include <kythira/s3/s3_context.hpp>
#include <kythira/s3/s3_encryption.hpp>
#include <kythira/s3/s3_objects.hpp>
#include <kythira/s3/s3_object_lock.hpp>

#include <raft/aws_rest_xml_protocol.hpp>

#include <regex>
#include <string>
#include <string_view>

namespace kythira::s3 {

/// What an `UpdateObjectEncryption` body asks for.
struct object_encryption_change {
    std::string kms_key_arn;
    bool bucket_key = false;
};

namespace object_encryption_detail {

[[nodiscard]] inline auto invalid_request(std::string message) -> aws_rest_xml::error {
    return aws_rest_xml::errors::make(400, "InvalidRequest", std::move(message));
}

/// `arn:aws[-a-z0-9]*:kms:[-a-z0-9]*:[0-9]{12}:key/.+`, the model's pattern.
[[nodiscard]] inline auto is_kms_key_arn(std::string_view s) -> bool {
    static const std::regex pattern("arn:aws[-a-z0-9]*:kms:[-a-z0-9]*:[0-9]{12}:key/.+");
    return std::regex_match(s.begin(), s.end(), pattern);
}

/// The account a key ARN names (field 5).
[[nodiscard]] inline auto arn_account(std::string_view arn) -> std::string_view {
    std::size_t at = 0;
    for (int i = 0; i < 4; ++i) {
        at = arn.find(':', at);
        if (at == std::string_view::npos) {
            return {};
        }
        ++at;
    }
    const auto end = arn.find(':', at);
    return end == std::string_view::npos ? std::string_view{} : arn.substr(at, end - at);
}

}  // namespace object_encryption_detail

/// Parse and check an `UpdateObjectEncryption` body.
[[nodiscard]] inline auto parse_object_encryption(std::string_view xml)
    -> aws_rest_xml::result<object_encryption_change> {
    using object_encryption_detail::invalid_request;
    auto doc = aws_rest_xml::parse_xml(xml);
    if (!doc) {
        return doc.error();
    }
    if (doc->name != "ObjectEncryption") {
        return aws_rest_xml::errors::malformed_xml("expected ObjectEncryption");
    }
    if (doc->children.empty()) {
        return aws_rest_xml::errors::malformed_xml("ObjectEncryption names no encryption type");
    }
    // A tagged union: exactly one member, and S3 accepts only SSE-KMS.
    const auto* kms = doc->child("SSE-KMS");
    if (kms == nullptr || doc->children.size() != 1) {
        return invalid_request(
            "The UpdateObjectEncryption operation supports only the SSEKMS encryption type as "
            "the new encryption type.");
    }
    object_encryption_change out;
    const auto arn = kms->child_text("KMSKeyArn");
    if (!arn || arn->empty()) {
        return invalid_request("SSE-KMS requires a KMS key ARN.");
    }
    if (!object_encryption_detail::is_kms_key_arn(*arn)) {
        return invalid_request(
            "The KMS key ARN is not valid: give the full key ARN, not a key ID or alias.");
    }
    out.kms_key_arn = *arn;
    if (const auto bk = kms->child_text("BucketKeyEnabled")) {
        if (*bk != "true" && *bk != "false") {
            return invalid_request("BucketKeyEnabled must be true or false.");
        }
        out.bucket_key = *bk == "true";
    }
    return out;
}

template<metadata_access M>
[[nodiscard]] auto update_object_encryption(handler_context<M>& ctx, const s3_request& req,
                                            const authenticated& auth, bucket_state& b)
    -> handler_result {
    using object_encryption_detail::invalid_request;
    if (!lock_detail::has_integrity_header(req.headers)) {
        return invalid_request(
            "Missing required header for this request: Content-MD5 OR x-amz-checksum-*");
    }
    auto body = bucket_detail::document(ctx, req);
    if (!body) {
        return body.error();
    }
    auto change = parse_object_encryption(*body);
    if (!change) {
        return change.error();
    }
    if (!auth.who) {
        return invalid_request("UpdateObjectEncryption requires AWS Signature Version 4.");
    }
    if (object_encryption_detail::arn_account(change->kms_key_arn) != b.desc.owner) {
        return aws_rest_xml::errors::make(403, "AccessDenied",
                                          "The KMS key must belong to the bucket owner's account.");
    }
    const auto version_id = req.query.get("versionId");
    // A write that replaces the current version between the read and the
    // entry makes the entry fail; the change then applies to the new one.
    for (int attempt = 0;; ++attempt) {
        auto found = object_detail::find_object(ctx, b, req.resource.key, version_id);
        if (found.error) {
            return *found.error;
        }
        const auto& v = *found.version;
        const auto& meta = v.content.system_metadata;
        switch (stored_kind(meta)) {
            case sse_kind::none:
                return invalid_request(
                    "The UpdateObjectEncryption operation does not support unencrypted source "
                    "objects.");
            case sse_kind::customer:
                return invalid_request(
                    "The UpdateObjectEncryption operation does not support DSSE-KMS or SSE-C "
                    "source objects.");
            case sse_kind::s3:
            case sse_kind::kms:
                break;
        }
        const auto lock = lock_state_of(meta);
        if (lock.legal_hold || lock.retained_at(ctx.now_ms())) {
            return aws_rest_xml::errors::make(
                403, "AccessDenied",
                "The object is protected by S3 Object Lock: remove its legal hold and retention "
                "first.");
        }
        auto keys = ctx.keys().rewrap(meta, change->kms_key_arn, change->bucket_key, b.client_name,
                                      req.resource.key, caller_of(auth.who, req));
        if (!keys) {
            return keys.error();
        }
        index_command c;
        c.op = index_command::kind::set_object_state;
        c.now_ms = ctx.now_ms();
        c.owner = auth.who->account;
        c.target = ref_of(b.desc);
        c.key = req.resource.key;
        c.version_id = v.version_id();
        c.expect_stamp = v.stamp;
        for (const auto& name : sse_metadata_keys) {
            c.override_metadata.emplace_back(name);
        }
        c.content.system_metadata = std::move(*keys);
        auto r = ctx.meta.propose(c);
        if (r.ok()) {
            return s3_response{};
        }
        if (r.status != 412 || version_id || attempt >= 2) {
            return from_index(r);
        }
    }
}

}  // namespace kythira::s3
