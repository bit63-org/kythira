// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file s3_abac.hpp
/// @brief Bucket attribute-based access control
///        (.kiro/specs/s3-compatible-storage/ task 26, Requirements 2.1 and
///        5): `PutBucketAbac`, `GetBucketAbac`, and S3 Control's
///        `TagResource`, `UntagResource` and `ListTagsForResource` for
///        buckets.
///
/// **ABAC.** `PUT /bucket?abac` with `<AbacStatus><Status>Enabled</Status>
/// </AbacStatus>` turns it on (the `abac` sub-resource; absent is off, as on
/// S3, and `GetBucketAbac` then answers `Disabled`). With ABAC on:
///
/// - the bucket's tags feed the authorizer, as `aws:ResourceTag/<key>`
///   (through the check's `resource_tags`) and `s3:BucketTag/<key>`, for
///   every action that declares them, bucket and object actions alike. Off,
///   neither key is present, so a policy conditioned on them never
///   matches, as S3 evaluates them only once ABAC is on;
/// - tagging goes through `TagResource` / `UntagResource`: the bucket's
///   `PutBucketTagging` and `DeleteBucketTagging` are refused with
///   `InvalidRequest`. AWS documents only that these "no longer take
///   effect"; the error is Kythira's choice. `GetBucketTagging` keeps
///   working.
///
/// Tags are read from the catalog entry on every request, so a change
/// counts from the next request on. Before turning ABAC on, check the
/// policies for tag conditions that would start to match.
///
/// **S3 Control** (API version 2018-08-20). S3 serves these three on
/// `{account}.s3-control.{region}.amazonaws.com`; an SDK pointed at a
/// Kythira endpoint sends them to `{account}.<endpoint host>`, which the
/// S3 addressing would read as a bucket. They are told apart by their
/// path, `/v20180820/tags/{resourceArn}`, with the required
/// `x-amz-account-id` header, which no S3 request carries (`route_control`):
///
/// | Operation | Request | Answer |
/// |---|---|---|
/// | `TagResource` | `POST`, `<TagResourceRequest><Tags><Tag>…` | 204 |
/// | `UntagResource` | `DELETE ?tagKeys=k1&tagKeys=k2` | 204 |
/// | `ListTagsForResource` | `GET` | `<ListTagsForResourceResult><Tags>…` |
///
/// They are signed for the `s3` service, as S3 Control is. The resource is
/// a general purpose bucket ARN, `arn:<partition>:s3:::<bucket>`, in the
/// account `x-amz-account-id` names (another account's bucket is
/// `AccessDenied`); S3 Control's other resources (access points, Storage
/// Lens groups, Access Grants) and other S3 Control operations answer
/// `NotImplemented`. Each is authorized as its same-named action on the
/// bucket ARN, with `aws:RequestTag/*` and `aws:TagKeys` for the tags or
/// keys it carries, and the bucket's tags when ABAC is on.
///
/// `TagResource` adds or replaces the tags it names and keeps the others,
/// at most 50 in all; `UntagResource` removes the keys it names, missing
/// ones ignored. Both work whether or not ABAC is on, and both write the
/// same `tagging` sub-resource `GetBucketTagging` reads. Each is a
/// read-modify-write applied only if the stored tags are still the ones
/// read (`put_bucket_config` with conditions), retried on a race, so a
/// concurrent `UntagResource` can never be undone by a `TagResource` that
/// read the tags before it.

#include <kythira/s3/s3_authz.hpp>
#include <kythira/s3/s3_buckets.hpp>
#include <kythira/s3/s3_compat.hpp>
#include <kythira/s3/s3_context.hpp>
#include <kythira/s3/s3_http.hpp>

#include <raft/aws_rest_xml_protocol.hpp>

#include <algorithm>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::s3 {

inline constexpr std::string_view s3_control_namespace =
    "http://awss3control.amazonaws.com/doc/2018-08-20/";
/// S3 Control's API version prefix, on every S3 Control path.
inline constexpr std::string_view s3_control_prefix = "/v20180820/";
inline constexpr std::string_view s3_control_tags_prefix = "/v20180820/tags/";

// ---------------------------------------------------------------------------
// PutBucketAbac, GetBucketAbac
// ---------------------------------------------------------------------------

[[nodiscard]] inline auto abac_status_xml(bool enabled) -> std::string {
    auto w = aws_rest_xml::document("AbacStatus");
    w.element("Status", enabled ? "Enabled" : "Disabled");
    w.close();
    return w.str();
}

/// `PutBucketTagging` and `DeleteBucketTagging` on a bucket with ABAC on.
[[nodiscard]] inline auto tagging_needs_tag_resource() -> aws_rest_xml::error {
    return aws_rest_xml::errors::make(
        400, "InvalidRequest",
        "ABAC is enabled on this bucket: use TagResource and UntagResource to change its tags.");
}

template<metadata_access M>
[[nodiscard]] auto put_bucket_abac(handler_context<M>& ctx, const s3_request& req,
                                   const authenticated& /*auth*/, bucket_state& b)
    -> handler_result {
    auto body = bucket_detail::document(ctx, req);
    if (!body) {
        return body.error();
    }
    auto doc = aws_rest_xml::parse_xml(*body);
    if (!doc) {
        return doc.error();
    }
    if (doc->name != "AbacStatus") {
        return aws_rest_xml::errors::malformed_xml("root is not AbacStatus");
    }
    const auto status = doc->child_text("Status");
    if (!status || (*status != "Enabled" && *status != "Disabled")) {
        return aws_rest_xml::errors::malformed_xml("Status must be Enabled or Disabled");
    }
    if (auto e = bucket_detail::store(ctx, b, "abac", abac_status_xml(*status == "Enabled"))) {
        return *e;
    }
    return s3_response{};
}

template<metadata_access M>
[[nodiscard]] auto get_bucket_abac(handler_context<M>& /*ctx*/, const s3_request& /*req*/,
                                   const authenticated& /*auth*/, bucket_state& b)
    -> handler_result {
    return xml_response(abac_status_xml(b.abac));
}

// ---------------------------------------------------------------------------
// S3 Control routing
// ---------------------------------------------------------------------------

/// An S3 Control tagging request for a bucket.
struct control_request {
    std::string operation;  ///< `TagResource`, `UntagResource`, `ListTagsForResource`
    std::string resource_arn;
    std::string account_id;             ///< `x-amz-account-id`
    std::string bucket;                 ///< from the ARN
    std::vector<std::string> tag_keys;  ///< UntagResource
};

namespace control_detail {

[[nodiscard]] inline auto invalid_request(std::string message) -> aws_rest_xml::error {
    return aws_rest_xml::errors::make(400, "InvalidRequest", std::move(message));
}

[[nodiscard]] inline auto is_account_id(std::string_view s) -> bool {
    return s.size() == 12 && std::ranges::all_of(s, [](char c) { return c >= '0' && c <= '9'; });
}

}  // namespace control_detail

/// Whether `target` (path and query) with `headers` is an S3 Control
/// request: its path under `/v20180820/` and an `x-amz-account-id` header.
/// None when it is not; else the parsed tagging request, or the error to
/// answer (other S3 Control operations, other resources, bad input).
[[nodiscard]] inline auto route_control(std::string_view method, std::string_view target,
                                        const header_list& headers)
    -> std::optional<aws_rest_xml::result<control_request>> {
    using control_detail::invalid_request;
    const auto qmark = target.find('?');
    const auto path = target.substr(0, qmark);
    const auto account = find_header(headers, "x-amz-account-id");
    if (!path.starts_with(s3_control_prefix) || !account) {
        return std::nullopt;
    }
    if (!path.starts_with(s3_control_tags_prefix)) {
        return aws_rest_xml::result<control_request>(not_implemented());
    }
    control_request out;
    if (!control_detail::is_account_id(*account)) {
        return aws_rest_xml::result<control_request>(
            invalid_request("x-amz-account-id must be a 12-digit account ID."));
    }
    out.account_id = *account;
    if (method == "POST") {
        out.operation = "TagResource";
    } else if (method == "DELETE") {
        out.operation = "UntagResource";
    } else if (method == "GET") {
        out.operation = "ListTagsForResource";
    } else {
        return aws_rest_xml::result<control_request>(aws_rest_xml::errors::method_not_allowed());
    }
    auto decoded = aws_rest_xml::percent_decode(path.substr(s3_control_tags_prefix.size()), false);
    if (!decoded) {
        return aws_rest_xml::result<control_request>(
            invalid_request("The resource ARN is not valid."));
    }
    out.resource_arn = std::move(*decoded);
    // arn:<partition>:s3:::<bucket>, and nothing else of S3 Control's.
    const auto& arn = out.resource_arn;
    const auto colon = arn.find(':', 4);
    if (!arn.starts_with("arn:") || colon == std::string::npos) {
        return aws_rest_xml::result<control_request>(
            invalid_request("The resource ARN is not valid."));
    }
    const std::string_view rest = std::string_view(arn).substr(colon + 1);
    if (!rest.starts_with("s3:::")) {
        return aws_rest_xml::result<control_request>(not_implemented());
    }
    out.bucket = std::string(rest.substr(5));
    if (out.bucket.empty() || out.bucket.find('/') != std::string::npos ||
        out.bucket.find(':') != std::string::npos) {
        return aws_rest_xml::result<control_request>(not_implemented());
    }
    if (out.operation == "UntagResource") {
        const auto raw =
            qmark == std::string_view::npos ? std::string_view{} : target.substr(qmark + 1);
        auto q = aws_rest_xml::parse_query(raw);
        if (!q) {
            return aws_rest_xml::result<control_request>(q.error());
        }
        for (const auto& [k, v] : q->params()) {
            if (k == "tagKeys") {
                out.tag_keys.push_back(v);
            }
        }
        if (out.tag_keys.empty()) {
            return aws_rest_xml::result<control_request>(
                invalid_request("UntagResource requires at least one tagKeys parameter."));
        }
    }
    return aws_rest_xml::result<control_request>(std::move(out));
}

/// `TagResource`'s body.
[[nodiscard]] inline auto parse_tag_resource(std::string_view xml)
    -> aws_rest_xml::result<std::vector<std::pair<std::string, std::string>>> {
    auto doc = aws_rest_xml::parse_xml(xml);
    if (!doc) {
        return doc.error();
    }
    if (doc->name != "TagResourceRequest") {
        return aws_rest_xml::errors::malformed_xml("root is not TagResourceRequest");
    }
    const auto* tags = doc->child("Tags");
    if (tags == nullptr) {
        return aws_rest_xml::errors::malformed_xml("TagResourceRequest needs Tags");
    }
    return parse_tag_list(*tags);
}

/// The checks an S3 Control request needs: its same-named action on the
/// bucket ARN.
[[nodiscard]] inline auto control_checks(const control_request& r, const request_facts& f)
    -> std::vector<authz_check> {
    return {make_check(r.operation, bucket_arn(f.partition, r.bucket), f)};
}

// ---------------------------------------------------------------------------
// S3 Control handlers
// ---------------------------------------------------------------------------

namespace control_detail {

/// Set the bucket's tags to `next` if they are still `seen` (the stored
/// document, none when absent); `std::nullopt` on success, the index's
/// answer otherwise (412 on a race).
template<metadata_access M>
[[nodiscard]] auto store_tags_if(handler_context<M>& ctx, const bucket_state& b,
                                 const std::optional<std::string>& seen,
                                 const std::vector<std::pair<std::string, std::string>>& next)
    -> index_result {
    index_command c;
    c.op = index_command::kind::put_bucket_config;
    c.now_ms = ctx.now_ms();
    c.bucket = b.desc.name;
    c.config_name = "tagging";
    if (!next.empty()) {
        c.document = tagging_xml(next);
    }
    if (seen) {
        c.conditions.if_match = *seen;
    } else {
        c.conditions.if_none_match_star = true;
    }
    return ctx.meta.propose(c);
}

/// Apply `change` to the bucket's tags until it lands on the tags it read.
template<metadata_access M, typename F>
[[nodiscard]] auto change_tags(handler_context<M>& ctx, const bucket_state& b, F change)
    -> handler_result {
    for (int attempt = 0; attempt < 8; ++attempt) {
        auto desc = ctx.meta.bucket(b.desc.name);
        if (!desc) {
            return no_such_bucket(b.client_name);
        }
        std::optional<std::string> seen;
        std::vector<std::pair<std::string, std::string>> tags;
        if (auto it = desc->config.find("tagging"); it != desc->config.end()) {
            seen = it->second;
            if (auto t = parse_tagging(it->second)) {
                tags = std::move(*t);
            }
        }
        auto next = change(tags);
        if (!next) {
            return next.error();
        }
        auto r = store_tags_if(ctx, b, seen, *next);
        if (r.ok()) {
            s3_response out;
            out.status = 204;
            return out;
        }
        if (r.status != 412) {
            return from_index(r);
        }
    }
    return aws_rest_xml::errors::make(
        409, "OperationAborted",
        "A conflicting conditional operation is currently in progress against this resource. "
        "Please try again.");
}

}  // namespace control_detail

template<metadata_access M>
[[nodiscard]] auto tag_resource(handler_context<M>& ctx, const s3_request& req,
                                const bucket_state& b) -> handler_result {
    auto body = bucket_detail::document(ctx, req);
    if (!body) {
        return body.error();
    }
    auto add = parse_tag_resource(*body);
    if (!add) {
        return add.error();
    }
    if (auto e = check_tags(*add, 50)) {
        return *e;
    }
    return control_detail::change_tags(
        ctx, b,
        [&](std::vector<std::pair<std::string, std::string>> tags)
            -> aws_rest_xml::result<std::vector<std::pair<std::string, std::string>>> {
            for (const auto& [k, v] : *add) {
                auto it = std::ranges::find(tags, k, &std::pair<std::string, std::string>::first);
                if (it != tags.end()) {
                    it->second = v;
                } else {
                    tags.emplace_back(k, v);
                }
            }
            if (tags.size() > 50) {
                return aws_rest_xml::errors::make(400, "InvalidTag",
                                                  "A resource cannot have more than 50 tags.");
            }
            return tags;
        });
}

template<metadata_access M>
[[nodiscard]] auto untag_resource(handler_context<M>& ctx, const control_request& r,
                                  const bucket_state& b) -> handler_result {
    return control_detail::change_tags(
        ctx, b,
        [&](std::vector<std::pair<std::string, std::string>> tags)
            -> aws_rest_xml::result<std::vector<std::pair<std::string, std::string>>> {
            std::erase_if(tags, [&](const auto& t) {
                return std::ranges::find(r.tag_keys, t.first) != r.tag_keys.end();
            });
            return tags;
        });
}

[[nodiscard]] inline auto list_tags_for_resource(const bucket_state& b) -> s3_response {
    auto w = aws_rest_xml::document("ListTagsForResourceResult", s3_control_namespace);
    w.open("Tags");
    for (const auto& [k, v] : b.tags) {
        w.open("Tag").element("Key", k).element("Value", v).close();
    }
    w.close().close();
    return xml_response(w.str());
}

}  // namespace kythira::s3
