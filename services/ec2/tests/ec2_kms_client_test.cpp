// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The lineage keys' KMS client (ec2_kms_client.hpp, task 12a-3a): which
// calls go as EC2 itself and which as the caller it serves, the request
// each sends, and how KMS's answers map to the lineage keys' failures.

#define BOOST_TEST_MODULE ec2_kms_client_test
#include <boost/test/unit_test.hpp>

#include <kythira/ec2/ec2_kms_client.hpp>

#include <boost/json.hpp>

#include <cstddef>
#include <deque>
#include <string>
#include <string_view>
#include <vector>

namespace ec2 = kythira::ec2;
namespace az = kythira::aws_auth;
namespace sn = kythira::service_node;

namespace {

constexpr std::string_view k_service = "arn:aws:iam::999988887777:role/kythira-ec2";

struct sent {
    std::string operation;
    boost::json::object body;
    bool as_self = true;
    std::string caller;  ///< the forwarded principal's ARN
};

/// Both transports: records each call and answers the next queued answer
/// (200 `{}` when none is queued).
struct fake_kms {
    std::vector<sent> calls;
    std::deque<sn::aws_json_response> answers;

    auto next() -> sn::aws_json_response {
        if (answers.empty()) {
            return {200, "{}"};
        }
        auto a = answers.front();
        answers.pop_front();
        return a;
    }

    auto client() -> ec2::kythira_kms_client {
        return ec2::kythira_kms_client(
            [this](std::string_view op, std::string body) {
                calls.push_back({std::string(op), boost::json::parse(body).as_object(), true, {}});
                return next();
            },
            [this](std::string_view op, std::string body, const az::principal_context& who) {
                calls.push_back(
                    {std::string(op), boost::json::parse(body).as_object(), false, who.arn});
                return next();
            },
            ec2::kythira_kms_client_config{._service_arn = std::string(k_service)});
    }
};

auto error(int status, std::string_view type) -> sn::aws_json_response {
    return {status, R"({"__type":")" + std::string(type) + R"(","message":"no"})"};
}

auto bytes(std::string_view s) -> std::vector<std::byte> {
    std::vector<std::byte> out;
    for (const char c : s) {
        out.push_back(static_cast<std::byte>(c));
    }
    return out;
}

auto b64(std::string_view s) -> std::string {
    return kythira::aws_json::base64_encode(bytes(s));
}

auto alice() -> az::principal_context {
    az::principal_context p;
    p.account = "111122223333";
    p.arn = "arn:aws:iam::111122223333:user/alice";
    return p;
}

const ec2::kms_context k_ctx{{"kythira:ec2:account", "111122223333"}, {"kythira:ec2:lineage", "7"}};

auto text(const boost::json::object& o, std::string_view key) -> std::string {
    return std::string(o.at(key).as_string());
}

}  // namespace

BOOST_TEST_DONT_PRINT_LOG_VALUE(ec2::kms_failure)

BOOST_AUTO_TEST_CASE(a_lineage_key_is_ec2s_own_and_admits_only_ec2) {
    fake_kms kms;
    auto c = kms.client();
    kms.answers.push_back(
        {200, R"({"KeyMetadata":{"Arn":"arn:aws:kms:us-east-1:999988887777:key/L"}})"});
    const auto key = c.create_key("kythira ec2 volume lineage 7");
    BOOST_REQUIRE(static_cast<bool>(key));
    BOOST_TEST(*key == "arn:aws:kms:us-east-1:999988887777:key/L");
    BOOST_REQUIRE(kms.calls.size() == 1U);
    const auto& create = kms.calls[0];
    BOOST_TEST(create.operation == "CreateKey");
    BOOST_TEST(create.as_self);
    BOOST_TEST(text(create.body, "KeySpec") == "SYMMETRIC_DEFAULT");
    const auto policy = boost::json::parse(text(create.body, "Policy")).as_object();
    const auto& statements = policy.at("Statement").as_array();
    BOOST_REQUIRE(statements.size() == 1U);
    BOOST_TEST(text(statements[0].as_object().at("Principal").as_object(), "AWS") == k_service);

    kms.answers.push_back({200, R"({"CiphertextBlob":")" + b64("W") + R"("})"});
    const auto w = c.generate_data_key_without_plaintext(*key, k_ctx);
    BOOST_REQUIRE(static_cast<bool>(w));
    BOOST_TEST((*w == bytes("W")));
    const auto& gen = kms.calls[1];
    BOOST_TEST(gen.operation == "GenerateDataKeyWithoutPlaintext");
    BOOST_TEST(gen.as_self);
    BOOST_TEST(text(gen.body, "KeySpec") == "AES_256");
    BOOST_TEST(text(gen.body.at("EncryptionContext").as_object(), "kythira:ec2:lineage") == "7");
}

BOOST_AUTO_TEST_CASE(the_grant_is_made_as_the_caller_and_names_ec2) {
    fake_kms kms;
    auto c = kms.client();
    kms.answers.push_back({200, R"({"GrantId":"g-1","GrantToken":"t"})"});
    const auto g = c.create_grant("arn:aws:kms:us-east-1:111122223333:key/T", alice(), k_ctx);
    BOOST_REQUIRE(static_cast<bool>(g));
    BOOST_TEST(*g == "g-1");
    BOOST_REQUIRE(kms.calls.size() == 1U);
    const auto& grant = kms.calls[0];
    BOOST_TEST(grant.operation == "CreateGrant");
    BOOST_TEST(!grant.as_self);
    BOOST_TEST(grant.caller == alice().arn);
    BOOST_TEST(text(grant.body, "GranteePrincipal") == k_service);
    BOOST_TEST(text(grant.body, "RetiringPrincipal") == k_service);
    const auto& ops = grant.body.at("Operations").as_array();
    BOOST_TEST(ops.size() == 2U);
    BOOST_TEST(
        text(grant.body.at("Constraints").as_object().at("EncryptionContextSubset").as_object(),
             "kythira:ec2:account") == "111122223333");

    // Never with nobody's (or the module's own) authority.
    BOOST_TEST(c.create_grant("T", az::principal_context{}, k_ctx).failure() ==
               ec2::kms_failure::access_denied);
    BOOST_TEST(kms.calls.size() == 1U);

    // The outer layer and its opening are EC2's, as the grantee.
    kms.answers.push_back({200, R"({"CiphertextBlob":")" + b64("W'") + R"("})"});
    BOOST_TEST(static_cast<bool>(c.encrypt("T", bytes("W"), k_ctx)));
    kms.answers.push_back({200, R"({"Plaintext":")" + b64("W") + R"("})"});
    const auto opened = c.decrypt("T", bytes("W'"), k_ctx);
    BOOST_REQUIRE(static_cast<bool>(opened));
    BOOST_TEST((*opened == bytes("W")));
    BOOST_TEST(kms.calls[1].as_self);
    BOOST_TEST(kms.calls[2].as_self);
    BOOST_TEST(text(kms.calls[1].body, "Plaintext") == b64("W"));
}

BOOST_AUTO_TEST_CASE(the_volume_key_is_sealed_to_the_helm) {
    fake_kms kms;
    auto c = kms.client();
    kms.answers.push_back({200, R"({"CiphertextForRecipient":")" + b64("sealed") + R"("})"});
    const auto recipient = bytes(std::string(32, 'k'));
    const auto aad = bytes("aad");
    const auto frame = c.decrypt_for_recipient("L", bytes("W"), k_ctx, recipient, aad);
    BOOST_REQUIRE(static_cast<bool>(frame));
    BOOST_TEST((*frame == bytes("sealed")));
    const auto& d = kms.calls[0];
    BOOST_TEST(d.operation == "Decrypt");
    BOOST_TEST(d.as_self);
    const auto& r = d.body.at("Recipient").as_object();
    BOOST_TEST(text(r, "KeyEncryptionAlgorithm") == "KYTHIRA_HPKE_X25519_SHA256_AES256GCM");
    BOOST_TEST(text(r, "KythiraPublicKey") == b64(std::string(32, 'k')));
    BOOST_TEST(text(r, "KythiraAssociatedData") == b64("aad"));
    BOOST_TEST(text(r, "KythiraInfo") == b64("antikythera volume key v1"));

    // A Plaintext answer instead is no volume key.
    kms.answers.push_back({200, R"({"Plaintext":")" + b64("W") + R"("})"});
    BOOST_TEST(c.decrypt_for_recipient("L", bytes("W"), k_ctx, recipient, aad).failure() ==
               ec2::kms_failure::unavailable);
}

BOOST_AUTO_TEST_CASE(kms_errors_map_to_the_lineage_keys_failures) {
    fake_kms kms;
    auto c = kms.client();
    const auto failure_for = [&](sn::aws_json_response a) {
        kms.answers.push_back(std::move(a));
        return c.encrypt("T", bytes("W"), k_ctx).failure();
    };
    BOOST_TEST(failure_for(error(400, "NotFoundException")) == ec2::kms_failure::not_found);
    BOOST_TEST(failure_for(error(400, "com.amazonaws.kms#DisabledException")) ==
               ec2::kms_failure::disabled);
    BOOST_TEST(failure_for(error(400, "KMSInvalidStateException")) == ec2::kms_failure::disabled);
    BOOST_TEST(failure_for(error(400, "AccessDeniedException")) == ec2::kms_failure::access_denied);
    BOOST_TEST(failure_for(error(400, "InvalidGrantIdException")) ==
               ec2::kms_failure::access_denied);
    BOOST_TEST(failure_for(error(400, "ThrottlingException")) == ec2::kms_failure::unavailable);
    BOOST_TEST(failure_for({503, "not json"}) == ec2::kms_failure::unavailable);
    BOOST_TEST(failure_for({200, R"({"CiphertextBlob":"***"})"}) == ec2::kms_failure::unavailable);
    BOOST_TEST(failure_for({200, "{}"}) == ec2::kms_failure::unavailable);

    // No KMS at all.
    ec2::kythira_kms_client none({}, {}, {});
    BOOST_TEST(none.create_key("x").failure() == ec2::kms_failure::unavailable);
    BOOST_TEST(none.create_grant("T", alice(), k_ctx).failure() == ec2::kms_failure::unavailable);
}

BOOST_AUTO_TEST_CASE(retiring_twice_and_deleting_twice_succeed) {
    fake_kms kms;
    auto c = kms.client();
    BOOST_TEST(*c.retire_grant("T", "g-1"));
    BOOST_TEST(kms.calls[0].operation == "RetireGrant");
    BOOST_TEST(kms.calls[0].as_self);
    kms.answers.push_back(error(400, "InvalidGrantIdException"));
    BOOST_TEST(*c.retire_grant("T", "g-1"));
    kms.answers.push_back(error(400, "NotFoundException"));
    BOOST_TEST(*c.retire_grant("T", "g-1"));
    kms.answers.push_back(error(400, "AccessDeniedException"));
    BOOST_TEST(c.retire_grant("T", "g-1").failure() == ec2::kms_failure::access_denied);

    BOOST_TEST(*c.schedule_key_deletion("L", 7));
    BOOST_TEST(kms.calls.back().body.at("PendingWindowInDays").to_number<int>() == 7);
    // Already pending deletion: done.
    kms.answers.push_back(error(400, "KMSInvalidStateException"));
    kms.answers.push_back({200, R"({"KeyMetadata":{"KeyState":"PendingDeletion"}})"});
    BOOST_TEST(*c.schedule_key_deletion("L", 7));
    BOOST_TEST(kms.calls.back().operation == "DescribeKey");
    // Invalid for another reason: still a failure.
    kms.answers.push_back(error(400, "KMSInvalidStateException"));
    kms.answers.push_back({200, R"({"KeyMetadata":{"KeyState":"PendingImport"}})"});
    BOOST_TEST(c.schedule_key_deletion("L", 7).failure() == ec2::kms_failure::disabled);
}
