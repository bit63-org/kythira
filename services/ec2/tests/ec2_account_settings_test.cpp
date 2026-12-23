// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The settings group and the EBS encryption-by-default calls
// (`.kiro/specs/ec2-compatible-api/` task 11, Requirement 10.6):
// encryption by default always reads true, the default KMS key is per
// account and stored as an ARN, reset returns to the AWS managed alias.

#define BOOST_TEST_MODULE ec2_account_settings_test
#include <boost/test/unit_test.hpp>

#include <kythira/ec2/ec2_account_settings.hpp>

#include <string>
#include <string_view>

namespace ec2 = kythira::ec2;
namespace az = kythira::aws_auth;
namespace sv4 = kythira::sigv4;

namespace {

auto element(const std::string& xml, std::string_view tag) -> std::string {
    const auto open = "<" + std::string(tag) + ">";
    const auto a = xml.find(open);
    if (a == std::string::npos) {
        return {};
    }
    const auto b = xml.find("</" + std::string(tag) + ">", a);
    return xml.substr(a + open.size(), b - a - open.size());
}

struct allow_all {
    az::principal_context who;
    allow_all() {
        who.account = "111122223333";
        who.arn = "arn:aws:iam::111122223333:user/alice";
    }
    auto authenticate(const sv4::request&, const sv4::service_rules&) -> az::authn_result {
        return who;
    }
    auto authorize(const az::principal_context&, const az::authz_request&) -> az::authz_decision {
        az::authz_decision d;
        d.allowed = true;
        return d;
    }
};

struct fixture {
    allow_all auth;
    ec2::front_end<allow_all> fe{ec2::front_end_config{}, auth};
    ec2::local_settings_store store;
    ec2::ebs_defaults_service svc{store};

    fixture() { svc.register_with(fe); }

    auto call(std::string body) -> ec2::front_end_response {
        ec2::front_end_request r;
        r._method = "POST";
        r._path = "/";
        r._body = std::move(body) + "&Version=2016-11-15";
        r._headers = {{"Content-Type", "application/x-www-form-urlencoded"}};
        return fe.handle(r);
    }
    auto ok(std::string body) -> std::string {
        const auto r = call(std::move(body));
        BOOST_TEST_INFO(r._body);
        BOOST_TEST(r._status == 200U);
        return r._body;
    }
};

const std::string k_managed = "arn:aws:kms:us-east-1:111122223333:alias/aws/ebs";

}  // namespace

BOOST_FIXTURE_TEST_CASE(encryption_by_default_is_always_on, fixture) {
    BOOST_TEST(element(ok("Action=GetEbsEncryptionByDefault"), "ebsEncryptionByDefault") == "true");
    BOOST_TEST(element(ok("Action=EnableEbsEncryptionByDefault"), "ebsEncryptionByDefault") ==
               "true");
    BOOST_TEST(element(ok("Action=GetEbsEncryptionByDefault"), "sseType") == "sse-ebs");
}

BOOST_FIXTURE_TEST_CASE(default_key_is_per_account, fixture) {
    BOOST_TEST(element(ok("Action=GetEbsDefaultKmsKeyId"), "kmsKeyId") == k_managed);
    const auto set =
        ok("Action=ModifyEbsDefaultKmsKeyId&KmsKeyId=1234abcd-12ab-34cd-56ef-"
           "1234567890ab");
    const std::string arn =
        "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab";
    BOOST_TEST(element(set, "kmsKeyId") == arn);
    BOOST_TEST(element(ok("Action=GetEbsDefaultKmsKeyId"), "kmsKeyId") == arn);
    ok("Action=ModifyEbsDefaultKmsKeyId&KmsKeyId=alias/team");
    BOOST_TEST(element(ok("Action=GetEbsDefaultKmsKeyId"), "kmsKeyId") ==
               "arn:aws:kms:us-east-1:111122223333:alias/team");

    auth.who.account = "444455556666";
    BOOST_TEST(element(ok("Action=GetEbsDefaultKmsKeyId"), "kmsKeyId") ==
               "arn:aws:kms:us-east-1:444455556666:alias/aws/ebs");
    auth.who.account = "111122223333";

    BOOST_TEST(element(ok("Action=ResetEbsDefaultKmsKeyId"), "kmsKeyId") == k_managed);
    BOOST_TEST(element(ok("Action=GetEbsDefaultKmsKeyId"), "kmsKeyId") == k_managed);

    const auto bad = call("Action=ModifyEbsDefaultKmsKeyId&KmsKeyId=not-a-key");
    BOOST_TEST(bad._status == 400U);
    BOOST_TEST(element(bad._body, "Code") == "InvalidParameterValue");
    BOOST_TEST(element(call("Action=ModifyEbsDefaultKmsKeyId")._body, "Code") ==
               "MissingParameter");
}

BOOST_AUTO_TEST_CASE(key_forms) {
    const auto arn = [](std::string_view k) {
        return ec2::kms_key_arn(k, "aws", "us-east-1", "111122223333");
    };
    BOOST_TEST(arn("arn:aws:kms:us-west-2:999988887777:key/abc").value() ==
               "arn:aws:kms:us-west-2:999988887777:key/abc");
    BOOST_TEST(arn("mrk-1234abcd12ab34cd56ef1234567890ab").value() ==
               "arn:aws:kms:us-east-1:111122223333:key/mrk-1234abcd12ab34cd56ef1234567890ab");
    BOOST_TEST(!arn("arn:aws-cn:kms:x:y:key/z").has_value());
    BOOST_TEST(!arn("arn:aws:kms:us-east-1:1:secret/z").has_value());
    BOOST_TEST(!arn("alias/").has_value());
    BOOST_TEST(!arn("").has_value());
}

BOOST_AUTO_TEST_CASE(group_snapshot_round_trips) {
    ec2::settings_state_machine sm;
    std::uint64_t i = 0;
    const auto run = [&](const ec2::settings_command& c) {
        return sm.apply(ec2::encode_command(c), ++i).front() == std::byte{0};
    };
    BOOST_TEST(run(ec2::set_setting_command{"1", "a", "x"}));
    BOOST_TEST(run(ec2::set_setting_command{"2", "a", "y"}));
    BOOST_TEST(run(ec2::clear_setting_command{"2", "a"}));
    BOOST_TEST(!run(ec2::set_setting_command{"", "a", "x"}));
    BOOST_TEST(!sm.apply({std::byte{7}}, ++i).empty());
    ec2::settings_state_machine copy;
    copy.restore_from_snapshot(sm.get_state(), i);
    BOOST_TEST((copy.get_state() == sm.get_state()));
    BOOST_TEST(copy.get("1", "a").value() == "x");
    BOOST_TEST(!copy.get("2", "a").has_value());
}
